/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2014 Intel Corporation
 */

#include <stdint.h>
#include <stdbool.h>
#include <strings.h>

#include <rte_log.h>
#include <rte_mbuf.h>
#include <rte_malloc.h>
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_memcpy.h>
#include <rte_byteorder.h>
#include <rte_branch_prediction.h>
#include <rte_sched.h>

#include "main.h"
#include "pending_stats.h"

/*
 * QoS parameters are encoded as follows:
 *		Outer VLAN ID defines subport
 *		Inner VLAN ID defines pipe
 *		Destination IP host (0.0.0.XXX) defines queue
 * Values below define offset to each field from start of frame
 */
// VLAN offload ON {
#define SUBPORT_OFFSET	7
#define PIPE_OFFSET	18
#define QUEUE_OFFSET	9
#define COLOR_OFFSET	19
// }

// Switchdev VLAN offload off {
// #define SUBPORT_OFFSET	7
// #define PIPE_OFFSET	18
// #define QUEUE_OFFSET	9
// #define COLOR_OFFSET	19
// }

/*
 * Retry (pending) queue: FIFO ring of pending_size packets (--pq-size, a
 * power of two), allocated by pending_init() with rte_calloc (hugepages:
 * 17 B per packet slot, ~0.9 MB per instance for 13 TCs at 4096).
 */
struct pending_q {
	struct rte_mbuf **pkts;
	uint64_t        *enqueue_tsc;	/* parallel TSC stamp array    */
	uint8_t         *retry_cnt;	/* how many tx attempts so far */
	uint32_t         head, tail, cnt, cnt_pktsize;
} __rte_cache_aligned;

static inline void
pending_init(struct pending_q *q)
{
	q->pkts = rte_calloc("pending_pkts", pending_size, sizeof(*q->pkts),
			RTE_CACHE_LINE_SIZE);
	q->enqueue_tsc = rte_calloc("pending_tsc", pending_size,
			sizeof(*q->enqueue_tsc), RTE_CACHE_LINE_SIZE);
	q->retry_cnt = rte_calloc("pending_retry", pending_size,
			sizeof(*q->retry_cnt), RTE_CACHE_LINE_SIZE);
	if (q->pkts == NULL || q->enqueue_tsc == NULL || q->retry_cnt == NULL)
		rte_panic("cannot allocate a retry queue of %u packets\n",
				pending_size);
	q->head = q->tail = q->cnt = q->cnt_pktsize = 0;
}

static inline void pending_enqueue_burst(struct pending_q *q, struct rte_mbuf **mbufs, uint16_t nb_mbufs) {
	for (uint16_t i = 0; i < nb_mbufs; i++) {
		if (unlikely(q->cnt == pending_size)) {
			/* policy decision: drop remaining packets */
			rte_pktmbuf_free(mbufs[i]);
			continue;
		}

		q->pkts[q->tail] = mbufs[i];
		q->tail = (q->tail + 1) & pending_mask;
		q->cnt++;
		q->cnt_pktsize += mbufs[i]->pkt_len;
	}
}

static inline void pending_enqueue_burst_tracked(struct pending_q *q, pending_tc_stats_t *s, struct rte_mbuf **mbufs, uint16_t nb_mbufs) {
	uint64_t now = stats_tsc();

	for (uint16_t i = 0; i < nb_mbufs; i++) {

		if (unlikely(q->cnt >= pending_size)) {
			/* policy decision: drop remaining packets */
			rte_pktmbuf_free(mbufs[i]);
			if (likely(stats_on))
				s->retry_loss++;
			continue;
		}

		q->pkts[q->tail] = mbufs[i];
		q->enqueue_tsc[q->tail]  = now;
		q->retry_cnt[q->tail] = 1;
		q->tail = (q->tail + 1) & pending_mask;
		q->cnt++;
		q->cnt_pktsize += mbufs[i]->pkt_len;
	}

}

/* Call after a successful pending_consume() to record latency + retries */
static inline void
pending_consume_tracked(struct pending_q *q, pending_tc_stats_t *s, uint16_t n)
{
    for (uint16_t i = 0; i < n; i++) {
	uint32_t idx = (q->head + i) & pending_mask;
	struct rte_mbuf *m = q->pkts[idx];

	if (likely(stats_on)) {
		pstats_record_latency(s, q->enqueue_tsc[idx]);
		pstats_record_retry(s, q->retry_cnt[idx]);
		s->pkts_retry_total += q->retry_cnt[idx];
	}

	q->cnt_pktsize -= m->pkt_len;
    }

    q->head = (q->head + n) & pending_mask;
    q->cnt -= n;
}

static inline void
pending_enqueue(struct pending_q *q, struct rte_mbuf *m)
{
    if (unlikely(q->cnt == pending_size)) {
	/* policy decision: drop */
	rte_pktmbuf_free(m);
	return;
     }

     q->pkts[q->tail] = m;
     q->tail = (q->tail + 1) & pending_mask;
     q->cnt++;
     q->cnt_pktsize += m->pkt_len;
}

static inline uint16_t
pending_peek(struct pending_q *q, struct rte_mbuf **out, uint16_t max)
{
    uint16_t n = RTE_MIN(q->cnt, (uint32_t)max);

	for (uint16_t i = 0; i < n; i++) {
		out[i] = q->pkts[(q->head + i) & pending_mask];
	}
    return n;
}

static inline void
pending_consume(struct pending_q *q, uint16_t n)
{
    for (uint16_t i = 0; i < n; i++) {
	struct rte_mbuf *m = q->pkts[(q->head + i) & pending_mask];
	q->cnt_pktsize -= m->pkt_len;
    }

    q->head = (q->head + n) & pending_mask;
    q->cnt -= n;
}


static inline int get_pkt_sched(struct rte_mbuf *m, uint32_t *subport, uint32_t *pipe,
			uint32_t *traffic_class, uint32_t *queue, uint32_t *color)
{
	uint16_t *pdata = rte_pktmbuf_mtod(m, uint16_t *);
	struct rte_ether_hdr *eth_hdr;
	struct rte_ether_addr addr;
	uint16_t pipe_queue;

	eth_hdr = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);

 	/* Outer VLAN ID*/
	*subport = ((m->vlan_tci & 0xE000) >> 13) & (port_params.n_subports_per_port -1);

 	/* Dst Addr */
 	*pipe = (rte_be_to_cpu_16(pdata[PIPE_OFFSET]) & 0xFFFF);

	pipe_queue = ((rte_be_to_cpu_16(pdata[QUEUE_OFFSET]) & 0x00FC) >> 2);

 	/* Traffic class (TOS) */
 	*traffic_class = pipe_queue > RTE_SCHED_TRAFFIC_CLASS_BE ?
 			RTE_SCHED_TRAFFIC_CLASS_BE : pipe_queue;

 	/* Traffic class queue (TOS) */
 	*queue = pipe_queue - *traffic_class;

	// for (int i = 0; i < 20; i++)
	// 	printf("%x\n", rte_be_to_cpu_16(pdata[QUEUE_OFFSET]));
	// printf("tos=0x%x dscp=%u tc=%u q=%u\n",
	// 		       rte_be_to_cpu_16(pdata[QUEUE_OFFSET]) & 0xff,
	// 		              pipe_queue,
	// 			             *traffic_class,
	// 				            *queue);
	// printf("\n\n");
 	/* Color */
 	*color = 0;

	rte_ether_addr_copy(&eth_hdr->dst_addr, &addr);
	rte_ether_addr_copy(&eth_hdr->src_addr, &eth_hdr->dst_addr);
	rte_ether_addr_copy(&addr, &eth_hdr->src_addr);
	       uint16_t ether_type = rte_be_to_cpu_16(eth_hdr->ether_type);
	//
	/*
	uint16_t ether_type = rte_be_to_cpu_16(eth_hdr->ether_type);
	if (ether_type == RTE_ETHER_TYPE_IPV4) {
	     struct rte_ipv4_hdr *ip_hdr = (struct rte_ipv4_hdr *)(eth_hdr + 1);

	    if (ip_hdr->next_proto_id == IPPROTO_UDP) {
			rte_ether_addr_copy(&eth_hdr->dst_addr, &addr);
			rte_ether_addr_copy(&eth_hdr->src_addr, &eth_hdr->dst_addr);
			rte_ether_addr_copy(&addr, &eth_hdr->src_addr);
	    }
	}
	*/

	return 0;
}

void
app_rx_thread(struct thread_conf **confs)
{
	uint32_t i, nb_rx;
	alignas(RTE_CACHE_LINE_SIZE) struct rte_mbuf *rx_mbufs[burst_conf.rx_burst];
	struct thread_conf *conf;
	int conf_idx = 0;

	uint32_t subport;
	uint32_t pipe;
	uint32_t traffic_class;
	uint32_t queue;
	uint32_t color;

	while ((conf = confs[conf_idx])) {
		nb_rx = rte_eth_rx_burst(conf->rx_port, conf->rx_queue, rx_mbufs,
				burst_conf.rx_burst);

		if (likely(nb_rx != 0)) {
			APP_STATS_ADD(conf->stat.nb_rx, nb_rx);

			for(i = 0; i < nb_rx; i++) {
				get_pkt_sched(rx_mbufs[i],
						&subport, &pipe, &traffic_class, &queue, &color);
				if (conf->mac_rewrite) {
					struct rte_ether_hdr *eh = rte_pktmbuf_mtod(
							rx_mbufs[i], struct rte_ether_hdr *);

					rte_ether_addr_copy(&conf->src_mac, &eh->src_addr);
					if (conf->mac_rewrite == 2)
						rte_ether_addr_copy(&conf->dst_mac, &eh->dst_addr);
				}
				rte_sched_port_pkt_write(conf->sched_port,
						rx_mbufs[i],
						subport, pipe,
						traffic_class, queue,
						(enum rte_color) color);
			}

			if (unlikely(rte_ring_sp_enqueue_bulk(conf->rx_ring,
					(void **)rx_mbufs, nb_rx, NULL) == 0)) {
				container_of(conf, struct flow_conf,
					rx_thread)->cs.rx_ring_drop += nb_rx;
				for(i = 0; i < nb_rx; i++) {
					rte_pktmbuf_free(rx_mbufs[i]);

					APP_STATS_ADD(conf->stat.nb_drop, 1);
				} 
			}
		}
		conf_idx++;
		if (confs[conf_idx] == NULL)
			conf_idx = 0;
	}
}

void
app_tx_thread(struct thread_conf **confs)
{
	struct rte_mbuf *mbufs[burst_conf.qos_dequeue];
	struct thread_conf *conf;
	int conf_idx = 0;
	int nb_pkts;
	struct rte_eth_dev_tx_buffer *buffer;

	while ((conf = confs[conf_idx])) {
		nb_pkts = rte_ring_sc_dequeue_burst(conf->tx_ring, (void **)mbufs,
					burst_conf.qos_dequeue, NULL);
		uint16_t nb_tx = 0;
		if (likely(nb_pkts != 0)) {
			for(int i = 0; i < nb_pkts; i++) {
				int tc = mbufs[i]->hash.sched.traffic_class;
				int tx_port = conf->tx_port;

				if (tc >= N_TC)
					tc = 1;
				int tx_queue = TXQ(conf, tc);

				buffer = tx_buffer[tx_port][tx_queue];

				nb_tx += rte_eth_tx_buffer(tx_port, tx_queue, buffer, mbufs[i]);
			}
			APP_STATS_ADD(conf->stat.nb_tx, nb_tx);

			// nb_tx = rte_eth_tx_burst(conf->tx_port, 0, mbufs, nb_pkts);

			// if (nb_pkts != nb_tx)
				// rte_pktmbuf_free_bulk(&mbufs[nb_tx], nb_pkts - nb_tx);
		}

		conf_idx++;
		if (confs[conf_idx] == NULL)
			conf_idx = 0;
	}
}


void
app_worker_thread(struct thread_conf **confs)
{
	struct rte_mbuf *mbufs[burst_conf.ring_burst];
	struct thread_conf *conf;
	int conf_idx = 0;

	while ((conf = confs[conf_idx])) {
		uint32_t nb_pkt;

		/* Read packet from the ring */
		nb_pkt = rte_ring_sc_dequeue_burst(conf->rx_ring, (void **)mbufs,
					burst_conf.ring_burst, NULL);
		if (likely(nb_pkt)) {
			int nb_sent = rte_sched_port_enqueue(conf->sched_port, mbufs,
					nb_pkt);

			APP_STATS_ADD(conf->stat.nb_drop, nb_pkt - nb_sent);
			APP_STATS_ADD(conf->stat.nb_rx, nb_pkt);
		}

		nb_pkt = rte_sched_port_dequeue(conf->sched_port, mbufs,
					burst_conf.qos_dequeue);

		if (likely(nb_pkt > 0))
			while (rte_ring_sp_enqueue_bulk(conf->tx_ring,
					(void **)mbufs, nb_pkt, NULL) == 0)
				; /* empty body */

		conf_idx++;
		if (confs[conf_idx] == NULL)
			conf_idx = 0;
	}
}

/* ---- mode: pertcdequeue ---- */
static void
app_mixed_thread_pertcdequeue(struct thread_conf **confs)
{
    struct rte_mbuf *mbufs[burst_conf.ring_burst];
    struct thread_conf *conf;
    int conf_idx = 0;

    uint32_t tc_ov[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];

    struct pending_q pending[N_TC];
    for (int i = 0; i < N_TC; i++)
	pending_init(&pending[i]);

    struct rte_mbuf *tc_mbufs[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE][burst_conf.qos_dequeue];
    struct rte_mbuf **pkts[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];
    uint32_t tc_counts[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];

    /* Initialize pkts array programatically */
    for (int tc = 0; tc < RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++) {
	        pkts[tc] = tc_mbufs[tc];
		tc_ov[tc] = 4096;
    }

    while ((conf = confs[conf_idx])) {
	uint32_t nb_pkt_rec = 0;

	/* RX → Scheduler enqueue */
	nb_pkt_rec = rte_ring_sc_dequeue_burst(conf->rx_ring, (void **)mbufs, burst_conf.ring_burst, NULL);

	if (likely(nb_pkt_rec)) {
		uint32_t nb_sent = rte_sched_port_enqueue(conf->sched_port, mbufs, nb_pkt_rec);
		APP_STATS_ADD(conf->stat.nb_drop, nb_pkt_rec - nb_sent);
		APP_STATS_ADD(conf->stat.nb_rx,  nb_pkt_rec);
	}

	/* TX path - send pending packets first */
	for (int tc = 0; tc < RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++) {
		tc_counts[tc] = 0;
	}

	/* Dequeue from scheduler and send new packets */
	rte_sched_port_dequeue_tc(conf->sched_port, pkts, burst_conf.qos_dequeue, NULL, tc_counts);

	for (int tc = 0; tc < RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++) {

		if (tc_counts[tc] == 0)
			continue;

		uint16_t sent = rte_eth_tx_burst(conf->tx_port, TXQ(conf, tc), pkts[tc], tc_counts[tc]);

		APP_STATS_ADD(conf->stat.nb_tx, sent);
	}

	conf_idx++;
	if (confs[conf_idx] == NULL)
	conf_idx = 0;
     }
}
/* ---- mode: priobp ---- */
static void
app_mixed_thread_priobp(struct thread_conf **confs)
{
    struct rte_mbuf *mbufs[burst_conf.ring_burst];
    struct thread_conf *conf;
    int conf_idx = 0;

    uint32_t tc_ov[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];

    struct pending_q pending[N_TC];
    for (int i = 0; i < N_TC; i++)
	pending_init(&pending[i]);

    struct rte_mbuf *tc_mbufs[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE][burst_conf.qos_dequeue];
    struct rte_mbuf **pkts[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];
    uint32_t tc_counts[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];

    /* Initialize pkts array programatically */
    for (int tc = 0; tc < RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++) {
	        pkts[tc] = tc_mbufs[tc];
		tc_ov[tc] = burst_conf.qos_dequeue;
    }

    while ((conf = confs[conf_idx])) {
	uint32_t nb_pkt_rec = 0;

	/* RX → Scheduler enqueue */
	nb_pkt_rec = rte_ring_sc_dequeue_burst(conf->rx_ring, (void **)mbufs, burst_conf.ring_burst, NULL);

	if (likely(nb_pkt_rec)) {
		uint32_t nb_sent = rte_sched_port_enqueue(conf->sched_port, mbufs, nb_pkt_rec);
		APP_STATS_ADD(conf->stat.nb_drop, nb_pkt_rec - nb_sent);
		APP_STATS_ADD(conf->stat.nb_rx,  nb_pkt_rec);
	}

	/* TX path - send pending packets first */
	for (int tc = 0; tc < RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++) {
		tc_counts[tc] = 0;
		uint16_t n = pending_peek(&pending[tc], mbufs, burst_conf.qos_dequeue);
		if (n > 0) {
				uint16_t sent = rte_eth_tx_burst(conf->tx_port, TXQ(conf, tc), mbufs, n);
				if (sent) {
					pending_consume(&pending[tc], sent);
					APP_STATS_ADD(conf->stat.nb_tx, sent);
				}
			}
			uint16_t space = pending_size - pending[tc].cnt;
			tc_ov[tc] = RTE_MIN(space, burst_conf.qos_dequeue);
		}

	/* Dequeue from scheduler and send new packets */
	rte_sched_port_dequeue_tc(conf->sched_port, pkts, burst_conf.qos_dequeue, tc_ov, tc_counts);

	for (int tc = 0; tc < RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++) {
		if (tc_counts[tc] == 0)
			continue;

		// printf("tc_counts[%d] %d\n", tc, tc_counts[tc]);
		uint16_t sent = rte_eth_tx_burst(conf->tx_port, TXQ(conf, tc), pkts[tc], tc_counts[tc]);

		if (unlikely(sent < tc_counts[tc])) {
			pending_enqueue_burst( &pending[tc], &pkts[tc][sent], tc_counts[tc] - sent);
		}
		// printf("sent %d tc counts [%d] %d cap [%d] %d tc ov [%d] %d\n", sent, tc, tc_counts[tc], tc, pending[tc].cnt, tc, tc_ov[tc]);

		APP_STATS_ADD(conf->stat.nb_tx, sent);
	}

	conf_idx++;
	if (confs[conf_idx] == NULL)
	conf_idx = 0;
     }
}

/*
 * Capacity controllers from the paper, one instance per TxQ (= traffic
 * class). Each loop iteration: compute the per-TC budget B_cap, let the
 * scheduler dequeue at most B_cap packets of that TC (tc_ov), transmit them,
 * and update the controller with B_sent. With retry (qbc, cbc, rej), packets
 * the NIC rejects go to the TC's retry queue and are sent first in later
 * iterations; without retry (none) they are dropped (nb_drop, tc.dropped).
 * See app_mixed_thread_ctrl().
 *
 * capacity_rx_to_sched(): RX ring -> scheduler; returns the packets read.
 */
static inline uint32_t
capacity_rx_to_sched(struct thread_conf *conf, struct rte_mbuf **mbufs,
		struct ctrl_inst_stats *ci)
{
	uint32_t nb_pkt_rec = rte_ring_sc_dequeue_burst(conf->rx_ring,
			(void **)mbufs, burst_conf.ring_burst, NULL);

	if (likely(stats_on))
		ci->loops++;
	if (likely(nb_pkt_rec)) {
		uint32_t nb_sent = rte_sched_port_enqueue(conf->sched_port, mbufs,
				nb_pkt_rec);
		APP_STATS_ADD(conf->stat.nb_drop, nb_pkt_rec - nb_sent);
		APP_STATS_ADD(conf->stat.nb_rx, nb_pkt_rec);
		if (likely(stats_on)) {
			ci->sched_enq += nb_pkt_rec;
			ci->sched_drop += nb_pkt_rec - nb_sent;
		}
	}
	return nb_pkt_rec;
}

/*
 * Retry path: send at most max packets from the head of the TC's pending
 * queue (FIFO). Returns the number accepted; *n_tried is the number offered.
 * Packets that are offered again but rejected get their retry count bumped.
 */
static inline uint16_t
pending_retry_tx(struct thread_conf *conf, pending_tc_stats_t *s,
		struct pending_q *pq, int tc, uint32_t max, uint16_t *n_tried)
{
	struct rte_mbuf *out[PENDING_MAX];
	uint16_t n = pending_peek(pq, out, (uint16_t)RTE_MIN(max, pending_size));

	*n_tried = n;
	if (n == 0)
		return 0;

	uint64_t t0 = stats_tsc();
	uint16_t sent = rte_eth_tx_burst(conf->tx_port, TXQ(conf, tc), out, n);

	if (likely(stats_on))
		s->cycles_retry += rte_rdtsc() - t0;
	if (sent) {
		pending_consume_tracked(pq, s, sent);
		if (likely(stats_on))
			s->pkts_tx_total += sent;
		APP_STATS_ADD(conf->stat.nb_tx, sent);
	}
	for (uint16_t i = 0; i < n - sent; i++) {
		uint32_t idx = (pq->head + i) & pending_mask;

		if (pq->retry_cnt[idx] < UINT8_MAX)
			pq->retry_cnt[idx]++;
	}
	return sent;
}

/*
 * Fresh path: transmit one TC's dequeued burst; returns B_sent. Rejected
 * packets go to the pending queue (retry) or are dropped (no retry). With
 * retry the caller caps the burst at the free pending space, so nothing is
 * dropped here.
 */
static inline uint16_t
fresh_tx(struct thread_conf *conf, pending_tc_stats_t *s, struct pending_q *pq,
		int tc, struct rte_mbuf **pkts, uint32_t b_tx, bool retry)
{
	uint64_t t0 = stats_tsc();
	uint16_t sent = rte_eth_tx_burst(conf->tx_port, TXQ(conf, tc), pkts, b_tx);

	if (likely(stats_on)) {
		s->cycles_tx += rte_rdtsc() - t0;
		s->pkts_tx_total += sent;
	}
	if (unlikely(sent < b_tx)) {
		if (retry) {
			pending_enqueue_burst_tracked(pq, s, &pkts[sent], b_tx - sent);
		} else {
			rte_pktmbuf_free_bulk(&pkts[sent], b_tx - sent);
			pstats_record_loss(s, b_tx - sent);
			APP_STATS_ADD(conf->stat.nb_drop, b_tx - sent);
		}
	}
	APP_STATS_ADD(conf->stat.nb_tx, sent);
	return sent;
}

/* ---- mode: qbc ---- */
/*
 * QBC: Queue Occupancy-Based Capacity (paper Algorithm 2).
 *
 *   U = rte_eth_tx_queue_count(); Delta = gcd of the non-zero changes of U
 *   B_cap = B_req        while H is undefined
 *         = 0            if U >= H
 *         = H - U        otherwise (every burst is capped at the boundary)
 *   partial transmit (once Delta > 0): H = min(H, U)
 *   full transmit at B_tx = B_cap:     H = max(H, U + B_sent)
 *
 * A full transmit below B_cap is demand-limited and says nothing about the
 * boundary, so it does not touch H. Otherwise the first small burst after
 * an idle start (traffic begins after the app) would set H to that burst
 * size, and since bursts are capped at H - U, H could never rise again.
 * H is therefore learned from the first full B_req burst, and is
 * non-increasing afterwards. Delta only delays the first decrease of H
 * until the queue state has been seen to move.
 *
 * B_req is the per-TC dequeue limit qos_dequeue. If the PMD has no queue
 * count (e.g. iavf), the TC runs without backpressure and a warning is
 * printed once.
 *
 * Queue-count offset and H floor. Some PMDs report a non-zero U for an empty
 * TxQ and update U lazily. On cnxk, U = SQBs_in_use * (SQEs_per_SQB - 1):
 * an idle SQ reads 3 SQBs (189 pkts), and with fc_hyst_bits = 1 the HW only
 * rewrites the counter after a change of 2 SQBs, so a drained queue can stay
 * one SQB (= Delta) above its true value. If H is learned at or below such a
 * stale U, B_cap = 0, nothing is sent, U never changes, and the TC stalls.
 * Hence:
 *   U0 = minimum U observed after the first accepted packet (the
 *        empty-queue reading; earlier readings can be placeholders, e.g.
 *        the cnxk counter word is zeroed until the HW first writes it)
 *   U' = U - U0; all of the above runs on U', and once Delta > 0:
 *   H >= QBC_H_FLOOR_STEPS * Delta (enforced in budget and update)
 * With the default of 2 steps, a counter stuck one Delta above empty still
 * leaves a budget of at least Delta.
 *
 * U0 is only right if the queue drained at some point after the first send.
 * Under overload from the start it may never drain, and U0 then holds the
 * standing queue, which adds to every H (and to L with --cbc-src occupancy).
 * --qbc-u0 N fixes U0 = N (cnxk idle SQ reads 63, or 126 right after a
 * drain because of the 2-SQB hysteresis: use 63; read it from the u0
 * gauge of an idle run) and turns off learning: a placeholder 0 read before
 * the HW first writes the counter must not lower it.
 *
 * Fixed H (16 Nov 2026): --cbc-limit H > 0 also sets QBC's boundary, H = H
 * (packets of U', at least the floor), and turns off learning, so a sweep of H
 * places the window L_lo <= H <= L_hi on the Octeon as fixed L does for CBC.
 * --cbc-limit 0 (default) keeps the learned H.
 */
#ifndef QBC_H_FLOOR_STEPS
#define QBC_H_FLOOR_STEPS 2u
#endif

struct qbc_state {
	uint32_t h;		/* H: congestion boundary */
	uint32_t u_prev;	/* U_prev */
	uint32_t delta;		/* Delta: queue-state granularity */
	uint32_t u;		/* U' = U - U0 of the current iteration */
	uint32_t u0;		/* U0: empty-queue reading (min U after first send) */
	bool have_u0;
	bool sent_any;		/* a packet was accepted: counter word is live */
	bool h_valid;		/* H defined */
	bool have_prev;
	bool have_u;
};

static inline uint32_t
qbc_gcd(uint32_t a, uint32_t b)
{
	while (b) {
		uint32_t t = a % b;
		a = b;
		b = t;
	}
	return a;
}

/*
 * i) Observe queue state: U' = U - U0 and its step Delta. Returns false if the
 * PMD has no queue count (the caller then runs without backpressure).
 * Shared by QBC and by CBC with --cbc-src occupancy.
 */
static inline bool
qbc_observe(struct qbc_state *q, uint16_t port, int txq, bool *warned)
{
	int count = rte_eth_tx_queue_count(port, txq);

	if (unlikely(count < 0)) {
		if (!*warned) {
			printf("QBC: rte_eth_tx_queue_count(port %u, txq %d) failed "
			       "(%d): running without backpressure\n",
			       port, txq, count);
			*warned = true;
		}
		q->have_u = false;
		return false;
	}

	uint32_t u_raw = (uint32_t)count;
	/*
	 * U0 is learned only after the first accepted packet: before that the
	 * PMD may report a placeholder (cnxk: zeroed fc word, 0). When U0
	 * moves, H and U_prev move with it so they stay relative to the same U.
	 */
	if (unlikely(qbc_u0_fixed == 0 && q->sent_any &&
			(!q->have_u0 || u_raw < q->u0))) {
		int64_t shift = (int64_t)q->u0 - (int64_t)u_raw; /* u0 = 0 if unset */

		if (q->h_valid) {
			int64_t h = (int64_t)q->h + shift;

			/* H at or below the new empty level carries no
			 * information: forget it and relearn (B_cap = B_req). */
			q->h_valid = h > 0;
			q->h = q->h_valid ? (uint32_t)h : 0;
		}
		if (q->have_prev)
			q->u_prev = (uint32_t)RTE_MAX((int64_t)q->u_prev + shift,
					(int64_t)0);
		q->u0 = u_raw;
		q->have_u0 = true;
	}
	uint32_t u = u_raw > q->u0 ? u_raw - q->u0 : 0;	/* U' */

	if (q->have_prev && u != q->u_prev)
		q->delta = qbc_gcd(q->delta,
				u > q->u_prev ? u - q->u_prev : q->u_prev - u);
	q->u_prev = u;
	q->have_prev = true;
	q->u = u;
	q->have_u = true;
	return true;
}

/*
 * ii) Transmission budget from the last observation. h_fixed > 0 sets H
 * (packets of U') once U0 is known and turns QBC into a fixed limit on the
 * queue occupancy; 0 keeps the learned H.
 */
static inline uint32_t
qbc_cap(struct qbc_state *q, uint32_t b_req, uint32_t h_fixed,
		uint32_t floor_steps)
{
	if (h_fixed != 0 && q->have_u0) {	/* fixed H */
		q->h = h_fixed;
		q->h_valid = true;
	}
	/* H floor also applies here: a counter stuck since start-up must not
	 * hold B_cap at 0 */
	if (!q->h_valid)
		return b_req;
	if (q->delta > 0)
		q->h = RTE_MAX(q->h, floor_steps * q->delta);
	if (q->u >= q->h)
		return 0;
	return RTE_MIN(q->h - q->u, b_req);
}

/* i) + ii) */
static inline uint32_t
qbc_budget(struct qbc_state *q, uint16_t port, int txq, uint32_t b_req,
		uint32_t h_fixed, bool *warned)
{
	if (!qbc_observe(q, port, txq, warned))
		return b_req;
	return qbc_cap(q, b_req, h_fixed, QBC_H_FLOOR_STEPS);
}

/* iv) Update the congestion boundary. */
static inline void
qbc_update(struct qbc_state *q, uint32_t b_tx, uint32_t b_sent,
		uint32_t b_cap)
{
	if (b_sent > 0)
		q->sent_any = true;

	if (cbc_limit != 0)		/* fixed H: no learning */
		return;
	if (!q->have_u || b_tx == 0)
		return;

	if (b_sent < b_tx) {
		if (q->delta == 0)	/* queue state not yet seen to move */
			return;
		q->h = q->h_valid ? RTE_MIN(q->h, q->u) : q->u;
	} else {
		/* demand-limited: no information about the boundary */
		if (b_tx < b_cap)
			return;
		uint32_t v = q->u + b_sent;
		q->h = q->h_valid ? RTE_MAX(q->h, v) : v;
	}
	if (q->delta > 0)
		q->h = RTE_MAX(q->h, QBC_H_FLOOR_STEPS * q->delta);
	q->h_valid = true;
}

/* end QBC */

/* ---- mode: cbc ---- */
/*
 * CBC: Completion-Based Capacity (paper Algorithm 1).
 *
 *   every T_poll: C += rte_eth_tx_done_cleanup()
 *   B_cap = max(0, L - (Q - C)),  Q += B_sent
 *
 * L = min(--cbc-limit, N_desc); without --cbc-limit, L = N_desc.
 *
 * N_desc is the configured TxQ depth (ring_conf.tx_size). T_poll is
 * cbc_poll_us (--cbc-poll, default CBC_POLL_US). A TxQ with nothing outstanding is not polled.
 * The loop itself is app_mixed_thread_ctrl() below.
 */

struct cbc_state {
	uint64_t q;		/* Q: packets accepted by the NIC */
	uint64_t c;		/* C: completed packets */
	uint64_t last_poll_tsc;
	/* CBC/BQL only */
	uint32_t limit;		/* adaptive limit L on Q - C */
	bool hungry;		/* the last iteration with a budget used all of it */
	bool limited;		/* hungry at some point since the last poll */
	uint64_t q_prev;	/* Q at the previous poll */
	uint64_t slack_start;	/* TSC: start of the current slack hold window */
	uint32_t lowest_slack;	/* smallest slack in the window, UINT32_MAX: none */
	bool held;		/* L held packets back in the current hold window */
	/* --cbc-src occupancy only */
	bool occ_init;		/* u_last / q_prev / window set */
	uint32_t u_last;	/* U' at the last change of the queue count */
	uint32_t u_max;		/* largest U' in the hold window */
};

/*
 * CBC/BQL (--mode cbc_bql): CBC with the limit L adapted per TxQ in the style
 * of Linux BQL / DQL (lib/dynamic_queue_limits.c), in packets. At every poll:
 *
 *   starved while limited: packets were held back by L since the last poll
 *     (the budget was the binding constraint) and the poll finds less than one
 *     completion batch (eps = tx_rs_thresh) outstanding: L was too small for
 *     the current drain rate. L grows by the packets queued and completed
 *     within this poll interval, at least eps.
 *   otherwise, with completions: slack = L - 2 x completions of this poll is
 *     what the queue held beyond two poll intervals of work. The smallest
 *     slack over the hold time (--cbc-bql-hold) is taken off L.
 *
 * L settles near two poll intervals of the current drain rate, within
 * [L_min, L_max]. DQL grows when a queue overshoots its limit; CBC never
 * admits beyond L, so "limited" is read from the budget instead.
 *
 * L_max = min(--cbc-limit, N_desc - tx_free_thresh - tx_rs_thresh): the ring
 * then never runs short of free descriptors, the driver never reclaims inside
 * tx_burst, and every completion is counted by rte_eth_tx_done_cleanup(), so
 * Q - C stays exact. L starts at L_max, i.e. as CBC with that limit.
 * L_min = --cbc-bql-min, default 2 x tx_rs_thresh.
 *
 * --cbc-bql-busy: L does not shrink at the end of a hold window in which it
 * held packets back at some poll. L then bound, so the scheduler still had
 * packets for the queue, and a shorter TxQ would only move them into the
 * scheduler. At tx_rs_thresh granularity the slack is L - 2 x eps at every
 * poll that frees a batch, so without this L falls to L_min at every hold
 * expiry, also in the middle of a scheduler backlog. L shrinks only after a
 * whole hold window in which the budget never bound.
 */
static inline void
cbc_bql_poll(struct cbc_state *c, uint64_t now, uint32_t freed, uint32_t eps,
		uint32_t l_min, uint32_t l_max, uint64_t hold_tsc, bool busy,
		struct ctrl_tc_stats *ts)
{
	uint64_t limit = c->limit;
	const uint64_t out = c->q - c->c;

	c->held |= c->limited;

	if (c->limited && out < eps) {
		uint64_t inside = c->c > c->q_prev ? c->c - c->q_prev : 0;

		limit += RTE_MAX(inside, (uint64_t)eps);
		c->slack_start = now;
		c->lowest_slack = UINT32_MAX;
		c->held = false;
		if (likely(stats_on))
			ts->l_grown++;
	} else if (freed > 0) {
		uint64_t two = 2 * (uint64_t)freed;
		uint32_t slack = limit > two ? (uint32_t)(limit - two) : 0;

		if (slack < c->lowest_slack)
			c->lowest_slack = slack;
		if (now - c->slack_start >= hold_tsc) {
			if (c->lowest_slack != UINT32_MAX && c->lowest_slack > 0 &&
			    !(busy && c->held)) {
				limit -= c->lowest_slack;
				if (likely(stats_on))
					ts->l_shrunk++;
			}
			c->slack_start = now;
			c->lowest_slack = UINT32_MAX;
			c->held = false;
		}
	}
	c->limit = (uint32_t)RTE_MIN(RTE_MAX(limit, (uint64_t)l_min), (uint64_t)l_max);
	c->limited = false;
	c->q_prev = c->q;
}

/*
 * CBC with --cbc-src occupancy (Octeon / cnxk): the outstanding count is the
 * queue occupancy U' = U - U0 from rte_eth_tx_queue_count(), as observed by
 * QBC (qbc_observe), instead of Q - C from polled completions. The PMD frees
 * transmitted buffers in hardware and rte_eth_tx_done_cleanup() returns 0, so
 * there are no completions to count; U' is read at every iteration, with no
 * T_poll. U' moves in steps of Delta (cnxk: one SQB, 63 packets) and is
 * rewritten by the HW only after a change of 2 SQBs (fc_hyst_bits = 1).
 *
 * Reporting granularity eps (as tx_rs_thresh for BQL on the E810): an SQB is
 * freed only once all its entries are used, and the count lags by 2 SQBs, so
 * up to eps = 3 x Delta (189) sent packets stay counted until more packets
 * are posted behind them. A drained queue can read U' = eps, and only a new
 * post moves the count (E3_OCTEON_OCC_SMOKE2, 7 Dec 2026: counts frozen at
 * 4 SQBs with L = 128 < eps, budget 0, instances stopped). As in BQL, L must
 * stay above eps: L >= eps + Delta = 4 x Delta (252) leaves room for the post
 * that brings the next report. --cbc-occ-eps N sets eps = N x Delta
 * (default 3).
 *
 *   fixed L (--mode cbc):  B_cap = min(B_req, max(0, L - U')), i.e. QBC with a
 *                          fixed H = L, floored at (N + 1) x Delta
 *   adaptive (cbc_bql):    L adapted as below, then the same budget
 *
 * Adaptive L, with eps = N x Delta:
 *   a change of U' takes the place of a completion poll. If the budget bound
 *   since the last change and U' <= eps (the queue drained, as far as the count can show, while
 *   packets were held back), L grows by the packets drained since the last
 *   change, D = (Q - Q_last) - (U' - U'_last), at least Delta.
 *   Over the hold window (--cbc-bql-hold):
 *     the budget bound at some iteration: the smallest U' seen while it bound
 *       is a standing queue the NIC never needed; L shrinks by U'_min - eps
 *       (not with --cbc-bql-busy)
 *     it never bound: L shrinks to U'_max + eps
 *   No adaptation while Delta is unknown (the count has not moved yet):
 *   the queue keeps L_max; eps = 2 would otherwise cut L to 2.
 *   L stays within [max(--cbc-bql-min, eps + Delta), L_max], L_max = min(--cbc-limit,
 *   N_desc). Keep N_desc (SQB credit) above L_max + 2 SQBs, so that the SQB
 *   credit of tx_burst never binds before L.
 */
static inline void
cbc_occ_bql_update(struct cbc_state *c, const struct qbc_state *s, uint64_t now,
		uint32_t l_min, uint32_t l_max, uint64_t hold_tsc, bool busy,
		struct ctrl_tc_stats *ts)
{
	const uint32_t step = s->delta ? s->delta : 1;
	const uint32_t eps = cbc_occ_eps * step;	/* reporting granularity */
	const uint32_t u = s->u;
	int64_t limit = c->limit;

	if (unlikely(!c->occ_init)) {
		c->occ_init = true;
		c->u_last = u;
		c->q_prev = c->q;
		c->slack_start = now;
		c->lowest_slack = UINT32_MAX;
		c->u_max = 0;
		c->held = false;
		c->limited = false;
		return;
	}

	if (u != c->u_last) {	/* the queue count moved: one feedback event */
		int64_t drained = (int64_t)(c->q - c->q_prev) -
				((int64_t)u - (int64_t)c->u_last);

		if (likely(stats_on)) {
			ts->polls++;
			if (drained > 0)
				ts->freed += (uint64_t)drained;
		}
		if (c->limited && u <= eps) {	/* starved while held back: U' at or
						 * below eps reads as drained */
			limit += RTE_MAX(drained, (int64_t)step);
			c->slack_start = now;
			c->lowest_slack = UINT32_MAX;
			c->u_max = 0;
			c->held = false;
			if (likely(stats_on))
				ts->l_grown++;
		}
		c->u_last = u;
		c->q_prev = c->q;
		c->limited = false;
	}

	if (c->hungry) {	/* the budget bound at the last iteration */
		c->held = true;
		if (u < c->lowest_slack)
			c->lowest_slack = u;
	}
	if (u > c->u_max)
		c->u_max = u;

	if (now - c->slack_start >= hold_tsc) {
		int64_t before = limit;

		if (c->held) {
			if (!busy && c->lowest_slack != UINT32_MAX &&
			    c->lowest_slack > eps)
				limit -= c->lowest_slack - eps;
		} else if ((int64_t)c->u_max + eps < limit) {
			limit = (int64_t)c->u_max + eps;
		}
		if (likely(stats_on) && limit < before)
			ts->l_shrunk++;
		c->slack_start = now;
		c->lowest_slack = UINT32_MAX;
		c->u_max = 0;
		c->held = false;
	}

	l_min = RTE_MAX(l_min, eps + step);	/* L > eps: a post can always follow */
	limit = RTE_MAX(limit, (int64_t)l_min);
	limit = RTE_MIN(limit, (int64_t)l_max);
	c->limit = (uint32_t)limit;
}

/* end CBC */

/* ---- mode: priobp_stats (PAB) and pab_op ---- */
/*
 * PAB: retry first, then dequeue new packets up to the free retry-queue
 * space, also after a rejected retry. The NIC may then accept new packets
 * in the fresh tx_burst (the PMD can free descriptors inside that call)
 * while older packets of the same TC remain in the retry queue, so packets
 * of a flow can leave out of order. tc.overtakes counts these packets.
 *
 * pab_op (ordered = true): identical, except that a TC dequeues nothing
 * new while its retry queue is non-empty after the retry step. Packets of
 * a TC then leave in dequeue order, at the cost of head-of-line blocking
 * behind rejected packets.
 */
static void
app_mixed_thread_pab(struct thread_conf **confs, bool ordered)
{
    struct rte_mbuf *mbufs[burst_conf.ring_burst];
    struct thread_conf *conf;
    int conf_idx = 0;

    uint32_t tc_ov[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];
    /* tc_ov as offered: rte_sched_port_dequeue_tc() decrements tc_ov */
    uint32_t tc_offer[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];

    struct pending_q pending[N_TC];
    for (int i = 0; i < N_TC; i++)
	pending_init(&pending[i]);

    struct flow_conf *flow = container_of(confs[0], struct flow_conf, wt_thread);
    pending_tc_stats_t *stats = flow->tc_stats;

    for (int tc = 0; tc < RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++)
	        pstats_reset(&stats[tc]);

    for (int i = 0; confs[i] != NULL; i++)
	ctrl_stats_init_gauges(&container_of(confs[i], struct flow_conf,
			wt_thread)->cs);

    /* per-TC retry burst of this iteration, for ctrl_stats */
    uint16_t r_tried[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];
    uint16_t r_sent[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];
    /* retry-queue occupancy left after the retry step (overtakes) */
    uint32_t pq_left[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];

    printf("PAB: %s\n", ordered ?
	   "order-preserving (no new dequeue while the retry queue is non-empty)" :
	   "new dequeue also after a rejected retry");

    struct rte_mbuf *tc_mbufs[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE][burst_conf.qos_dequeue];
    struct rte_mbuf **pkts[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];
    uint32_t tc_counts[RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE];

    /* Initialize pkts array programatically */
    for (int tc = 0; tc < RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++) {
	        pkts[tc] = tc_mbufs[tc];
		tc_ov[tc] = burst_conf.qos_dequeue;
    }

    while ((conf = confs[conf_idx])) {
	uint32_t nb_pkt_rec = 0;
	uint32_t moved = 0;	/* packets enqueued, retried or dequeued */
	uint64_t t_loop = stats_tsc(), t_enq, t_ctrl, t_deq, t_tx;

	struct ctrl_stats *cs = &container_of(conf, struct flow_conf,
			wt_thread)->cs;

	ctrl_stats_tick(cs, conf->sched_port, t_loop);

	/* RX → Scheduler enqueue */
	nb_pkt_rec = rte_ring_sc_dequeue_burst(conf->rx_ring, (void **)mbufs, burst_conf.ring_burst, NULL);

	if (likely(stats_on))
		cs->inst.loops++;
	if (likely(nb_pkt_rec)) {
		uint32_t nb_sent = rte_sched_port_enqueue(conf->sched_port, mbufs, nb_pkt_rec);
		APP_STATS_ADD(conf->stat.nb_drop, nb_pkt_rec - nb_sent);
		APP_STATS_ADD(conf->stat.nb_rx,  nb_pkt_rec);
		if (likely(stats_on)) {
			cs->inst.sched_enq += nb_pkt_rec;
			cs->inst.sched_drop += nb_pkt_rec - nb_sent;
		}
		moved += nb_pkt_rec;
	}
	t_enq = stats_tsc();

	/* ── TX path: drain pending ──────────────────────────── */
	for (int tc = 0; tc < RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++) {
		tc_counts[tc] = 0;
		uint16_t n = pending_peek(&pending[tc], mbufs, burst_conf.qos_dequeue);

		r_tried[tc] = n;
		r_sent[tc] = 0;
		if (n > 0) {
			uint64_t t0 = stats_tsc();
			uint16_t sent = rte_eth_tx_burst(conf->tx_port, TXQ(conf, tc), mbufs, n);
			uint64_t t1 = stats_tsc();
			r_sent[tc] = sent;
			moved += n;
			if (sent) {
				pending_consume_tracked(&pending[tc], &stats[tc], sent);
				APP_STATS_ADD(conf->stat.nb_tx, sent);
				if (likely(stats_on)) {
					stats[tc].cycles_retry += (t1 - t0);
					stats[tc].pkts_tx_total += sent;
				}
			}

		}

		/* STATS: occupancy snapshot */
		pstats_record_occupancy(&stats[tc], pending[tc].cnt);

		uint32_t used = pending[tc].cnt;
		uint32_t headroom = (used < pending_size) ? (pending_size - used) : 0;

		pq_left[tc] = used;
		if (ordered && used > 0)
			tc_ov[tc] = 0;	/* older packets still wait: keep order */
		else
			tc_ov[tc] = RTE_MIN(headroom, burst_conf.qos_dequeue);
	}
	t_ctrl = stats_tsc();


	/* ── Scheduler dequeue + fresh TX ───────────────────── */
	memcpy(tc_offer, tc_ov, sizeof(tc_offer));
	{
		uint64_t pmu_t[SCHED_PMU_N];

		sched_pmu_begin(&cs->pmu, pmu_t);
		rte_sched_port_dequeue_tc(conf->sched_port, pkts, burst_conf.qos_dequeue, tc_ov, tc_counts);
		sched_pmu_end(&cs->pmu, pmu_t);
	}
	t_deq = stats_tsc();

	for (int tc = 0; tc < RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++) {
		uint32_t f_sent = 0, dropped = 0;

		if (tc_counts[tc]) {
			uint64_t t0   = stats_tsc();
			uint16_t sent = rte_eth_tx_burst(conf->tx_port, TXQ(conf, tc), pkts[tc], tc_counts[tc]);
			uint64_t t1   = stats_tsc();

			if (likely(stats_on)) {
				stats[tc].cycles_tx     += (t1 - t0);
				stats[tc].pkts_tx_total += sent;
			}
			f_sent = sent;
			moved += tc_counts[tc];
			if (likely(stats_on) && sent && pq_left[tc] > 0)
				cs->tc[tc].overtakes += sent;

			if (unlikely(sent < tc_counts[tc])) {
				uint32_t pq_before = pending[tc].cnt;

				pending_enqueue_burst_tracked(&pending[tc], &stats[tc], &pkts[tc][sent], tc_counts[tc] - sent);
				dropped = (tc_counts[tc] - sent) -
					(uint32_t)(pending[tc].cnt - pq_before);
			}
			APP_STATS_ADD(conf->stat.nb_tx, sent);
		}

		/* PAB: B_cap is the free PQ space handed to the scheduler */
		ctrl_stats_decision(&cs->tc[tc], burst_conf.qos_dequeue,
				tc_offer[tc], tc_offer[tc], tc_counts[tc], r_tried[tc],
				r_sent[tc], r_sent[tc] + f_sent, dropped,
				pending[tc].cnt);
		if (likely(stats_on))
			cs->inst.sched_deq += tc_counts[tc];
	}
	t_tx = stats_tsc();

	if (likely(stats_on)) {
		cs->inst.cyc_enq += t_enq - t_loop;
		cs->inst.cyc_ctrl += t_ctrl - t_enq;
		cs->inst.cyc_deq += t_deq - t_ctrl;
		cs->inst.cyc_tx += t_tx - t_deq;
		if (moved)
			cs->inst.cyc_busy += t_tx - t_loop;
		else
			cs->inst.cyc_idle += t_tx - t_loop;
	}

	conf_idx++;
	if (confs[conf_idx] == NULL)
	conf_idx = 0;
     }
}

static void
app_mixed_thread_priobp_stats(struct thread_conf **confs)
{
	app_mixed_thread_pab(confs, false);
}

static void
app_mixed_thread_pab_op(struct thread_conf **confs)
{
	app_mixed_thread_pab(confs, true);
}

/* ---- mode: aggbp ---- */
static void
app_mixed_thread_aggbp(struct thread_conf **confs)
{
    struct rte_mbuf *mbufs[burst_conf.ring_burst];
    struct rte_mbuf *pending_mbufs[burst_conf.ring_burst];

    struct thread_conf *conf;
    int conf_idx = 0;

    // int has_pending[N_TC] = {0};
    bool has_pending = false;

    struct pending_q pending;
    // for (int i = 0; i < N_TC; i++)
	pending_init(&pending);

    while ((conf = confs[conf_idx])) {

        uint32_t nb_pkt_rec = 0;
        uint32_t nb_pkt_deq = 0;

        /* ============================================================
         * RX → Scheduler enqueue
         * ============================================================ */
        nb_pkt_rec = rte_ring_sc_dequeue_burst(conf->rx_ring,
                                               (void **)mbufs,
                                               burst_conf.ring_burst,
                                               NULL);

        if (likely(nb_pkt_rec)) {
            uint32_t nb_sent = rte_sched_port_enqueue(conf->sched_port,
                                                      mbufs, nb_pkt_rec);

            APP_STATS_ADD(conf->stat.nb_drop, nb_pkt_rec - nb_sent);
            APP_STATS_ADD(conf->stat.nb_rx,  nb_pkt_rec);
        }

        /* ============================================================
         * TX path
         * ============================================================ */
	if (pending.cnt) {
		uint16_t n = pending_peek(&pending, mbufs, burst_conf.qos_dequeue);
		
		uint16_t sent  = rte_eth_tx_burst(conf->tx_port, conf->txq_base, mbufs, n);
		
		if (sent) {
			pending_consume(&pending, sent);
			APP_STATS_ADD(conf->stat.nb_tx, sent);
		}
		// printf("Pending cnt: %d, sent %d\n",  pending.cnt, sent);
	}
		
	/* ============================================================
	*      * TX path – dequeue new only if no pending
	* ============================================================ */
	if (pending.cnt == 0) {
		
		nb_pkt_deq = rte_sched_port_dequeue(conf->sched_port, mbufs, burst_conf.qos_dequeue);
		
		uint16_t sent = 0;
		if (nb_pkt_deq) {
			sent = rte_eth_tx_burst(conf->tx_port, conf->txq_base, mbufs, nb_pkt_deq);
			
			if (sent < nb_pkt_deq) {
				for (uint16_t i = sent; i < nb_pkt_deq; i++)
					pending_enqueue(&pending, mbufs[i]);
			}
		
		APP_STATS_ADD(conf->stat.nb_tx, sent);
		}
		// printf("TX burst: tried %u, sent %u\n", nb_pkt_deq, sent);
	}



        /* Advance conf pointer */
        conf_idx++;
        if (confs[conf_idx] == NULL)
            conf_idx = 0;
    }
}
/* ---- mode: prioprop ---- */
static void
app_mixed_thread_prioprop(struct thread_conf **confs)
{
    struct rte_mbuf *mbufs[burst_conf.ring_burst];
    struct rte_mbuf *pending_mbufs[burst_conf.ring_burst];

    struct thread_conf *conf;
    int conf_idx = 0;

   struct rte_eth_dev_tx_buffer *buffer;

    while ((conf = confs[conf_idx])) {
	uint16_t nb_pkts = rte_ring_sc_dequeue_burst(conf->rx_ring, (void **)mbufs, burst_conf.ring_burst, NULL);
	if (likely(nb_pkts)) {
		int nb_sent = rte_sched_port_enqueue(conf->sched_port, mbufs, nb_pkts);

		APP_STATS_ADD(conf->stat.nb_drop, nb_pkts - nb_sent);
		APP_STATS_ADD(conf->stat.nb_rx, nb_pkts);
	}

	nb_pkts = rte_sched_port_dequeue(conf->sched_port, mbufs, burst_conf.qos_dequeue);

	if (likely(nb_pkts)) {
		for(int i = 0; i < nb_pkts; i++) {
			int tc = mbufs[i]->hash.sched.traffic_class;
			int tx_port = conf->tx_port;

			if (tc >= N_TC)
				tc = 1;
			int tx_queue = TXQ(conf, tc);
	
			buffer = tx_buffer[tx_port][tx_queue];
				
			rte_eth_tx_buffer(tx_port, tx_queue, buffer, mbufs[i]);
		}
	}

	conf_idx++;
	if (confs[conf_idx] == NULL)
		conf_idx = 0;
    }
}
/* ---- mode: rej (REJ, paper appendix) ---- */
/*
 * Outcome-based window W per TxQ, from transmission results only:
 *   B_cap = W (initially B_req = qos_dequeue)
 *   idle iteration (B_tx = 0):  W = B_req, s = 0
 *   partial transmit:           W = max(B_sent, REJ_MIN), s = 0
 *   full transmit:              after K (--rej-grow-streak) in a row,
 *                               W = min(W + A (--rej-add-step), B_req)
 */
uint32_t rej_add_step = REJ_ADD_STEP;
uint32_t rej_grow_streak = REJ_GROW_STREAK;

struct rej_state {
	uint32_t window;	/* W */
	uint32_t streak;	/* s: consecutive full transmits */
};

static inline void
rej_update(struct rej_state *r, uint32_t b_tx, uint32_t b_sent, uint32_t b_req)
{
	if (b_tx == 0) {
		r->window = b_req;
		r->streak = 0;
		return;
	}
	if (b_sent < b_tx) {
		r->window = RTE_MAX(b_sent, (uint32_t)REJ_MIN);
		r->streak = 0;
		return;
	}
	if (++r->streak >= rej_grow_streak) {
		r->window = RTE_MIN(r->window + rej_add_step, b_req);
		r->streak = 0;
	}
}

/* ---- shared loop for none, qbc, cbc, rej ---- */
/*
 * The controllers run per NIC TX queue; the scheduler and the retry
 * (pending) queues run per TC. With --txq-map pertc every TC has its own
 * queue and this is the per-TC loop of the paper. With --txq-map hplp the LP
 * TCs share queue 1: they share its budget, in TC order (lower TC first,
 * i.e. the scheduler's priority).
 *
 * Per iteration:
 *   1) B_cap of each queue from its controller (once, at its first TC)
 *   2) retry, per TC in order: up to the queue's remaining budget from the
 *      TC's pending queue; tried packets use up the queue's budget
 *   3) fresh budget of the TC: the queue's remaining budget, only if every
 *      retried packet was accepted (keeps FIFO order), capped by the free
 *      pending space and qos_dequeue
 *   4) dequeue all TCs; transmit fresh packets per TC in order, at most the
 *      queue's remaining budget. When TCs share a queue their offers overlap,
 *      so a lower TC may get more from the scheduler than is left: the excess
 *      is held in its pending queue (not offered to the NIC) and leaves first
 *      next time. Rejected fresh packets go to the pending queue (or are
 *      dropped when retry is off).
 *   5) controller update per queue with B_tx = all packets offered to the
 *      queue, B_sent = all accepted
 * With one TC per queue, steps 2-5 are exactly the former per-TC loop.
 * With retry, no packet is dropped after leaving the scheduler.
 */
enum ctrl_kind { CTRL_NONE, CTRL_QBC, CTRL_CBC, CTRL_REJ, CTRL_CBC_BQL };

#define N_SCHED_TC RTE_SCHED_TRAFFIC_CLASSES_PER_PIPE

static void
app_mixed_thread_ctrl(struct thread_conf **confs, enum ctrl_kind kind,
		bool retry)
{
	struct rte_mbuf *mbufs[burst_conf.ring_burst];
	struct thread_conf *conf;
	int conf_idx = 0;
	const uint32_t b_req = burst_conf.qos_dequeue;
	/* NONE has no budget: every TC may offer b_req, nothing is shared */
	const bool shared = kind != CTRL_NONE;
	/* CBC/BQL is CBC with an adaptive L */
	const bool bql = kind == CTRL_CBC_BQL;

	if (bql)
		kind = CTRL_CBC;
	/* CBC on the queue occupancy instead of completions (--cbc-src) */
	const bool occ = kind == CTRL_CBC && cbc_src_occ != 0;

	struct flow_conf *flow = container_of(confs[0], struct flow_conf, wt_thread);
	pending_tc_stats_t *stats = flow->tc_stats;

	struct pending_q pending[N_SCHED_TC];
	/* controller state per NIC TX queue */
	struct qbc_state qbc[N_TX_QUEUES];
	struct cbc_state cbc[N_TX_QUEUES];
	struct rej_state rej[N_TX_QUEUES];
	uint32_t q_cap[N_TX_QUEUES];	/* B_cap of the queue this iteration */
	uint32_t q_left[N_TX_QUEUES];	/* budget its TCs have not used yet */
	uint32_t q_btx[N_TX_QUEUES];	/* offered to the NIC this iteration */
	uint32_t q_sent[N_TX_QUEUES];	/* accepted by the NIC this iteration */
	int q_first[N_TX_QUEUES];	/* first TC of the queue, -1: unused */
	bool warned = false;

	const uint64_t poll_tsc = (rte_get_tsc_hz() * cbc_poll_us) / 1000000ULL;
	const uint64_t n_desc = ring_conf.tx_size;
	/* CBC limit L on outstanding packets per TxQ: L = min(--cbc-limit, N_desc) */
	const uint64_t cbc_l = (cbc_limit != 0 && cbc_limit < n_desc) ? cbc_limit : n_desc;
	/* CBC/BQL: completion granularity eps and the bounds of L, from what the
	 * PMD configured for the first TxQ (all TxQs share one tx_conf) */
	uint32_t bql_eps = 32, bql_min = 0, bql_max = (uint32_t)cbc_l;
	const uint64_t bql_hold_tsc = (rte_get_tsc_hz() * cbc_bql_hold_us) / 1000000ULL;

	if (bql && occ) {
		/* no software reclaim: L_max is the configured limit; the floor of
		 * 2 x Delta is applied once Delta is known */
		bql_max = (uint32_t)cbc_l;
		bql_min = RTE_MIN(cbc_bql_min, bql_max);
	} else if (bql) {
		struct rte_eth_txq_info qi;
		uint32_t free_thresh = 32;

		if (rte_eth_tx_queue_info_get(confs[0]->tx_port, confs[0]->txq_base,
				&qi) == 0) {
			if (qi.conf.tx_rs_thresh > 0)
				bql_eps = qi.conf.tx_rs_thresh;
			free_thresh = qi.conf.tx_free_thresh;
		}
		if (n_desc > (uint64_t)free_thresh + bql_eps)
			bql_max = (uint32_t)RTE_MIN(cbc_l, n_desc - free_thresh - bql_eps);
		bql_min = cbc_bql_min ? cbc_bql_min : 2 * bql_eps;
		bql_min = RTE_MIN(bql_min, bql_max);
	}

	struct rte_mbuf *tc_mbufs[N_SCHED_TC][burst_conf.qos_dequeue];
	struct rte_mbuf **pkts[N_SCHED_TC];
	uint32_t tc_counts[N_SCHED_TC];
	uint32_t tc_ov[N_SCHED_TC];
	/* tc_ov as offered: rte_sched_port_dequeue_tc() decrements tc_ov */
	uint32_t tc_offer[N_SCHED_TC];
	uint16_t r_tried[N_SCHED_TC];
	uint16_t r_sent[N_SCHED_TC];
	uint32_t tc_cap[N_SCHED_TC];
	uint32_t pq_left[N_SCHED_TC];	/* retry queue after the retry step */

	memset(qbc, 0, sizeof(qbc));
	/* --qbc-u0: known empty-queue reading, not learned */
	if (qbc_u0_fixed != 0)
		for (int q = 0; q < N_TX_QUEUES; q++) {
			qbc[q].u0 = qbc_u0_fixed;
			qbc[q].have_u0 = true;
		}
	memset(cbc, 0, sizeof(cbc));
	for (int q = 0; q < N_TX_QUEUES; q++) {
		cbc[q].limit = bql ? bql_max : (uint32_t)cbc_l;
		cbc[q].lowest_slack = UINT32_MAX;
	}
	for (int q = 0; q < N_TX_QUEUES; q++) {
		rej[q].window = b_req;
		rej[q].streak = 0;
	}
	for (int tc = 0; tc < N_SCHED_TC; tc++) {
		pending_init(&pending[tc]);
		pstats_reset(&stats[tc]);
		pkts[tc] = tc_mbufs[tc];
	}

	for (int i = 0; confs[i] != NULL; i++)
		ctrl_stats_init_gauges(&container_of(confs[i], struct flow_conf,
				wt_thread)->cs);

	if (occ && !bql)
		printf("CBC (occupancy): N_desc=%" PRIu64 " L=%" PRIu64 " on U' = U - U0, "
		       "eps %u x Delta, floor %u x Delta, no T_poll\n", n_desc, cbc_l,
		       cbc_occ_eps, cbc_occ_eps + 1);
	if (occ && bql)
		printf("CBC/BQL (occupancy): N_desc=%" PRIu64 " L in [max(%u, %u x Delta), %u] "
		       "eps %u x Delta, hold=%u us busy=%u, no T_poll\n", n_desc, bql_min,
		       cbc_occ_eps + 1, bql_max, cbc_occ_eps, cbc_bql_hold_us, cbc_bql_busy);
	if (kind == CTRL_CBC && !bql && !occ)
		printf("CBC: N_desc=%" PRIu64 " L=%" PRIu64 " T_poll=%u us\n", n_desc, cbc_l,
		       cbc_poll_us);
	if (bql && !occ)
		printf("CBC/BQL: N_desc=%" PRIu64 " L in [%u, %u] eps=%u T_poll=%u us "
		       "hold=%u us busy=%u\n", n_desc, bql_min, bql_max, bql_eps, cbc_poll_us,
		       cbc_bql_hold_us, cbc_bql_busy);
	if (kind == CTRL_QBC)
		printf("QBC: H=%s (%u) floor=%u steps of Delta\n",
		       cbc_limit ? "fixed" : "learned", cbc_limit, QBC_H_FLOOR_STEPS);
	if (kind == CTRL_REJ)
		printf("REJ: A=%u K=%u W_min=%u\n", rej_add_step, rej_grow_streak,
				(uint32_t)REJ_MIN);
	printf("retry of rejected packets: %s\n", retry ? "on" : "off (drop)");

	while ((conf = confs[conf_idx])) {
		struct ctrl_stats *cs = &container_of(conf, struct flow_conf,
				wt_thread)->cs;
		uint64_t t_loop = stats_tsc(), t_enq, t_ctrl, t_deq, t_tx;
		uint32_t moved;	/* packets enqueued, retried or dequeued */

		ctrl_stats_tick(cs, conf->sched_port, t_loop);
		moved = capacity_rx_to_sched(conf, mbufs, &cs->inst);
		t_enq = stats_tsc();

		for (int q = 0; q < N_TX_QUEUES; q++) {
			q_first[q] = -1;
			q_btx[q] = 0;
			q_sent[q] = 0;
		}

		uint64_t now = rte_rdtsc();
		for (int tc = 0; tc < N_SCHED_TC; tc++) {
			const int q = TCQ(tc);	/* queue inside the instance */

			/* 1) budget of the queue, at its first TC */
			if (q_first[q] < 0) {
				uint32_t cap;

				q_first[q] = tc;
				switch (kind) {
				case CTRL_QBC:
					cap = qbc_budget(&qbc[q], conf->tx_port,
							conf->txq_base + q, b_req,
							cbc_limit, &warned);
					break;
				case CTRL_CBC: {
					struct cbc_state *c = &cbc[q];

					if (occ) {
						struct qbc_state *s = &qbc[q];
						uint64_t t_fb = stats_tsc();
						bool ok = qbc_observe(s, conf->tx_port,
								conf->txq_base + q, &warned);

						if (likely(stats_on))
							cs->tc[tc].fb_cyc += stats_tsc() - t_fb;
						if (!ok) {
							cap = b_req;
							break;
						}
						/* no adaptation before Delta is known: a queue
						 * whose count never moved (cnxk: below one SQB,
						 * e.g. VoIP) would get eps = 2 and L cut to 2
						 * (E3_OCTEON_OCC_SMOKE, 7 Dec 2026); it keeps
						 * L_max until its count moves */
						if (bql && s->have_u0 && s->delta > 0)
							cbc_occ_bql_update(c, s, now, bql_min,
									bql_max, bql_hold_tsc,
									cbc_bql_busy != 0,
									&cs->tc[tc]);
						cap = qbc_cap(s, b_req, c->limit,
								cbc_occ_eps + 1);
						break;
					}

					/* CBC/BQL also polls an empty TxQ: an empty queue
					 * while packets are held back is what grows L */
					if ((c->q != c->c || (bql && c->limited)) &&
					    now - c->last_poll_tsc >= poll_tsc) {
						uint64_t t_fb = stats_tsc();
						int freed = c->q == c->c ? 0 :
							rte_eth_tx_done_cleanup(conf->tx_port,
								conf->txq_base + q, 0);

						if (likely(stats_on)) {
							cs->tc[tc].fb_cyc += rte_rdtsc() - t_fb;
							cs->tc[tc].polls++;
							if (freed > 0)
								cs->tc[tc].freed += (uint64_t)freed;
						}

						if (freed > 0) {
							c->c = RTE_MIN(c->c + (uint64_t)freed, c->q);
						} else if (unlikely(freed < 0 && !warned)) {
							printf("CBC: rte_eth_tx_done_cleanup(port %u, txq %d) "
							       "failed (%d): no completions, CBC will stall\n",
							       conf->tx_port, conf->txq_base + q, freed);
							warned = true;
						}
						if (bql)
							cbc_bql_poll(c, now, freed > 0 ? (uint32_t)freed : 0,
									bql_eps, bql_min, bql_max,
									bql_hold_tsc, cbc_bql_busy != 0,
									&cs->tc[tc]);
						c->last_poll_tsc = now;
					}
					uint64_t u = c->q - c->c;
					uint64_t b_cap = u < c->limit ? c->limit - u : 0;

					cap = (uint32_t)RTE_MIN(b_cap, (uint64_t)b_req);
					break;
				}
				case CTRL_REJ:
					cap = rej[q].window;
					break;
				default:
					cap = b_req;
					break;
				}
				q_cap[q] = cap;
				q_left[q] = cap;
			}
			if (kind == CTRL_CBC && likely(stats_on)) {
				if (occ) {
					/* outstanding = U', L as applied (floored) */
					const struct qbc_state *s = &qbc[q];

					cs->tc[tc].q_minus_c = s->have_u ?
						(int64_t)s->u : CS_UNSET;
					cs->tc[tc].l = s->h_valid ? (int64_t)s->h :
						(int64_t)cbc[q].limit;
					cs->tc[tc].u = s->have_u ? (int64_t)s->u : CS_UNSET;
					cs->tc[tc].u0 = s->have_u0 ? (int64_t)s->u0 : CS_UNSET;
					cs->tc[tc].delta = s->delta;
				} else {
					cs->tc[tc].q_minus_c = (int64_t)(cbc[q].q - cbc[q].c);
					cs->tc[tc].l = cbc[q].limit;
				}
			}

			/* the TC may use what its queue has left */
			const uint32_t cap = shared ? q_left[q] : q_cap[q];

			tc_cap[tc] = cap;

			/* 2) retry pending first */
			r_tried[tc] = 0;
			r_sent[tc] = 0;
			if (retry && pending[tc].cnt)
				r_sent[tc] = pending_retry_tx(conf, &stats[tc], &pending[tc],
						tc, cap, &r_tried[tc]);
			if (shared)
				q_left[q] -= r_tried[tc];
			moved += r_tried[tc];
			pq_left[tc] = pending[tc].cnt;

			/* 3) fresh budget */
			if (r_sent[tc] < r_tried[tc]) {
				tc_ov[tc] = 0;
			} else {
				uint32_t left = cap - r_tried[tc];

				if (retry)
					left = RTE_MIN(left,
						(uint32_t)(pending_size - pending[tc].cnt));
				tc_ov[tc] = RTE_MIN(left, b_req);
			}
		}

		t_ctrl = stats_tsc();
		memset(tc_counts, 0, sizeof(tc_counts));
		memcpy(tc_offer, tc_ov, sizeof(tc_offer));
		{
			uint64_t pmu_t[SCHED_PMU_N];

			sched_pmu_begin(&cs->pmu, pmu_t);
			rte_sched_port_dequeue_tc(conf->sched_port, pkts, b_req,
					tc_ov, tc_counts);
			sched_pmu_end(&cs->pmu, pmu_t);
		}
		t_deq = stats_tsc();

		for (int tc = 0; tc < N_SCHED_TC; tc++) {
			const int q = TCQ(tc);	/* queue inside the instance */
			/* 4) fresh transmit, within what the queue has left */
			uint32_t n = tc_counts[tc];
			uint32_t hold = 0;

			if (shared && n > q_left[q]) {
				hold = n - q_left[q];
				n = q_left[q];
			}

			uint32_t b_tx = r_tried[tc] + n;
			uint32_t sent = r_sent[tc];
			uint32_t dropped = 0;
			uint16_t pq_before = pending[tc].cnt;
			uint32_t f_rej = 0;

			if (n) {
				uint32_t f_sent = fresh_tx(conf, &stats[tc], &pending[tc],
						tc, pkts[tc], n, retry);

				f_rej = n - f_sent;
				sent += f_sent;
				if (likely(stats_on) && f_sent && pq_left[tc] > 0)
					cs->tc[tc].overtakes += f_sent;
			}
			if (hold)	/* shared queue only, so retry is on */
				pending_enqueue_burst_tracked(&pending[tc], &stats[tc],
						&pkts[tc][n], hold);
			/* packets that should have entered the PQ but did not */
			dropped = retry ? f_rej + hold - (uint32_t)(pending[tc].cnt -
					pq_before) : f_rej;
			if (shared)
				q_left[q] -= n;

			q_btx[q] += b_tx;
			q_sent[q] += sent;

			ctrl_stats_decision(&cs->tc[tc], b_req, tc_cap[tc], tc_offer[tc],
					tc_counts[tc], r_tried[tc], r_sent[tc], sent,
					dropped, pending[tc].cnt);
			moved += tc_counts[tc];
			if (likely(stats_on))
				cs->inst.sched_deq += tc_counts[tc];

			if (retry)
				pstats_record_occupancy(&stats[tc], pending[tc].cnt);
		}

		/* 5) controller update per queue; gauges go to its first TC */
		for (int q = 0; q < N_TX_QUEUES; q++) {
			if (q_first[q] < 0)
				continue;

			struct ctrl_tc_stats *ts = &cs->tc[q_first[q]];

			switch (kind) {
			case CTRL_QBC: {
				bool h_was = qbc[q].h_valid;
				uint32_t h_old = qbc[q].h;

				qbc_update(&qbc[q], q_btx[q], q_sent[q], q_cap[q]);
				if (unlikely(!stats_on))
					break;
				ts->h_lowered += h_was && qbc[q].h < h_old;
				ts->u = qbc[q].have_u ? (int64_t)qbc[q].u : CS_UNSET;
				ts->u0 = qbc[q].have_u0 ? (int64_t)qbc[q].u0 : CS_UNSET;
				ts->h = qbc[q].h_valid ? (int64_t)qbc[q].h : CS_UNSET;
				ts->delta = qbc[q].delta;
				break;
			}
			case CTRL_CBC:
				cbc[q].q += q_sent[q];
				/* occupancy: U0 is learned after the first accepted
				 * packet (see qbc_observe) */
				if (occ && q_sent[q] > 0)
					qbc[q].sent_any = true;
				if (bql) {
					/* limited: the budget was used up and was smaller
					 * than the request; a zero budget keeps the last
					 * state, since nothing was offered to tell */
					if (q_cap[q] > 0)
						cbc[q].hungry = q_left[q] == 0 && q_cap[q] < b_req;
					cbc[q].limited |= cbc[q].hungry;
				}
				break;
			case CTRL_REJ:
				if (likely(stats_on))
					ts->cuts += q_btx[q] > 0 && q_sent[q] < q_btx[q];
				rej_update(&rej[q], q_btx[q], q_sent[q], b_req);
				if (likely(stats_on))
					ts->w = rej[q].window;
				break;
			default:
				break;
			}
		}
		t_tx = stats_tsc();

		if (likely(stats_on)) {
			cs->inst.cyc_enq += t_enq - t_loop;
			cs->inst.cyc_ctrl += t_ctrl - t_enq;
			cs->inst.cyc_deq += t_deq - t_ctrl;
			cs->inst.cyc_tx += t_tx - t_deq;
			if (moved)
				cs->inst.cyc_busy += t_tx - t_loop;
			else
				cs->inst.cyc_idle += t_tx - t_loop;
		}

		conf_idx++;
		if (confs[conf_idx] == NULL)
			conf_idx = 0;
	}
}

/* none: uncoordinated, rejected packets are dropped (no retry) */
static void
app_mixed_thread_none(struct thread_conf **confs)
{
	app_mixed_thread_ctrl(confs, CTRL_NONE, false);
}

static void
app_mixed_thread_qbc(struct thread_conf **confs)
{
	app_mixed_thread_ctrl(confs, CTRL_QBC, true);
}

static void
app_mixed_thread_cbc(struct thread_conf **confs)
{
	app_mixed_thread_ctrl(confs, CTRL_CBC, true);
}

static void
app_mixed_thread_cbc_bql(struct thread_conf **confs)
{
	app_mixed_thread_ctrl(confs, CTRL_CBC_BQL, true);
}

static void
app_mixed_thread_rej(struct thread_conf **confs)
{
	app_mixed_thread_ctrl(confs, CTRL_REJ, true);
}

/* ---- mode selection (--mode) ---- */
enum mixed_mode mixed_mode = MIXED_MODE_DEFAULT;
uint32_t cbc_poll_us = CBC_POLL_US;
uint32_t cbc_limit;	/* --cbc-limit, 0: use N_desc */
uint32_t cbc_bql_hold_us = CBC_BQL_HOLD_US;	/* --cbc-bql-hold */
uint32_t cbc_bql_min;	/* --cbc-bql-min, 0: 2 x tx_rs_thresh */
uint32_t cbc_bql_busy;	/* --cbc-bql-busy */
uint32_t cbc_src_occ;	/* --cbc-src occupancy: CBC on U' instead of completions */
uint32_t qbc_u0_fixed;	/* --qbc-u0, 0: learn U0 */
uint32_t cbc_occ_eps = 3;	/* --cbc-occ-eps: reporting granularity, x Delta */

static const struct {
	const char *name;
	void (*fn)(struct thread_conf **confs);
	bool tc_stats;	/* fills flow->tc_stats (pending-queue table) */
} mixed_modes[MIXED_MODE_MAX] = {
	[MIXED_MODE_NONE]         = { "none",         app_mixed_thread_none,         true  },
	[MIXED_MODE_QBC]          = { "qbc",          app_mixed_thread_qbc,          true  },
	[MIXED_MODE_CBC]          = { "cbc",          app_mixed_thread_cbc,          true  },
	[MIXED_MODE_PRIOBP]       = { "priobp",       app_mixed_thread_priobp,       false },
	[MIXED_MODE_PRIOBP_STATS] = { "priobp_stats", app_mixed_thread_priobp_stats, true  },
	[MIXED_MODE_AGGBP]        = { "aggbp",        app_mixed_thread_aggbp,        false },
	[MIXED_MODE_PERTCDEQUEUE] = { "pertcdequeue", app_mixed_thread_pertcdequeue, false },
	[MIXED_MODE_PRIOPROP]     = { "prioprop",     app_mixed_thread_prioprop,     false },
	[MIXED_MODE_REJ]          = { "rej",          app_mixed_thread_rej,          true  },
	[MIXED_MODE_PAB_OP]       = { "pab_op",       app_mixed_thread_pab_op,       true  },
	[MIXED_MODE_CBC_BQL]      = { "cbc_bql",      app_mixed_thread_cbc_bql,      true  },
};

int
mixed_mode_parse(const char *name)
{
	for (int i = 0; i < MIXED_MODE_MAX; i++)
		if (strcasecmp(name, mixed_modes[i].name) == 0) {
			mixed_mode = (enum mixed_mode)i;
			return 0;
		}
	return -1;
}

const char *
mixed_mode_name(void)
{
	return mixed_modes[mixed_mode].name;
}

const char *
mixed_mode_list(void)
{
	return "none|qbc|cbc|cbc_bql|rej|priobp|priobp_stats|pab_op|aggbp|pertcdequeue|prioprop";
}

bool
mixed_mode_has_tc_stats(void)
{
	return mixed_modes[mixed_mode].tc_stats;
}

void
app_mixed_thread(struct thread_conf **confs)
{
	RTE_LOG(INFO, APP, "lcore %u: mixed thread mode '%s'\n",
		rte_lcore_id(), mixed_modes[mixed_mode].name);
	mixed_modes[mixed_mode].fn(confs);
}
