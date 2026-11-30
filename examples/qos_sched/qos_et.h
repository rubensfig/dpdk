/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef _QOS_ET_H_
#define _QOS_ET_H_

/*
 * EnergyTracer integration (github.com/Meamarian/EnergyTracer).
 *
 * EnergyTracer joins three timelines on the TSC: DPDK trace events (CTF,
 * exported by dtracer.py), Linux power events (cpu_idle, cpu_frequency;
 * ltracer.py) and RAPL energy samples (ltracer.py). It needs from the
 * application:
 *   1) DPDK trace events, saved with rte_trace_save() into the EAL
 *      --trace-dir (dtracer.py reads the CTF directory below it),
 *   2) anchor.txt in that directory: one (CLOCK_MONOTONIC_RAW, TSC) pair,
 *      the TSC masked to the 48 bits of the CTF event header (the format of
 *      EnergyTracer's gNB_power_aware.c, read by dtracer.py and sync.py).
 *
 * The l3fwd-based gNB app traces every RX poll. qos_sched spins on several
 * lcores at line rate, so a per-poll trace fills the buffer in milliseconds.
 * Here every RX and worker lcore emits one summary event per tick
 * (--et-tick-us, default 10 us) while a capture window is open:
 *
 *   qos.et.rx    RX lcore:     polls, empty polls, packets, ring drops
 *   qos.et.wt    worker lcore: loop iterations, HQoS enqueue/dequeue, busy and
 *                idle cycles, and the transmit controller's request, budget,
 *                offered and accepted packets (all, and TC0 = HP alone),
 *                stalls, retry-queue and scheduler backlog
 *   qos.et.mark  window start/stop and marks sent over telemetry
 *                (/qos/et_mark,<id>), e.g. by the orchestrator when it changes
 *                the CPU frequency during a run
 *
 * Counters in qos.et.wt are the monotonic ctrl_stats counters (they need
 * stats on, i.e. no --no-stats); counters in qos.et.rx are monotonic from the
 * window start. Differencing two events of one lcore gives rates over the
 * tick, aligned with the energy samples and C/P-state events by sync.py.
 * The per-poll ethdev events (lib.ethdev.rx.burst.*, lib.ethdev.tx.burst)
 * can be added with --et-pattern for short windows; they need a DPDK build
 * with -Denable_trace_fp=true.
 *
 * Window control (control thread "qos-et"):
 *   --et-start-ms MS  open the window MS after the first packet is received
 *                     (rx port ipackets > 0); -1 = only by telemetry
 *   --et-dur-ms MS    close it after MS and save the trace (0 = only by
 *                     telemetry or at exit)
 *   telemetry         /qos/et (state), /qos/et_start, /qos/et_stop (saves),
 *                     /qos/et_mark,<id>
 * The trace is also saved on SIGINT/SIGTERM if the window is still open.
 *
 * Usage (EAL): --trace=qos.et.* --trace-dir=<run>/dpdk --trace-bufsz=64M
 *              --trace-mode=discard
 * Everything is off unless the EAL trace is enabled (--trace=...). At start
 * all tracepoints are disabled; only the window enables --et-pattern.
 */

#include <stdint.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_branch_prediction.h>
#include <rte_trace_point.h>

#include "main.h"

/* ---- tracepoints (slow-path class: emitted once per tick, not per poll) ---- */

RTE_TRACE_POINT(
	qos_et_trace_rx,
	RTE_TRACE_POINT_ARGS(uint32_t lcore, uint32_t flow, uint16_t port,
		uint64_t polls, uint64_t empty_polls, uint64_t pkts,
		uint64_t ring_drop, uint32_t nb_rx),
	rte_trace_point_emit_u32(lcore);
	rte_trace_point_emit_u32(flow);
	rte_trace_point_emit_u16(port);
	rte_trace_point_emit_u64(polls);
	rte_trace_point_emit_u64(empty_polls);
	rte_trace_point_emit_u64(pkts);
	rte_trace_point_emit_u64(ring_drop);
	rte_trace_point_emit_u32(nb_rx);	/* packets in this tick */
)

RTE_TRACE_POINT(
	qos_et_trace_wt,
	RTE_TRACE_POINT_ARGS(uint32_t lcore, uint32_t flow, uint16_t port,
		uint64_t loops, uint64_t sched_enq, uint64_t sched_drop,
		uint64_t sched_deq, uint64_t cyc_busy, uint64_t cyc_idle,
		uint64_t req, uint64_t cap, uint64_t tx, uint64_t sent,
		uint64_t stalls, uint64_t tx_hp, uint64_t sent_hp,
		int64_t pq, int64_t backlog),
	rte_trace_point_emit_u32(lcore);
	rte_trace_point_emit_u32(flow);
	rte_trace_point_emit_u16(port);
	rte_trace_point_emit_u64(loops);
	rte_trace_point_emit_u64(sched_enq);
	rte_trace_point_emit_u64(sched_drop);
	rte_trace_point_emit_u64(sched_deq);
	rte_trace_point_emit_u64(cyc_busy);
	rte_trace_point_emit_u64(cyc_idle);
	rte_trace_point_emit_u64(req);
	rte_trace_point_emit_u64(cap);
	rte_trace_point_emit_u64(tx);
	rte_trace_point_emit_u64(sent);
	rte_trace_point_emit_u64(stalls);
	rte_trace_point_emit_u64(tx_hp);
	rte_trace_point_emit_u64(sent_hp);
	rte_trace_point_emit_i64(pq);
	rte_trace_point_emit_i64(backlog);
)

RTE_TRACE_POINT(
	qos_et_trace_mark,
	RTE_TRACE_POINT_ARGS(uint32_t lcore, uint32_t kind, int64_t id),
	rte_trace_point_emit_u32(lcore);
	rte_trace_point_emit_u32(kind);	/* 1 start, 2 stop, 3 telemetry mark */
	rte_trace_point_emit_i64(id);
)

#define QOS_ET_MARK_START 1
#define QOS_ET_MARK_STOP  2
#define QOS_ET_MARK_USER  3

/* ---- configuration (args.c) ---- */
extern int32_t qos_et_start_ms;
extern uint32_t qos_et_dur_ms;
extern uint32_t qos_et_tick_us;
extern char qos_et_pattern[256];

/* ---- data-path state ---- */
extern volatile int qos_et_active;	/* window open */
extern uint64_t qos_et_tick_cyc;

struct qos_et_rx_state {
	uint64_t next;
	uint64_t polls;
	uint64_t empty;
	uint64_t pkts;
	uint64_t pkts_last;
} __rte_cache_aligned;

struct qos_et_wt_state {
	uint64_t next;
} __rte_cache_aligned;

extern struct qos_et_rx_state qos_et_rx[MAX_DATA_STREAMS];
extern struct qos_et_wt_state qos_et_wt[MAX_DATA_STREAMS];

/* argv scan before rte_eal_init (keeps the EAL --trace-dir for anchor.txt) */
void qos_et_capture_argv(int argc, char **argv);
/* after app_init: disables all tracepoints, starts the control thread */
int qos_et_init(void);
/* SIGINT/SIGTERM: save the trace if the window is still open */
void qos_et_shutdown(void);
int qos_et_parse_pattern(const char *arg);

void qos_et_emit_rx(uint32_t flow, struct qos_et_rx_state *s);
void qos_et_emit_wt(uint32_t flow, const struct ctrl_stats *cs);

/* RX lcore, once per poll */
static __rte_always_inline void
qos_et_rx_tick(struct thread_conf *conf, uint32_t nb_rx)
{
	if (likely(!qos_et_active))
		return;

	uint32_t flow = (uint32_t)(container_of(conf, struct flow_conf, rx_thread)
			- qos_conf);
	struct qos_et_rx_state *s = &qos_et_rx[flow];
	uint64_t now;

	s->polls++;
	s->empty += nb_rx == 0;
	s->pkts += nb_rx;
	now = rte_rdtsc();
	if (now < s->next)
		return;
	s->next = now + qos_et_tick_cyc;
	qos_et_emit_rx(flow, s);
}

/* worker lcore, once per loop iteration, after ctrl_stats_tick() */
static __rte_always_inline void
qos_et_wt_tick(struct thread_conf *conf, const struct ctrl_stats *cs)
{
	if (likely(!qos_et_active))
		return;

	uint32_t flow = (uint32_t)(container_of(conf, struct flow_conf, wt_thread)
			- qos_conf);
	uint64_t now = rte_rdtsc();

	if (now < qos_et_wt[flow].next)
		return;
	qos_et_wt[flow].next = now + qos_et_tick_cyc;
	qos_et_emit_wt(flow, cs);
}

#endif /* _QOS_ET_H_ */
