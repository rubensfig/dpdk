/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef _SCHED_PMU_H_
#define _SCHED_PMU_H_

/*
 * Hardware counters around rte_sched_port_dequeue_tc() (--sched-pmu), for
 * the cache part of the scheduler's cost per packet (ctrl_stats version 7).
 *
 * The worker lcore opens one perf event per counter for its own thread
 * (user space only) and reads them with rdpmc through the mmap'd control
 * page, so a read costs tens of cycles and no system call. Each dequeue_tc
 * call adds the counter deltas to ctrl_pmu_stats.v[]. The telemetry thread
 * also read()s the events, which gives the totals of the whole worker
 * thread (thread[]), so the scheduler share of e.g. the L1D misses is
 * v[i] / thread[i].
 *
 * Needs x86, kernel.perf_event_paranoid <= 2 (or root) and
 * /sys/bus/event_source/devices/cpu/rdpmc != 0. Opening fails with a
 * message and the run goes on without the counters.
 *
 * Overhead: 2 x SCHED_PMU_N rdpmc per call (about 150-300 cycles). The
 * reads sit outside rte_sched_port_dequeue_tc(): they show up in the loop
 * cycles (inst.cyc_deq) but not in the scheduler profile (sched.cyc_total).
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/perf_event.h>

#include <rte_common.h>
#include <rte_atomic.h>

enum {
	SCHED_PMU_CYCLES,
	SCHED_PMU_INSTR,
	SCHED_PMU_L1D_MISS,	/* L1D load misses */
	SCHED_PMU_LLC_MISS,	/* last-level cache load misses */
	SCHED_PMU_BR_MISS,	/* branch mispredictions */
	SCHED_PMU_N
};

static const char *const sched_pmu_name[SCHED_PMU_N] = {
	"cycles", "instructions", "l1d_miss", "llc_miss", "br_miss",
};

struct ctrl_pmu_stats {
	uint64_t calls;			/* dequeue_tc calls measured */
	uint64_t unsched;		/* reads with an event not on the PMU */
	uint64_t v[SCHED_PMU_N];	/* sum of the deltas inside dequeue_tc */
	/* writer-private */
	int fd[SCHED_PMU_N];
	struct perf_event_mmap_page *pc[SCHED_PMU_N];
	bool on;
};

/* --sched-pmu (args.c) */
extern bool sched_pmu;

static inline void
sched_pmu_attr(struct perf_event_attr *a, int i)
{
	memset(a, 0, sizeof(*a));
	a->size = sizeof(*a);
	a->exclude_kernel = 1;
	a->exclude_hv = 1;
	a->pinned = 1;
	switch (i) {
	case SCHED_PMU_CYCLES:
		a->type = PERF_TYPE_HARDWARE;
		a->config = PERF_COUNT_HW_CPU_CYCLES;
		break;
	case SCHED_PMU_INSTR:
		a->type = PERF_TYPE_HARDWARE;
		a->config = PERF_COUNT_HW_INSTRUCTIONS;
		break;
	case SCHED_PMU_L1D_MISS:
		a->type = PERF_TYPE_HW_CACHE;
		a->config = PERF_COUNT_HW_CACHE_L1D |
			(PERF_COUNT_HW_CACHE_OP_READ << 8) |
			(PERF_COUNT_HW_CACHE_RESULT_MISS << 16);
		break;
	case SCHED_PMU_LLC_MISS:
		a->type = PERF_TYPE_HW_CACHE;
		a->config = PERF_COUNT_HW_CACHE_LL |
			(PERF_COUNT_HW_CACHE_OP_READ << 8) |
			(PERF_COUNT_HW_CACHE_RESULT_MISS << 16);
		break;
	default:
		a->type = PERF_TYPE_HARDWARE;
		a->config = PERF_COUNT_HW_BRANCH_MISSES;
		break;
	}
}

static inline void
sched_pmu_close(struct ctrl_pmu_stats *p)
{
	for (int i = 0; i < SCHED_PMU_N; i++) {
		if (p->pc[i] != NULL)
			munmap(p->pc[i], (size_t)sysconf(_SC_PAGESIZE));
		if (p->fd[i] >= 0)
			close(p->fd[i]);
		p->pc[i] = NULL;
		p->fd[i] = -1;
	}
	p->on = false;
}

/* Called by the worker lcore itself (the events count its thread only). */
static inline void
sched_pmu_open(struct ctrl_pmu_stats *p, const char *who)
{
	memset(p, 0, sizeof(*p));
	for (int i = 0; i < SCHED_PMU_N; i++)
		p->fd[i] = -1;
	if (!sched_pmu)
		return;
#if defined(RTE_ARCH_X86)
	const size_t pg = (size_t)sysconf(_SC_PAGESIZE);

	for (int i = 0; i < SCHED_PMU_N; i++) {
		struct perf_event_attr a;

		sched_pmu_attr(&a, i);
		p->fd[i] = (int)syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
		if (p->fd[i] < 0) {
			printf("sched-pmu %s: perf_event_open(%s) failed: %s "
			       "(kernel.perf_event_paranoid <= 2 or root needed)\n",
			       who, sched_pmu_name[i], strerror(errno));
			sched_pmu_close(p);
			return;
		}
		p->pc[i] = mmap(NULL, pg, PROT_READ, MAP_SHARED, p->fd[i], 0);
		if (p->pc[i] == MAP_FAILED) {
			p->pc[i] = NULL;
			printf("sched-pmu %s: mmap(%s) failed: %s\n", who,
			       sched_pmu_name[i], strerror(errno));
			sched_pmu_close(p);
			return;
		}
		if (!p->pc[i]->cap_user_rdpmc) {
			printf("sched-pmu %s: rdpmc not allowed for %s "
			       "(/sys/bus/event_source/devices/cpu/rdpmc)\n", who,
			       sched_pmu_name[i]);
			sched_pmu_close(p);
			return;
		}
	}
	p->on = true;
	printf("sched-pmu %s: counting %d events around rte_sched_port_dequeue_tc\n",
	       who, SCHED_PMU_N);
#else
	printf("sched-pmu %s: x86 only, counters off\n", who);
#endif
}

#if defined(RTE_ARCH_X86)
static inline uint64_t
sched_pmu_rdpmc(uint32_t c)
{
	uint32_t lo, hi;

	asm volatile("rdpmc" : "=a" (lo), "=d" (hi) : "c" (c));
	return ((uint64_t)hi << 32) | lo;
}
#endif

/* Self-monitoring read (linux/perf_event.h, struct perf_event_mmap_page). */
static inline uint64_t
sched_pmu_read1(struct perf_event_mmap_page *pc, uint64_t *unsched)
{
#if defined(RTE_ARCH_X86)
	uint32_t seq, idx;
	uint64_t count;

	do {
		seq = pc->lock;
		rte_compiler_barrier();
		idx = pc->index;
		count = (uint64_t)pc->offset;
		if (likely(idx != 0)) {
			const uint16_t w = pc->pmc_width;
			int64_t pmc = (int64_t)sched_pmu_rdpmc(idx - 1);

			pmc <<= 64 - w;
			pmc >>= 64 - w;
			count += (uint64_t)pmc;
		} else {
			(*unsched)++;
		}
		rte_compiler_barrier();
	} while (pc->lock != seq);
	return count;
#else
	RTE_SET_USED(pc);
	RTE_SET_USED(unsched);
	return 0;
#endif
}

static inline void
sched_pmu_begin(struct ctrl_pmu_stats *p, uint64_t t[SCHED_PMU_N])
{
	if (likely(!p->on))
		return;
	for (int i = 0; i < SCHED_PMU_N; i++)
		t[i] = sched_pmu_read1(p->pc[i], &p->unsched);
}

static inline void
sched_pmu_end(struct ctrl_pmu_stats *p, const uint64_t t[SCHED_PMU_N])
{
	if (likely(!p->on))
		return;
	for (int i = 0; i < SCHED_PMU_N; i++)
		p->v[i] += sched_pmu_read1(p->pc[i], &p->unsched) - t[i];
	p->calls++;
}

/*
 * Totals of the whole worker thread since sched_pmu_open(), read() from any
 * thread. Returns false when the counters are off.
 */
static inline bool
sched_pmu_thread_totals(const struct ctrl_pmu_stats *p, uint64_t out[SCHED_PMU_N])
{
	if (!p->on)
		return false;
	for (int i = 0; i < SCHED_PMU_N; i++) {
		uint64_t v = 0;

		if (read(p->fd[i], &v, sizeof(v)) != (ssize_t)sizeof(v))
			return false;
		out[i] = v;
	}
	return true;
}

#endif /* _SCHED_PMU_H_ */
