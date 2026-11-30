/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * EnergyTracer integration: anchor.txt, capture window (control thread and
 * telemetry) and the per-tick events. See qos_et.h.
 */

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_log.h>
#include <rte_telemetry.h>
#include <rte_thread.h>
#include <rte_trace.h>

#include "main.h"
#include "qos_et.h"

/* the tracepoints are registered in qos_et_trace.c: a file that includes
 * rte_trace_point_register.h compiles every tracepoint call into a field
 * registration, so no event may be emitted from it */

/* ---- configuration ---- */
int32_t qos_et_start_ms = 5000;
uint32_t qos_et_dur_ms = 2000;
uint32_t qos_et_tick_us = 10;
char qos_et_pattern[256] = "qos.et.*";

/* ---- data-path state ---- */
volatile int qos_et_active;
uint64_t qos_et_tick_cyc;
struct qos_et_rx_state qos_et_rx[MAX_DATA_STREAMS];
struct qos_et_wt_state qos_et_wt[MAX_DATA_STREAMS];

/* ---- control state ---- */
#define ET_IDLE    0	/* waiting for traffic or a telemetry start */
#define ET_OPEN    1	/* window open */
#define ET_SAVED   2	/* window closed and trace saved */
#define ET_OFF     3	/* EAL trace not enabled */

static volatile int et_state = ET_OFF;
static char et_dir[PATH_MAX];		/* EAL --trace-dir */
static uint64_t et_open_tsc, et_close_tsc;
static uint32_t et_windows;
static rte_thread_t et_thread;
static pthread_mutex_t et_lock = PTHREAD_MUTEX_INITIALIZER;

#define ET_TSC_MASK ((1ULL << 48) - 1)	/* CTF event header timestamp */

void
qos_et_capture_argv(int argc, char **argv)
{
	const char *prefix = "--trace-dir=";
	size_t n = strlen(prefix);

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--") == 0)
			return;
		if (strncmp(argv[i], prefix, n) == 0) {
			snprintf(et_dir, sizeof(et_dir), "%s", argv[i] + n);
			return;
		}
		if (strcmp(argv[i], "--trace-dir") == 0 && i + 1 < argc) {
			snprintf(et_dir, sizeof(et_dir), "%s", argv[i + 1]);
			return;
		}
	}
}

int
qos_et_parse_pattern(const char *arg)
{
	if (arg == NULL || arg[0] == '\0' || strlen(arg) >= sizeof(qos_et_pattern))
		return -1;
	snprintf(qos_et_pattern, sizeof(qos_et_pattern), "%s", arg);
	return 0;
}

/* enable or disable every pattern of --et-pattern (comma separated) */
static int
et_patterns(bool enable)
{
	char buf[sizeof(qos_et_pattern)];
	char *save = NULL, *tok;
	int rc = 0;

	snprintf(buf, sizeof(buf), "%s", qos_et_pattern);
	for (tok = strtok_r(buf, ",", &save); tok != NULL;
			tok = strtok_r(NULL, ",", &save)) {
		int r = rte_trace_pattern(tok, enable);

		if (r < 0) {
			RTE_LOG(ERR, APP, "ET: %s %s failed: %d\n",
				enable ? "enable" : "disable", tok, r);
			rc = r;
		} else if (r == 0 && enable) {
			RTE_LOG(WARNING, APP, "ET: pattern %s matches no tracepoint "
				"(fast-path ethdev events need -Denable_trace_fp=true)\n", tok);
		}
	}
	return rc;
}

/* anchor.txt in EnergyTracer's format (gNB_power_aware.c), plus et_info.txt */
static void
et_write_anchor(void)
{
	struct timespec ts;
	uint64_t mono_raw_ns, tsc, tsc_hz = rte_get_tsc_hz();
	char path[PATH_MAX + 32];
	FILE *f;

	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
	tsc = rte_get_tsc_cycles() & ET_TSC_MASK;
	mono_raw_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;

	printf("TIME_ANCHOR qos_et mono_raw_ns=%" PRIu64 " tsc=%" PRIu64
	       " tsc_hz=%" PRIu64 "\n", mono_raw_ns, tsc, tsc_hz);
	if (et_dir[0] == '\0')
		return;
	mkdir(et_dir, 0755);

	snprintf(path, sizeof(path), "%s/anchor.txt", et_dir);
	f = fopen(path, "w");
	if (f != NULL) {
		fprintf(f, "mono_raw_ns=%" PRIu64 "\ntsc=%" PRIu64 "\ntsc_hz=%" PRIu64
			"\nlcore=%u\nport=%u\nnb_rx=0\n", mono_raw_ns, tsc, tsc_hz,
			rte_lcore_id() == LCORE_ID_ANY ? 0 : rte_lcore_id(),
			nb_pfc ? qos_conf[0].rx_port : 0);
		fclose(f);
	}

	snprintf(path, sizeof(path), "%s/et_info.txt", et_dir);
	f = fopen(path, "w");
	if (f != NULL) {
		fprintf(f, "tick_us=%u\npattern=%s\nstart_ms=%d\ndur_ms=%u\n"
			"mode=%s\nnb_pfc=%u\ntsc_hz=%" PRIu64 "\nstats_on=%d\n",
			qos_et_tick_us, qos_et_pattern, qos_et_start_ms, qos_et_dur_ms,
			mixed_mode_name(), nb_pfc, tsc_hz, stats_on ? 1 : 0);
		for (uint32_t i = 0; i < nb_pfc; i++)
			fprintf(f, "flow_%u=rx_port:%u,tx_port:%u,rx_core:%u,wt_core:%u,"
				"tx_core:%u\n", i, qos_conf[i].rx_port, qos_conf[i].tx_port,
				qos_conf[i].rx_core, qos_conf[i].wt_core, qos_conf[i].tx_core);
		fclose(f);
	}
}

static int
et_open(void)
{
	int rc = 0;

	pthread_mutex_lock(&et_lock);
	if (et_state != ET_IDLE && et_state != ET_SAVED) {
		pthread_mutex_unlock(&et_lock);
		return -EBUSY;
	}
	memset(qos_et_rx, 0, sizeof(qos_et_rx));
	memset(qos_et_wt, 0, sizeof(qos_et_wt));
	if (et_windows == 0)
		et_write_anchor();	/* one anchor per run, before the first event */
	if (et_patterns(true) < 0)
		rc = -EINVAL;
	et_open_tsc = rte_rdtsc();
	et_state = ET_OPEN;
	rte_smp_wmb();
	qos_et_active = 1;
	qos_et_trace_mark(rte_lcore_id(), QOS_ET_MARK_START, et_windows);
	et_windows++;
	pthread_mutex_unlock(&et_lock);
	RTE_LOG(INFO, APP, "ET: window %u open (tick %u us, %s)\n",
		et_windows, qos_et_tick_us, qos_et_pattern);
	return rc;
}

static int
et_close(void)
{
	int rc;

	pthread_mutex_lock(&et_lock);
	if (et_state != ET_OPEN) {
		pthread_mutex_unlock(&et_lock);
		return -EINVAL;
	}
	qos_et_trace_mark(rte_lcore_id(), QOS_ET_MARK_STOP, et_windows - 1);
	qos_et_active = 0;
	rte_smp_wmb();
	et_patterns(false);
	et_close_tsc = rte_rdtsc();
	rc = rte_trace_save();
	et_state = ET_SAVED;
	pthread_mutex_unlock(&et_lock);
	if (rc < 0)
		RTE_LOG(ERR, APP, "ET: rte_trace_save() failed: %d\n", rc);
	else
		RTE_LOG(INFO, APP, "ET: window closed after %.3f s, trace saved to %s\n",
			(double)(et_close_tsc - et_open_tsc) / rte_get_tsc_hz(),
			et_dir[0] ? et_dir : "(default trace dir)");
	printf("ET_TRACE_SAVED rc=%d\n", rc);
	fflush(stdout);
	return rc;
}

static uint64_t
rx_packets(void)
{
	uint64_t sum = 0;

	for (uint32_t i = 0; i < nb_pfc; i++) {
		struct rte_eth_stats st;

		if (rte_eth_stats_get(qos_conf[i].rx_port, &st) == 0)
			sum += st.ipackets;
	}
	return sum;
}

/* control thread: open the window --et-start-ms after the first packet */
static uint32_t
et_control(void *arg __rte_unused)
{
	if (qos_et_start_ms < 0)
		return 0;

	while (et_state == ET_IDLE && rx_packets() == 0)
		rte_delay_us_sleep(10000);
	if (et_state != ET_IDLE)
		return 0;		/* opened by telemetry meanwhile */
	RTE_LOG(INFO, APP, "ET: traffic seen, window opens in %d ms\n", qos_et_start_ms);
	rte_delay_us_sleep((unsigned int)qos_et_start_ms * 1000);
	if (et_open() < 0 && et_state != ET_OPEN)
		return 0;
	if (qos_et_dur_ms == 0)
		return 0;
	rte_delay_us_sleep(qos_et_dur_ms * 1000);
	et_close();
	return 0;
}

/* ---- telemetry ---- */

static const char *
et_state_name(void)
{
	switch (et_state) {
	case ET_IDLE: return "idle";
	case ET_OPEN: return "open";
	case ET_SAVED: return "saved";
	default: return "off";
	}
}

static int
tel_et(const char *cmd __rte_unused, const char *params __rte_unused,
		struct rte_tel_data *d)
{
	uint64_t hz = rte_get_tsc_hz();

	rte_tel_data_start_dict(d);
	rte_tel_data_add_dict_string(d, "state", et_state_name());
	rte_tel_data_add_dict_string(d, "dir", et_dir);
	rte_tel_data_add_dict_string(d, "pattern", qos_et_pattern);
	rte_tel_data_add_dict_uint(d, "tick_us", qos_et_tick_us);
	rte_tel_data_add_dict_int(d, "start_ms", qos_et_start_ms);
	rte_tel_data_add_dict_uint(d, "dur_ms", qos_et_dur_ms);
	rte_tel_data_add_dict_uint(d, "windows", et_windows);
	rte_tel_data_add_dict_uint(d, "tsc", rte_rdtsc());
	rte_tel_data_add_dict_uint(d, "tsc_hz", hz);
	rte_tel_data_add_dict_uint(d, "open_tsc", et_open_tsc);
	rte_tel_data_add_dict_uint(d, "close_tsc", et_close_tsc);
	return 0;
}

static int
tel_et_start(const char *cmd __rte_unused, const char *params __rte_unused,
		struct rte_tel_data *d)
{
	int rc = et_state == ET_OFF ? -ENOTSUP : et_open();

	rte_tel_data_start_dict(d);
	rte_tel_data_add_dict_int(d, "rc", rc);
	rte_tel_data_add_dict_string(d, "state", et_state_name());
	return 0;
}

static int
tel_et_stop(const char *cmd __rte_unused, const char *params __rte_unused,
		struct rte_tel_data *d)
{
	int rc = et_close();

	rte_tel_data_start_dict(d);
	rte_tel_data_add_dict_int(d, "rc", rc);
	rte_tel_data_add_dict_string(d, "state", et_state_name());
	return 0;
}

static int
tel_et_mark(const char *cmd __rte_unused, const char *params,
		struct rte_tel_data *d)
{
	int64_t id = params != NULL ? strtoll(params, NULL, 10) : 0;
	int open = et_state == ET_OPEN;

	if (open)
		qos_et_trace_mark(rte_lcore_id(), QOS_ET_MARK_USER, id);
	rte_tel_data_start_dict(d);
	rte_tel_data_add_dict_int(d, "id", id);
	rte_tel_data_add_dict_int(d, "traced", open);
	rte_tel_data_add_dict_uint(d, "tsc", rte_rdtsc());
	return 0;
}

/* ---- data path: emit (out of line, once per tick) ---- */

void
qos_et_emit_rx(uint32_t flow, struct qos_et_rx_state *s)
{
	const struct flow_conf *f = &qos_conf[flow];

	qos_et_trace_rx(rte_lcore_id(), flow, f->rx_port, s->polls, s->empty,
			s->pkts, f->cs.rx_ring_drop, (uint32_t)(s->pkts - s->pkts_last));
	s->pkts_last = s->pkts;
}

void
qos_et_emit_wt(uint32_t flow, const struct ctrl_stats *cs)
{
	uint64_t req = 0, cap = 0, tx = 0, sent = 0, stalls = 0;
	int64_t pq = 0, backlog = 0;

	for (int tc = 0; tc < CS_N_TC; tc++) {
		const struct ctrl_tc_stats *t = &cs->tc[tc];

		req += t->req;
		cap += t->cap;
		tx += t->tx;
		sent += t->sent;
		stalls += t->stalls;
		pq += t->pq > 0 ? t->pq : 0;
		backlog += t->backlog > 0 ? t->backlog : 0;
	}
	qos_et_trace_wt(rte_lcore_id(), flow, qos_conf[flow].tx_port,
			cs->inst.loops, cs->inst.sched_enq, cs->inst.sched_drop,
			cs->inst.sched_deq, cs->inst.cyc_busy, cs->inst.cyc_idle,
			req, cap, tx, sent, stalls, cs->tc[0].tx, cs->tc[0].sent,
			pq, backlog);
}

/* ---- init / shutdown ---- */

int
qos_et_init(void)
{
	int rc;

	if (!rte_trace_is_enabled()) {
		et_state = ET_OFF;
		return 0;
	}
	if (qos_et_tick_us == 0)
		qos_et_tick_us = 1;
	qos_et_tick_cyc = rte_get_tsc_hz() / 1000000 * qos_et_tick_us;

	/* EAL --trace enables its tracepoints from the start: the window does */
	rte_trace_pattern("*", false);
	et_state = ET_IDLE;

	rte_telemetry_register_cmd("/qos/et", tel_et,
		"EnergyTracer capture window state. No params");
	rte_telemetry_register_cmd("/qos/et_start", tel_et_start,
		"Open the EnergyTracer capture window. No params");
	rte_telemetry_register_cmd("/qos/et_stop", tel_et_stop,
		"Close the window and save the trace. No params");
	rte_telemetry_register_cmd("/qos/et_mark", tel_et_mark,
		"Emit a qos.et.mark event while the window is open. Params: id");

	rc = rte_thread_create_control(&et_thread, "qos-et", et_control, NULL);
	if (rc != 0)
		RTE_LOG(ERR, APP, "ET: control thread failed: %d\n", rc);
	RTE_LOG(INFO, APP, "ET: armed, dir %s, start %d ms after traffic, %u ms, "
		"tick %u us, pattern %s\n", et_dir[0] ? et_dir : "(default)",
		qos_et_start_ms, qos_et_dur_ms, qos_et_tick_us, qos_et_pattern);
	return rc;
}

void
qos_et_shutdown(void)
{
	if (et_state == ET_OPEN)
		et_close();
}
