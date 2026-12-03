#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
Cost breakdown of rte_sched_port_dequeue_tc() from /qos/sched_prof.

Takes two records of one flow, INTERVAL seconds apart, and prints per call
and per dequeued packet:
  batch     requested / permitted / dequeued packets per call, and the
            share of calls in each histogram bin
  fixed     cycles per call outside the grinder loop (resync, early-exit
            checks, copy-out)
  walk      grinder steps, pipe and TC visits, bitmap scans per packet
  refusals  grinder_schedule() calls without a packet, by reason
  exits     why the calls ended
  pmu       (--sched-pmu) cycles, instructions, L1D/LLC misses per packet
            inside dequeue_tc, and the scheduler's share of the thread

Usage: sched_prof_report.py [-f FLOW] [-i INTERVAL] [-s SOCKET] [--json]
"""
import argparse
import json
import socket
import time

SOCK = "/var/run/dpdk/rte/dpdk_telemetry.v2"


def query(path, cmd):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.connect(path)
    s.recv(1024)  # greeting
    s.send(cmd.encode())
    out = json.loads(s.recv(1 << 20).decode())
    s.close()
    return out[cmd.split(",")[0]]


def bins(h):
    labels = [str(b) for b in range(64)] + ["64-127", "128-255", "256-511", ">=512"]
    return {labels[b]: v for b, v in enumerate(h) if v}


def diff(a, b):
    return {k: b[k] - a[k] for k in b if isinstance(b[k], int)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-f", "--flow", type=int, default=0)
    ap.add_argument("-i", "--interval", type=float, default=5.0)
    ap.add_argument("-s", "--socket", default=SOCK)
    ap.add_argument("--json", action="store_true", help="print the deltas as JSON")
    a = ap.parse_args()

    cmd = f"/qos/sched_prof,{a.flow}"
    r0 = query(a.socket, cmd)
    time.sleep(a.interval)
    r1 = query(a.socket, cmd)
    hz = query(a.socket, "/qos/scenario")["tsc_hz"]

    if not r1.get("sched_prof"):
        print("librte_sched built without -Dsched_prof=true: no scheduler profile")
        return
    s0, s1 = r0["sched"], r1["sched"]
    d = diff(s0, s1)
    for h in ("h_req", "h_permitted", "h_deq"):
        n = max(len(s0[h]), len(s1[h]))
        p0 = s0[h] + [0] * (n - len(s0[h]))
        p1 = s1[h] + [0] * (n - len(s1[h]))
        d[h] = [y - x for x, y in zip(p0, p1)]
    dt = (r1["tsc"] - r0["tsc"]) / hz

    out = {"flow": a.flow, "seconds": dt, "sched": d}
    if "pmu" in r0 and "pmu" in r1:
        p0, p1 = r0["pmu"], r1["pmu"]
        out["pmu"] = {
            "events": p1["events"],
            "calls": p1["calls"] - p0["calls"],
            "unsched": p1["unsched"] - p0["unsched"],
            "in_deq": [y - x for x, y in zip(p0["in_deq"], p1["in_deq"])],
            "thread": [y - x for x, y in zip(p0["thread"], p1["thread"])],
        }
    if a.json:
        print(json.dumps(out, indent=1))
        return

    calls, pk = max(d["calls"], 1), max(d["deq"], 1)
    loop = d["cyc_total"] - d["cyc_resync"] - d["cyc_allow"] - d["cyc_copy"]
    print(f"flow {a.flow}, {dt:.2f} s, {d['calls']} calls, {d['deq']} packets "
          f"({d['deq'] / dt / 1e6:.2f} Mpps), {d['calls_empty'] / calls:.1%} calls empty")
    print("\nbatch per call       req {:.1f}  permitted {:.1f}  deq {:.1f}".format(
        d["req"] / calls, d["permitted"] / calls, d["deq"] / calls))
    for h in ("h_permitted", "h_deq"):
        top = sorted(bins(d[h]).items(), key=lambda kv: -kv[1])[:8]
        print(f"  {h:12s} " + "  ".join(f"{k}:{v / calls:.1%}" for k, v in top))

    print("\ncycles               per call   per packet")
    for name, v in (("total", d["cyc_total"]), ("grinder loop", loop),
                    ("resync", d["cyc_resync"]), ("early-exit checks", d["cyc_allow"]),
                    ("copy-out", d["cyc_copy"])):
        print(f"  {name:18s} {v / calls:9.1f}  {v / pk:9.1f}")
    print(f"  fixed (resync+checks+copy) share: "
          f"{(d['cyc_total'] - loop) / max(d['cyc_total'], 1):.1%}")

    print("\nwalk                 per call   per packet")
    for k in ("steps", "st_pipe", "st_tcqa", "st_mbuf", "st_read", "pipe_visits",
              "pipe_idle", "pcache_hits", "bmp_scans", "bmp_empty", "pipe_collide",
              "tc_visits", "pipe_exhaust", "subport_exc", "elig_skip", "elig_guard", "allow_checks"):
        print(f"  {k:18s} {d[k] / calls:9.2f}  {d[k] / pk:9.3f}")
    print("  cycles per grinder step: {:.1f}".format(loop / max(d["steps"], 1)))

    print("\nschedule attempts    per packet")
    for k in ("sched_try", "rej_lp_quantum", "rej_budget", "rej_credits"):
        print(f"  {k:18s} {d[k] / pk:9.3f}")

    print("\nexits                share of calls")
    for k in ("exit_entry", "exit_full", "exit_budget", "exit_idle", "exit_lap"):
        print(f"  {k:18s} {d[k] / calls:9.1%}")

    if "pmu" in out:
        p = out["pmu"]
        print(f"\npmu (in dequeue_tc)  per packet   share of thread  "
              f"[{p['unsched']} unscheduled reads]")
        for name, v, t in zip(p["events"], p["in_deq"], p["thread"]):
            print(f"  {name:18s} {v / pk:9.2f}   {v / max(t, 1):9.1%}")
        ins = p["in_deq"][p["events"].index("instructions")]
        cyc = p["in_deq"][p["events"].index("cycles")]
        print(f"  IPC {ins / max(cyc, 1):.2f}")


if __name__ == "__main__":
    main()
