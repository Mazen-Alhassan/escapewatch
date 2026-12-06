#!/usr/bin/env python3
"""
Overhead benchmark.

Headline number: what one probe costs a hooked syscall. A container runs
millions of openat calls in a tight loop, timed on one monotonic clock, with the
agent off and then on. Every open hits the openat tracepoint and the
security_file_open kprobe, so the difference in ns/call is the probe cost.

A CPU-bound loop is used on purpose. A shared macOS VM swings ~20% run to run on
HTTP throughput, enough to show the agent making things "faster", so a throughput
number there is meaningless. The loop cancels that.

Also grabbed, as directional-only numbers: agent CPU under a real HTTP load and
that load's throughput. Everything gets merged into the `overhead` field of
data/results.json, as-is.
"""

import json
import pathlib
import statistics
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
DATA = ROOT / "data"
IMAGE = "alpine:3.20"
SERVER = "ew-bench-server"
AGENT = "ew-agent-bench"

SYSCALL_COUNT = 3_000_000
PAIRED_ROUNDS = 6
HTTP_SECONDS = 8
CONCURRENCY = 40
OPENS_PER_REQ = 24


def docker(*args, **kw):
    return subprocess.run(["docker", *args], check=False, **kw)


def start_agent():
    docker("run", "-d", "--name", AGENT,
           "--privileged", "--pid=host", "--cgroupns=host",
           "-v", "/sys/kernel/debug:/sys/kernel/debug",
           "-v", "/sys/fs/cgroup:/sys/fs/cgroup",
           "-v", "/var/run/docker.sock:/var/run/docker.sock",
           "-v", f"{BUILD}/escapewatch:/escapewatch:ro",
           IMAGE, "/escapewatch", "-ndjson=false", "-quiet",
           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)  # let every probe attach


def stop_agent():
    docker("rm", "-f", AGENT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def syscall_once():
    p = docker("run", "--rm", "-v", f"{BUILD}/bench:/bench:ro", IMAGE,
               "/bench", "syscall", str(SYSCALL_COUNT),
               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return json.loads(p.stdout.strip().splitlines()[-1])["ns_per_op"]


def paired_rounds():
    """Interleave agent off/on measurements so slow baseline drift cancels.

    Each round measures the workload with the agent off, then starts the agent
    and measures again, then stops it. The two readings in a round are seconds
    apart, so the monotonic warmup/frequency drift that ruins block-vs-block
    comparison is nearly identical in both and subtracts out of on - off. The
    per-call cost is the median of the paired deltas.
    """
    deltas, offs, ons = [], [], []
    for r in range(PAIRED_ROUNDS):
        off = syscall_once()
        start_agent()
        on = syscall_once()
        stop_agent()
        deltas.append(on - off)
        offs.append(off)
        ons.append(on)
        print(f"  round {r+1}: off {off:.0f}  on {on:.0f}  delta {on-off:+.0f} ns")
        time.sleep(1)
    return {
        "delta_ns": statistics.median(deltas),
        "off_ns": statistics.median(offs),
        "on_ns": statistics.median(ons),
        "delta_spread": max(deltas) - min(deltas),
    }


def cpu_sampler(container, seconds, box):
    samples = []
    end = time.time() + seconds
    while time.time() < end:
        p = docker("stats", "--no-stream", "--format", "{{.CPUPerc}}", container,
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        try:
            samples.append(float(p.stdout.strip().rstrip("%")))
        except ValueError:
            pass
    box["cpu"] = statistics.mean(samples) if samples else 0.0


def http_load(server_ip):
    p = docker("run", "--rm", "-v", f"{BUILD}/bench:/bench:ro", IMAGE,
               "/bench", "load", f"http://{server_ip}:8080/",
               str(CONCURRENCY), str(HTTP_SECONDS),
               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return json.loads(p.stdout.strip().splitlines()[-1])


def container_ip(name):
    p = docker("inspect", "-f",
               "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name,
               stdout=subprocess.PIPE, text=True)
    return p.stdout.strip()


def main():
    if not (BUILD / "bench").exists() or not (BUILD / "escapewatch").exists():
        print("build/bench and build/escapewatch must exist, run `make build` first", file=sys.stderr)
        return 1

    docker("rm", "-f", SERVER, AGENT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # global warmup so the first paired round is not measuring cold-start
    print("== warmup ==")
    syscall_once()
    syscall_once()

    # ---- primary: per-syscall probe cost, paired interleaving ----
    print("== per-syscall cost, paired off/on rounds ==")
    pr = paired_rounds()
    baseline = pr["off_ns"]
    per_call_ns = pr["delta_ns"]
    overhead_pct = per_call_ns / baseline * 100
    drift = pr["delta_spread"] / baseline * 100

    # ---- secondary: agent CPU + workload throughput under real HTTP load ----
    print(f"\n== http workload ({OPENS_PER_REQ} opens/request) ==")
    docker("run", "-d", "--name", SERVER, "-e", f"OPENS={OPENS_PER_REQ}",
           "-v", f"{BUILD}/bench:/bench:ro",
           IMAGE, "/bench", "serve", ":8080",
           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    ip = container_ip(SERVER)
    http_load(ip)  # warm up
    base_http = http_load(ip)

    start_agent()
    agent_box = {}
    at = threading.Thread(target=cpu_sampler, args=(AGENT, HTTP_SECONDS, agent_box))
    at.start()
    on_http = http_load(ip)
    at.join()
    agent_cpu = round(agent_box.get("cpu", 0.0), 2)
    stop_agent()
    docker("rm", "-f", SERVER, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    rps_delta = (base_http["rps"] - on_http["rps"]) / base_http["rps"] * 100

    overhead = {
        "primary_metric": "per-syscall probe cost on openat",
        "method": f"CPU-bound loop, {SYSCALL_COUNT} openat/rep, {PAIRED_ROUNDS} paired off/on rounds, median of deltas",
        "openat_baseline_ns": round(baseline, 1),
        "openat_with_agent_ns": round(pr["on_ns"], 1),
        "probe_cost_ns_per_call": round(per_call_ns, 1),
        "probe_cost_pct": round(overhead_pct, 1),
        "paired_delta_spread_ns": round(pr["delta_spread"], 1),
        "agent_cpu_pct_under_http_load": agent_cpu,
        "http_workload": f"{OPENS_PER_REQ} opens/request, {CONCURRENCY} clients",
        "http_baseline_rps": round(base_http["rps"], 1),
        "http_with_agent_rps": round(on_http["rps"], 1),
        "http_throughput_delta_pct": round(rps_delta, 1),
        "http_note": "throughput delta is directional only; VM run-to-run variance exceeds it",
    }

    print()
    print(f"  per-syscall probe cost   {per_call_ns:+.0f} ns/openat  ({overhead_pct:+.1f}% of a bare openat)")
    print(f"  paired delta spread      {pr['delta_spread']:.0f} ns across rounds")
    print(f"  agent cpu under load     {agent_cpu:.2f}%")
    print(f"  http throughput delta    {rps_delta:+.1f}% (directional)")

    results_path = DATA / "results.json"
    if results_path.exists():
        res = json.loads(results_path.read_text())
        res["overhead"] = overhead
        results_path.write_text(json.dumps(res, indent=2) + "\n")
        print(f"\n  merged into {results_path}")
    else:
        (DATA / "overhead.json").write_text(json.dumps(overhead, indent=2) + "\n")
        print("\n  results.json not found, wrote data/overhead.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
