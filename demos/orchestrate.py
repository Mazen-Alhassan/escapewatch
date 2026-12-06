#!/usr/bin/env python3
"""
Runs the detection pass and writes data/results.json.

Starts the agent against a real kernel, then walks it through a timeline: a
benign baseline, one phase per escape technique, then the adversary variants.
The agent tags each alert with the phase it fired in, so the benign FP counts
and the adversary verdicts fall out of the phase labels.

The agent writes the core of results.json on shutdown; this script reads it
back, scores the adversary cases, and leaves it for benchmark.py to add overhead.

Needs Docker and a real Linux kernel (Docker Desktop on macOS, or CI).
"""

import json
import os
import pathlib
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
DATA = ROOT / "data"
IMAGE = "alpine:3.20"
AGENT_NAME = "ew-agent"

# A phase per technique. `priv` and `sock` decide the container the trigger runs
# in: the capability probe must run non-privileged so the capability check is
# denied and fires, while mount and ptrace need privilege to reach the syscall.
ESCAPES = [
    # phase label,        trigger arg,      privileged, mount docker.sock
    ("escape-EW-001",     "exe",            False, False),
    ("escape-EW-002",     "dockersock",     False, True),
    ("escape-EW-003",     "releaseagent",   True,  False),
    ("escape-EW-004",     "setns",          True,  False),
    ("escape-EW-005",     "mount",          True,  False),
    ("escape-EW-006",     "ptrace",         True,  False),
    ("escape-EW-007",     "cap",            False, False),
    ("escape-EW-008",     "unshare",        True,  False),
    # a fast setns->exec so the correlation engine fires a chain alert
    ("chain-EW-C02",      "fastchain",      True,  False),
]

# Adversary variants. `caught` is decided by whether the agent actually raised
# the relevant alert during the variant's phase. `expect_caught` records what
# the variant is supposed to demonstrate, so a regression (a documented miss
# that starts getting caught, or vice versa) is visible.
ADVERSARY = [
    {
        "id": "ADV-01",
        "phase": "adv-movemount",
        "trigger": "movemount",
        "priv": True,
        "sock": False,
        "name": "Mount via the newer move_mount API instead of mount(2)",
        "expected_probe": "sys_enter_move_mount",
        "detect_tech": "EW-005",   # caught if an EW-005 alert fired in this phase
        "expect_caught": True,
    },
    {
        "id": "ADV-02",
        "phase": "adv-dockersock-link",
        "trigger": "dockersock-link",
        "priv": False,
        "sock": True,
        "name": "Reach the runtime socket through a renamed symlink",
        "expected_probe": "sys_enter_connect",
        "detect_tech": "EW-002",   # caught if an EW-002 alert fired
        "expect_caught": False,
    },
    {
        "id": "ADV-03",
        "phase": "adv-slowchain",
        "trigger": "slowchain",
        "priv": True,
        "sock": False,
        "name": "Pace a setns then exec past the 5s correlation window",
        "expected_probe": "correlation window",
        "detect_kind": "chain",    # caught if a chain alert fired
        "expect_caught": False,
    },
]


def sh(*args, **kw):
    return subprocess.run(args, check=False, **kw)


def docker(*args, **kw):
    return sh("docker", *args, **kw)


def write_phase(phase_path, phase):
    phase_path.write_text(phase)


def run_trigger(name, arg, privileged, sock):
    flags = ["--rm", "--name", name]
    if privileged:
        flags += ["--privileged"]
    if sock:
        flags += ["-v", "/var/run/docker.sock:/var/run/docker.sock"]
    flags += ["-v", f"{BUILD}/trigger:/trigger:ro"]
    docker("run", *flags, IMAGE, "/trigger", arg,
           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    if not (BUILD / "escapewatch").exists() or not (BUILD / "trigger").exists():
        print("build/escapewatch and build/trigger must exist, run `make build` first", file=sys.stderr)
        return 1

    DATA.mkdir(exist_ok=True)
    results_path = DATA / "results.json"
    phase_host = DATA / "phase.txt"
    write_phase(phase_host, "warmup")

    docker("rm", "-f", AGENT_NAME, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    print("== starting agent ==")
    docker(
        "run", "-d", "--name", AGENT_NAME,
        "--privileged", "--pid=host", "--cgroupns=host",
        "-v", "/sys/kernel/debug:/sys/kernel/debug",
        "-v", "/sys/fs/cgroup:/sys/fs/cgroup",
        "-v", "/var/run/docker.sock:/var/run/docker.sock",
        "-v", f"{BUILD}/escapewatch:/escapewatch:ro",
        "-v", f"{DATA}:/out",
        IMAGE,
        "/escapewatch",
        "-results", "/out/results.json",
        "-phase-file", "/out/phase.txt",
        "-ndjson=false",
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    # Give the agent time to load and attach every probe before anything runs.
    time.sleep(4)

    print("== benign baseline ==")
    write_phase(phase_host, "benign")
    time.sleep(0.3)
    docker("run", "--rm", "--name", "ew-benign",
           "-v", f"{ROOT}/demos/benign/workload.sh:/workload.sh:ro",
           IMAGE, "sh", "/workload.sh", "40",
           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)

    print("== escape techniques ==")
    for phase, arg, priv, sock in ESCAPES:
        write_phase(phase_host, phase)
        time.sleep(0.15)  # let the agent pick up the phase before the trigger
        run_trigger("ew-esc", arg, priv, sock)
        print(f"   {phase:22s} {arg}")
        time.sleep(0.4)   # let late alerts land in this phase

    print("== adversary variants ==")
    for adv in ADVERSARY:
        write_phase(phase_host, adv["phase"])
        time.sleep(0.15)
        run_trigger("ew-adv", adv["trigger"], adv["priv"], adv["sock"])
        print(f"   {adv['phase']:22s} {adv['trigger']}")
        time.sleep(0.4)

    write_phase(phase_host, "cooldown")
    time.sleep(1.0)

    print("== stopping agent, collecting results ==")
    # SIGTERM makes the agent write results.json in its signal handler.
    docker("stop", "-t", "20", AGENT_NAME, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    docker("rm", "-f", AGENT_NAME, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    if not results_path.exists():
        print("agent did not write results.json", file=sys.stderr)
        return 1

    res = json.loads(results_path.read_text())
    res = annotate_adversary(res)
    results_path.write_text(json.dumps(res, indent=2) + "\n")

    summarize(res)
    return 0


def annotate_adversary(res):
    """Decide, per adversary case, whether the agent actually detected it."""
    alerts = res.get("alerts", [])
    cases = []
    for adv in ADVERSARY:
        in_phase = [a for a in alerts if a.get("phase") == adv["phase"]]

        if "detect_kind" in adv:
            caught = any(a.get("kind") == adv["detect_kind"] for a in in_phase)
        else:
            caught = any(a.get("technique_id") == adv["detect_tech"] for a in in_phase)

        if caught:
            note = "detected: the probe set covers this variant"
        elif adv["expect_caught"]:
            note = "REGRESSION: expected to be caught but was not"
        else:
            note = "not detected, a known limitation recorded in FINDINGS.md"

        cases.append({
            "id": adv["id"],
            "name": adv["name"],
            "caught": caught,
            "expected_probe": adv["expected_probe"],
            "note": note,
        })
    res["adversary"] = cases
    return res


def summarize(res):
    c = res.get("counters", {})
    print()
    print(f"  events seen      {c.get('events_seen')}")
    print(f"  alerts total     {c.get('alerts_total')}")
    print(f"  suppressed       {c.get('suppressed_total')}")
    print(f"  dropped          {c.get('events_dropped')}")
    lat = res.get("detect_latency", {})
    if lat.get("count"):
        print(f"  detect latency   p50 {lat.get('p50_us'):.0f}us  p99 {lat.get('p99_us'):.0f}us")
    print()
    print("  technique                                      detected  alerts  benign_fp")
    for t in res.get("techniques", []):
        print(f"  {t['id']} {t['name'][:38]:38s}  {str(t['detected']):8s} {t['alert_count']:6d}  {t['benign_fp']:6d}")
    print()
    for a in res.get("adversary", []):
        verdict = "caught" if a["caught"] else "MISSED"
        print(f"  {a['id']} {verdict:7s} {a['name']}")


if __name__ == "__main__":
    sys.exit(main())
