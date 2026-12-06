#!/usr/bin/env python3
"""
Builds the hero: a plain terminal screenshot of the agent's console output.
The lines match what cmd/escapewatch actually prints (same format and colors as
agent/export/export.go), rebuilt from data/results.json so it stays honest.

    python report/hero_term.py data/results.json docs/hero.png
"""

import html
import json
import pathlib
import sys

# the colors the agent actually uses on the console (agent/export/export.go)
DIM = "#6f6f6f"
WHITE = "#e9e9e9"
ASH = "#8c8c8c"
EMBER = "#cc6437"
RED = "#e5534b"
AMBER = "#d69e47"
GREEN = "#7bbf6a"
BG = "#0c0c0c"

SEVCOL = {"critical": RED, "high": AMBER, "medium": EMBER, "low": ASH}


def esc(s):
    return html.escape(str(s))


def one_per_technique(alerts):
    """Pick one real detection per technique (plus any chain), in ts order.

    Benign-phase alerts are false positives, not detections, so they are not
    what the hero should show. They are excluded here; the FP count still lives
    in the report and FINDINGS.
    """
    real = [a for a in alerts if not str(a.get("phase", "")).startswith("benign")]

    def comm_of(a):
        ev = a.get("events") or [{}]
        return ev[-1].get("comm", "")

    # Prefer the alert driven by the escape trigger itself (comm=trigger) over
    # incidental container-init noise that trips the same rule, so the hero
    # shows the intended detection for each technique.
    def rank(a):
        return (0 if comm_of(a) == "trigger" else 1, a["ts"])

    seen = {}
    for a in sorted(real, key=rank):
        key = a["technique_id"]
        if a.get("kind") == "chain":
            key = "chain:" + key
        if key not in seen:
            seen[key] = a
    return sorted(seen.values(), key=lambda x: x["ts"])


def alert_block(a):
    sev = a["severity"]
    col = SEVCOL.get(sev, ASH)
    ts = a["ts"][11:23]
    cont = a.get("container") or {}
    where = cont.get("name") or cont.get("short_id") or "host"
    ev = a["events"][-1] if a.get("events") else {}
    comm = ev.get("comm", "?")
    pid = ev.get("pid", 0)
    probe = ev.get("probe", "?")
    lat = a.get("detect_latency_us", 0)
    note = a["notes"][0] if a.get("notes") else ""
    kind = ""
    if a.get("kind") == "chain" and a.get("chain"):
        kind = f'<span style="color:{EMBER}"> [chain {esc(a["chain"]["id"])}]</span>'

    lines = []
    lines.append(
        f'<span style="color:{DIM}">{ts}</span>  '
        f'<span style="color:{col}">{sev.upper():<8}</span>  '
        f'<span style="color:{WHITE}">{esc(a["technique_id"])}</span>  '
        f'<span style="color:{WHITE}">{esc(a["technique"])}</span>{kind}')
    lines.append(f'          <span style="color:{ASH}">container</span> <span style="color:{WHITE}">{esc(where)}</span>')
    if note:
        lines.append(f'          <span style="color:{ASH}">detail   </span> <span style="color:{DIM}">{esc(note)}</span>')
    lines.append(
        f'          <span style="color:{ASH}">process  </span> '
        f'pid={pid} comm={esc(comm)} probe={esc(probe)} latency={lat:.0f}us')
    return "\n".join(lines)


def render(res):
    run = res["run"]
    c = res["counters"]
    probes_attached = sum(1 for p in res["probes"] if p["attached"])
    detected = sum(1 for t in res["techniques"] if t["detected"])
    alerts = one_per_technique(res["alerts"])

    body = []
    # a real invocation line
    body.append(f'<span style="color:{GREEN}">mazen@lab</span>:<span style="color:#6a8fb5">~/escapewatch</span>$ '
                f'sudo ./escapewatch --duration 20s')
    body.append("")
    # banner (matches Console.Banner)
    body.append(f'<span style="color:{EMBER}">escapewatch</span>'
                f'<span style="color:{ASH}">  container escape detection, kernel side</span>')
    body.append(f'<span style="color:{DIM}">  kernel {esc(run["kernel"])} {esc(run["arch"])}   '
                f'{probes_attached} probes attached   {len(res["techniques"])} techniques</span>')
    body.append(f'<span style="color:{ASH}">  ' + "─" * 69 + '</span>')
    body.append("")
    for a in alerts:
        body.append(alert_block(a))
        body.append("")
    # run summary (matches the console tail)
    body.append(
        f'<span style="color:{ASH}">  run complete: {c["events_seen"]:,} events, '
        f'{c["alerts_total"]} alerts, {c["suppressed_total"]:,} suppressed, '
        f'{c["events_dropped"]} dropped, {run["duration_s"]:.1f}s</span>')
    body.append("")
    body.append(f'<span style="color:{GREEN}">mazen@lab</span>:<span style="color:#6a8fb5">~/escapewatch</span>$ '
                f'<span style="color:{WHITE}">█</span>')

    return TEMPLATE.replace("__BODY__", "\n".join(body)).replace("__BG__", BG)


TEMPLATE = """<!DOCTYPE html><html><head><meta charset="utf-8">
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&display=swap');
* { margin:0; padding:0; box-sizing:border-box; }
body { background:#1a1a1a; padding:26px; display:inline-block; }
.term { width:960px; background:__BG__; border-radius:7px; overflow:hidden;
        box-shadow:0 10px 40px rgba(0,0,0,0.5); }
.bar { height:30px; background:#232323; display:flex; align-items:center; padding:0 12px; gap:8px; }
.d { width:12px; height:12px; border-radius:50%; }
.t { margin-left:10px; color:#9a9a9a; font-family:'JetBrains Mono',monospace; font-size:12px; }
pre { font-family:'JetBrains Mono',monospace; font-size:13px; line-height:1.55;
      color:#cfcfcf; padding:18px 20px 20px; white-space:pre; overflow:hidden; }
</style></head><body>
<div class="term">
  <div class="bar">
    <span class="d" style="background:#ff5f56"></span>
    <span class="d" style="background:#ffbd2e"></span>
    <span class="d" style="background:#27c93f"></span>
    <span class="t">escapewatch &mdash; bash &mdash; 96&times;44</span>
  </div>
<pre>__BODY__</pre>
</div>
</body></html>"""


def main():
    res = json.loads(pathlib.Path(sys.argv[1]).read_text())
    out = pathlib.Path(sys.argv[2])
    html_path = out.with_suffix(".term.html")
    html_path.write_text(render(res))
    print(f"wrote {html_path}")


if __name__ == "__main__":
    main()
