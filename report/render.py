#!/usr/bin/env python3
"""
Renders data/results.json into report.html (the interactive report for GitHub
Pages). Generated from the same results.json as the hero, so changing the
numbers changes the report too.

Styling follows the project's Ciridae look: black canvas, condensed uppercase
type, hairline borders, no shadows, ember-rust accent only.
"""

import html
import json
import pathlib
import sys

# Ciridae palette
VOID = "#0b0b0b"
ABYSS = "#050505"
CHARCOAL = "#16191a"
CARD = "#1c1f20"
HAIR = "#2b2f30"
WHITE = "#ffffff"
ASH = "#cecece"
MUTE = "#8b8f90"
EMBER = "#cc6437"
# Functional severity encoding, kept to hairline strokes not fills. Ember is the
# most severe note; the others step down in temperature.
SEV = {
    "critical": "#cc6437",
    "high": "#c98a52",
    "medium": "#b9b087",
    "low": "#8b8f90",
}


def esc(s):
    return html.escape(str(s))


def load(path):
    return json.loads(pathlib.Path(path).read_text())


def num(v, suffix="", d=0):
    if v is None:
        return "n/a"
    if d == 0:
        return f"{v:,.0f}{suffix}"
    return f"{v:,.{d}f}{suffix}"


# --------------------------------------------------------------------------
# Timeline chart
# --------------------------------------------------------------------------

def timeline_svg(buckets, width=1240, height=190):
    if not buckets:
        return "<div class='muted'>no timeline</div>"

    pad_l, pad_r, pad_t, pad_b = 8, 8, 14, 26
    iw = width - pad_l - pad_r
    ih = height - pad_t - pad_b

    n = len(buckets)
    max_ev = max((b["events"] for b in buckets), default=1) or 1

    # phase regions: contiguous runs of the same phase
    regions = []
    start = 0
    for i in range(1, n + 1):
        if i == n or buckets[i]["phase"] != buckets[start]["phase"]:
            regions.append((start, i, buckets[start]["phase"]))
            start = i

    def x(i):
        return pad_l + iw * i / max(n - 1, 1)

    def y(v):
        return pad_t + ih * (1 - v / max_ev)

    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" preserveAspectRatio="xMidYMid meet" '
             f'font-family="\'Roboto Mono\', monospace" role="img">']

    # phase bands, with label collision avoidance so short adjacent phases do
    # not print overlapping text
    last_label_end = -1e9
    for s, e, phase in regions:
        if phase in ("idle", "warmup", "cooldown"):
            continue
        x0, x1 = x(s), x(e - 1)
        is_escape = phase.startswith("escape") or phase.startswith("chain") or phase.startswith("adv")
        fill = "rgba(204,100,55,0.05)" if is_escape else "rgba(206,206,206,0.03)"
        parts.append(f'<rect x="{x0:.1f}" y="{pad_t}" width="{max(x1-x0,2):.1f}" height="{ih}" fill="{fill}"/>')
        label = phase.replace("escape-", "").replace("adv-", "adv:").replace("chain-", "")
        cx = (x0 + x1) / 2
        est_w = len(label) * 5.4  # rough label width at 8.5px mono
        if e - s > 1 and cx - est_w / 2 > last_label_end + 6:
            parts.append(
                f'<text x="{cx:.1f}" y="{height-9}" fill="{MUTE}" font-size="8.5" '
                f'text-anchor="middle" letter-spacing="0.5">{esc(label.upper())}</text>')
            last_label_end = cx + est_w / 2

    # baseline axis
    parts.append(f'<line x1="{pad_l}" y1="{pad_t+ih}" x2="{width-pad_r}" y2="{pad_t+ih}" stroke="{HAIR}" stroke-width="1"/>')

    # event area (ash) as a thin filled ridge
    pts = " ".join(f"{x(i):.1f},{y(b['events']):.1f}" for i, b in enumerate(buckets))
    area = f"{pad_l},{pad_t+ih} " + pts + f" {width-pad_r},{pad_t+ih}"
    parts.append(f'<polygon points="{area}" fill="rgba(206,206,206,0.08)"/>')
    parts.append(f'<polyline points="{pts}" fill="none" stroke="{ASH}" stroke-width="1" opacity="0.5"/>')

    # alert markers (ember stems with a cap), colored by severity
    first_alert = True
    for i, b in enumerate(buckets):
        if b["alerts"] <= 0:
            continue
        col = SEV.get(b.get("max_sev") or "medium", EMBER)
        xi = x(i)
        parts.append(f'<line x1="{xi:.1f}" y1="{pad_t}" x2="{xi:.1f}" y2="{pad_t+ih}" stroke="{col}" stroke-width="1.4"/>')
        parts.append(f'<circle cx="{xi:.1f}" cy="{pad_t+4}" r="3" fill="{col}"/>')
        if first_alert:
            first_alert = False

    return "\n".join(parts) + "\n</svg>"


# --------------------------------------------------------------------------
# Hero
# --------------------------------------------------------------------------

def counter(label, value, sub=""):
    subhtml = f'<div class="ct-sub">{esc(sub)}</div>' if sub else ""
    return f'''<div class="counter">
      <div class="ct-val">{value}</div>
      <div class="ct-lab">{esc(label)}</div>
      {subhtml}
    </div>'''


def coverage_rows(techs):
    rows = []
    for t in techs:
        det = "yes" if t["detected"] else "no"
        det_cls = "yes" if t["detected"] else "no"
        fp = t["benign_fp"]
        fp_cls = "fp-zero" if fp == 0 else "fp-nonzero"
        lat = ""
        if t.get("latency") and t["latency"].get("count"):
            lat = f'{t["latency"]["p50_us"]:.0f}'
        sev = t["severity"]
        rows.append(f'''<tr>
          <td class="tid">{esc(t["id"])}</td>
          <td class="tname">{esc(t["name"])}</td>
          <td class="mono probe">{esc(t["probe"])}</td>
          <td class="sev"><span class="dot" style="background:{SEV.get(sev,MUTE)}"></span>{esc(sev)}</td>
          <td class="det {det_cls}">{det}</td>
          <td class="mono lat">{lat}</td>
          <td class="mono {fp_cls}">{fp}</td>
        </tr>''')
    return "\n".join(rows)


def render(res):
    run = res["run"]
    c = res["counters"]
    lat = res["detect_latency"]
    techs = res["techniques"]
    chains = res.get("chains", [])
    ov = res.get("overhead") or {}
    adv = res.get("adversary", [])

    detected = sum(1 for t in techs if t["detected"])
    total_tech = len(techs)
    total_fp = sum(t["benign_fp"] for t in techs)
    probes_attached = sum(1 for p in res["probes"] if p["attached"])

    agent_cpu = ov.get("agent_cpu_pct_under_http_load")
    per_syscall = ov.get("probe_cost_ns_per_call")

    # headline number
    headline_big = f"{detected}"
    headline_rest = f"/ {total_tech} escape techniques detected"

    counters = "".join([
        counter("probes active", f'<span class="mono">{probes_attached}</span>'),
        counter("techniques", f'<span class="mono">{detected}/{total_tech}</span>'),
        counter("mean detection", f'<span class="mono">{lat.get("mean_us",0):.0f}</span><span class="unit">µs</span>',
                f'p50 {lat.get("p50_us",0):.0f}µs / p99 {lat.get("p99_us",0):.0f}µs'),
        counter("agent cpu under load", f'<span class="mono">{agent_cpu if agent_cpu is not None else "n/a"}</span><span class="unit">%</span>',
                f'{num(per_syscall,"ns",0)}/openat probe cost' if per_syscall else ""),
    ])

    chart = timeline_svg(res.get("timeline", []))

    # chain + adversary strip
    chain_fired = [ch for ch in chains if ch["detected"]]
    chain_txt = ", ".join(ch["id"] for ch in chain_fired) or "none in this run"
    adv_caught = sum(1 for a in adv if a["caught"])
    adv_total = len(adv)

    cov = coverage_rows(techs)

    dropped_note = ""
    if c.get("events_dropped", 0) > 0:
        dropped_note = f' · {c["events_dropped"]} events dropped'

    # full report extras
    filters = c.get("suppressed_by_filter", {})
    filter_rows = "\n".join(
        f'<tr><td class="mono">{esc(k)}</td><td class="mono num">{v:,}</td></tr>'
        for k, v in sorted(filters.items(), key=lambda kv: -kv[1])
    )

    adv_rows = "\n".join(
        f'''<tr>
          <td class="mono">{esc(a["id"])}</td>
          <td>{esc(a["name"])}</td>
          <td class="det {'yes' if a['caught'] else 'no'}">{"caught" if a["caught"] else "missed"}</td>
          <td class="muted">{esc(a["note"])}</td>
        </tr>''' for a in adv
    )

    probe_rows = "\n".join(
        f'''<tr>
          <td class="mono">{esc(p["probe"])}</td>
          <td class="mono muted">{esc(p["target"])}</td>
          <td class="det {'yes' if p['attached'] else 'no'}">{"attached" if p["attached"] else "failed"}</td>
          <td class="mono num">{p["events"]:,}</td>
        </tr>''' for p in res["probes"]
    )

    ovbase = ov.get("openat_baseline_ns")
    ovagent = ov.get("openat_with_agent_ns")

    return TEMPLATE.format(
        void=VOID, abyss=ABYSS, charcoal=CHARCOAL, card=CARD, hair=HAIR,
        white=WHITE, ash=ASH, mute=MUTE, ember=EMBER,
        headline_big=headline_big, headline_rest=esc(headline_rest),
        counters=counters, chart=chart, cov=cov,
        kernel=esc(run["kernel"]), arch=esc(run["arch"]),
        runtime=esc(run["runtime"]), cgroup=esc(run["cgroup_version"]),
        btf="yes" if run["btf_present"] else "no",
        lsm="yes" if run["bpf_lsm_available"] else "no",
        events=f'{c["events_seen"]:,}', alerts=c["alerts_total"],
        suppressed=f'{c["suppressed_total"]:,}', dropped_note=dropped_note,
        chain_txt=esc(chain_txt), total_fp=total_fp,
        adv_caught=adv_caught, adv_total=adv_total,
        started=esc(run["started"]), agentver=esc(run["agent_version"]),
        filter_rows=filter_rows, adv_rows=adv_rows, probe_rows=probe_rows,
        ov_method=esc(ov.get("method", "n/a")),
        ov_base=num(ovbase, "ns", 0), ov_agent=num(ovagent, "ns", 0),
        ov_cost=num(per_syscall, "ns", 0),
        ov_pct=num(ov.get("probe_cost_pct"), "%", 1),
        ov_agentcpu=f'{agent_cpu}%' if agent_cpu is not None else "n/a",
        ov_httpbase=num(ov.get("http_baseline_rps"), "", 0),
        ov_httpagent=num(ov.get("http_with_agent_rps"), "", 0),
    )


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>escapewatch report</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Barlow+Condensed:wght@400;500&family=Roboto+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
  :root {{
    --void:{void}; --abyss:{abyss}; --charcoal:{charcoal}; --card:{card};
    --hair:{hair}; --white:{white}; --ash:{ash}; --mute:{mute}; --ember:{ember};
    --cond:'Barlow Condensed', 'Oswald', system-ui, sans-serif;
    --mono:'Roboto Mono', ui-monospace, Menlo, monospace;
  }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  html,body {{ background:var(--void); color:var(--white); font-family:var(--cond); -webkit-font-smoothing:antialiased; }}
  body {{ padding:40px 24px 80px; display:flex; flex-direction:column; align-items:center; }}
  .mono {{ font-family:var(--mono); }}
  .muted {{ color:var(--mute); }}
  .unit {{ font-family:var(--mono); font-size:0.5em; color:var(--ash); margin-left:2px; }}

  /* ---- HERO ---- */
  #hero {{
    width:1300px; max-width:100%; background:var(--void);
    border:1px solid var(--hair); border-radius:10px; padding:34px 38px 30px;
  }}
  .brandline {{ display:flex; align-items:baseline; gap:14px; border-bottom:1px solid var(--hair); padding-bottom:16px; margin-bottom:26px; }}
  .brand {{ font-size:22px; letter-spacing:1px; text-transform:uppercase; color:var(--white); }}
  .brand .dotmark {{ color:var(--ember); }}
  .tagline {{ font-family:var(--mono); font-size:11px; letter-spacing:1px; color:var(--mute); text-transform:uppercase; }}
  .env {{ margin-left:auto; font-family:var(--mono); font-size:10.5px; color:var(--mute); letter-spacing:0.5px; text-align:right; }}
  .env b {{ color:var(--ash); font-weight:500; }}

  .headline {{ display:flex; align-items:flex-end; gap:16px; margin-bottom:4px; }}
  .headline .big {{ font-size:96px; line-height:0.82; color:var(--white); font-weight:500; font-family:var(--mono); }}
  .headline .rest {{ font-size:34px; text-transform:uppercase; letter-spacing:0.5px; color:var(--ash); padding-bottom:8px; }}
  .headline .rest .em {{ color:var(--ember); }}
  .subhead {{ font-family:var(--mono); font-size:11px; color:var(--mute); letter-spacing:0.5px; margin-bottom:26px; text-transform:uppercase; }}

  .counters {{ display:grid; grid-template-columns:repeat(4,1fr); gap:0; border:1px solid var(--hair); border-radius:10px; overflow:hidden; margin-bottom:26px; }}
  .counter {{ padding:18px 20px; border-right:1px solid var(--hair); }}
  .counter:last-child {{ border-right:none; }}
  .ct-val {{ font-size:38px; line-height:1; color:var(--white); font-weight:500; }}
  .ct-val .mono {{ font-weight:500; }}
  .ct-lab {{ font-size:13px; letter-spacing:1px; text-transform:uppercase; color:var(--ash); margin-top:8px; }}
  .ct-sub {{ font-family:var(--mono); font-size:9.5px; color:var(--mute); margin-top:5px; letter-spacing:0.3px; }}

  .chart-wrap {{ border:1px solid var(--hair); border-radius:10px; padding:16px 18px 8px; margin-bottom:26px; }}
  .chart-head {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; }}
  .chart-title {{ font-size:13px; letter-spacing:1px; text-transform:uppercase; color:var(--ash); }}
  .chart-legend {{ font-family:var(--mono); font-size:10px; color:var(--mute); display:flex; gap:16px; }}
  .chart-legend .k {{ display:inline-flex; align-items:center; gap:6px; }}
  .chart-legend .sw {{ width:10px; height:2px; display:inline-block; }}

  table.cov {{ width:100%; border-collapse:collapse; font-size:14px; }}
  table.cov thead th {{ text-align:left; font-family:var(--mono); font-size:10px; letter-spacing:1px; text-transform:uppercase; color:var(--mute); padding:0 10px 10px; border-bottom:1px solid var(--hair); font-weight:500; }}
  table.cov td {{ padding:9px 10px; border-bottom:1px solid rgba(43,47,48,0.5); vertical-align:middle; }}
  table.cov tr:last-child td {{ border-bottom:none; }}
  .tid {{ font-family:var(--mono); font-size:12px; color:var(--ember); letter-spacing:0.5px; }}
  .tname {{ color:var(--white); text-transform:uppercase; letter-spacing:0.3px; font-size:14px; }}
  .probe {{ font-size:11.5px; color:var(--ash); }}
  .sev {{ font-family:var(--mono); font-size:11px; color:var(--ash); text-transform:uppercase; white-space:nowrap; }}
  .sev .dot, .dot {{ display:inline-block; width:7px; height:7px; border-radius:50%; margin-right:7px; vertical-align:middle; }}
  .det {{ font-family:var(--mono); font-size:11px; text-transform:uppercase; letter-spacing:0.5px; }}
  .det.yes {{ color:#7bbf6a; }}
  .det.no {{ color:var(--mute); }}
  .lat {{ font-size:12px; color:var(--ash); }}
  .fp-zero {{ color:var(--mute); font-size:12px; }}
  .fp-nonzero {{ color:var(--ember); font-size:12px; }}
  .num {{ text-align:right; }}
  .hero-foot {{ display:flex; gap:26px; margin-top:20px; padding-top:16px; border-top:1px solid var(--hair); font-family:var(--mono); font-size:11px; color:var(--mute); letter-spacing:0.3px; flex-wrap:wrap; }}
  .hero-foot b {{ color:var(--ash); font-weight:500; }}
  .hero-foot .em {{ color:var(--ember); }}

  /* ---- REPORT BODY ---- */
  .report {{ width:1300px; max-width:100%; margin-top:60px; }}
  .section {{ margin-bottom:52px; }}
  .eyebrow {{ font-family:var(--mono); font-size:10px; letter-spacing:2px; text-transform:uppercase; color:var(--ember); margin-bottom:8px; }}
  .h2 {{ font-size:26px; text-transform:uppercase; letter-spacing:0.5px; color:var(--white); margin-bottom:6px; }}
  .lead {{ color:var(--ash); font-size:15px; max-width:820px; line-height:1.5; margin-bottom:22px; }}
  .grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:20px; }}
  .panel {{ background:var(--card); border:1px solid var(--hair); border-radius:10px; padding:24px; }}
  .panel h3 {{ font-size:16px; text-transform:uppercase; letter-spacing:0.5px; color:var(--white); margin-bottom:16px; font-weight:500; }}
  table.data {{ width:100%; border-collapse:collapse; font-size:13px; }}
  table.data th {{ text-align:left; font-family:var(--mono); font-size:9.5px; letter-spacing:1px; text-transform:uppercase; color:var(--mute); padding:0 8px 9px; border-bottom:1px solid var(--hair); font-weight:500; }}
  table.data td {{ padding:8px; border-bottom:1px solid rgba(43,47,48,0.5); color:var(--ash); }}
  table.data tr:last-child td {{ border-bottom:none; }}
  .bignum {{ font-family:var(--mono); font-size:44px; color:var(--white); }}
  .bignum .em {{ color:var(--ember); }}
  .kv {{ display:flex; justify-content:space-between; padding:9px 0; border-bottom:1px solid rgba(43,47,48,0.5); font-size:14px; }}
  .kv:last-child {{ border-bottom:none; }}
  .kv .k {{ color:var(--mute); text-transform:uppercase; letter-spacing:0.5px; font-size:12px; }}
  .kv .v {{ font-family:var(--mono); color:var(--white); }}
  .foot {{ text-align:center; font-family:var(--mono); font-size:11px; color:var(--mute); margin-top:40px; letter-spacing:0.5px; }}
</style>
</head>
<body>

<!-- ============ HERO ============ -->
<div id="hero">
  <div class="brandline">
    <span class="brand"><span class="dotmark">◆</span> escapewatch</span>
    <span class="tagline">container escape detection, from inside the kernel</span>
    <span class="env">
      <b>{kernel}</b> {arch} · cgroup <b>{cgroup}</b> · btf <b>{btf}</b><br>
      runtime <b>{runtime}</b> · bpf-lsm <b>{lsm}</b> · ebpf, co-re
    </span>
  </div>

  <div class="headline">
    <div class="big">{headline_big}</div>
    <div class="rest">{headline_rest}</div>
  </div>
  <div class="subhead">every technique has a reproducible trigger and a measured false-positive count · detection latency measured syscall to userspace</div>

  <div class="counters">{counters}</div>

  <div class="chart-wrap">
    <div class="chart-head">
      <span class="chart-title">event rate and detections over the run</span>
      <span class="chart-legend">
        <span class="k"><span class="sw" style="background:{ash}"></span> syscall events</span>
        <span class="k"><span class="sw" style="background:{ember}"></span> alert fired</span>
        <span class="k">shaded = escape phase</span>
      </span>
    </div>
    {chart}
  </div>

  <table class="cov">
    <thead><tr>
      <th style="width:64px">id</th><th>technique</th><th style="width:180px">probe</th>
      <th style="width:104px">severity</th><th style="width:74px">detected</th>
      <th style="width:80px">p50 <span style="text-transform:none">&micro;s</span></th><th style="width:80px">benign fp</th>
    </tr></thead>
    <tbody>{cov}</tbody>
  </table>

  <div class="hero-foot">
    <span><b>{events}</b> syscall events</span>
    <span><b>{alerts}</b> alerts</span>
    <span><b class="em">{suppressed}</b> runtime-init events suppressed{dropped_note}</span>
    <span><b>{total_fp}</b> benign false positives total</span>
    <span>correlation chains fired: <b>{chain_txt}</b></span>
    <span>adversary variants caught: <b>{adv_caught}/{adv_total}</b></span>
  </div>
</div>

<!-- ============ REPORT ============ -->
<div class="report">

  <div class="section">
    <div class="eyebrow">how the numbers were produced</div>
    <div class="h2">One run, against a real kernel</div>
    <p class="lead">Every number on this page comes from a single run of the agent against a live
    Linux {kernel} kernel, driven through a scripted timeline: a benign baseline, one phase per escape
    technique, and a set of adversary variants. The agent stamps each alert with the phase it fired in,
    so the false-positive counts and the caught-or-missed verdicts come straight from the phase labels.
    Detection is observation only. This agent never blocks a syscall or kills a process.</p>

    <div class="grid2">
      <div class="panel">
        <h3>Suppression by filter</h3>
        <p class="lead" style="font-size:13px; margin-bottom:14px;">A container runtime performs the same
        syscalls an escape does while it creates a container. These filters remove that noise, each with a
        stated reason. The count is how many events each removed on this run.</p>
        <table class="data">
          <thead><tr><th>filter</th><th class="num">events removed</th></tr></thead>
          <tbody>{filter_rows}</tbody>
        </table>
      </div>
      <div class="panel">
        <h3>Adversary evasion pass</h3>
        <p class="lead" style="font-size:13px; margin-bottom:14px;">Variants that try to slip past the
        probe set. The misses are real limitations, recorded rather than hidden.</p>
        <table class="data">
          <thead><tr><th>id</th><th>variant</th><th>result</th><th>note</th></tr></thead>
          <tbody>{adv_rows}</tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="section">
    <div class="eyebrow">overhead</div>
    <div class="h2">What the probes cost</div>
    <p class="lead">Measured with a CPU-bound microbenchmark that hammers the agent's two hottest probes,
    the openat tracepoint and the security_file_open kprobe. The microbenchmark is used instead of raw
    HTTP throughput because a shared VM's run-to-run variance is larger than the effect, which made a
    throughput delta meaningless. The paired off/on method cancels that drift.</p>
    <div class="grid2">
      <div class="panel">
        <h3>Per-syscall probe cost</h3>
        <div class="bignum"><span class="em">+{ov_cost}</span></div>
        <div class="muted mono" style="font-size:11px; margin:6px 0 18px;">added to each hooked openat ({ov_pct} of a bare openat)</div>
        <div class="kv"><span class="k">bare openat</span><span class="v">{ov_base}</span></div>
        <div class="kv"><span class="k">with agent</span><span class="v">{ov_agent}</span></div>
        <div class="kv"><span class="k">method</span><span class="v" style="font-size:11px">paired off/on, median</span></div>
      </div>
      <div class="panel">
        <h3>Under a real workload</h3>
        <div class="bignum">{ov_agentcpu}</div>
        <div class="muted mono" style="font-size:11px; margin:6px 0 18px;">agent's own cpu under a file-serving http load</div>
        <div class="kv"><span class="k">http baseline</span><span class="v">{ov_httpbase} rps</span></div>
        <div class="kv"><span class="k">http with agent</span><span class="v">{ov_httpagent} rps</span></div>
        <div class="kv"><span class="k">note</span><span class="v" style="font-size:11px">throughput delta within vm noise</span></div>
      </div>
    </div>
  </div>

  <div class="section">
    <div class="eyebrow">probes</div>
    <div class="h2">What attached to the kernel</div>
    <p class="lead">Thirteen programs across syscall tracepoints and kprobes on security hooks. A kernel
    missing one symbol still runs the rest; the table shows what attached and how many events each produced.</p>
    <div class="panel">
      <table class="data">
        <thead><tr><th>program</th><th>attach target</th><th>status</th><th class="num">events</th></tr></thead>
        <tbody>{probe_rows}</tbody>
      </table>
    </div>
  </div>

  <div class="foot">
    escapewatch {agentver} · run {started} · kernel {kernel} {arch} · detection only, no prevention
  </div>
</div>

</body>
</html>"""


def main():
    if len(sys.argv) < 3:
        print("usage: render.py results.json out.html", file=sys.stderr)
        return 2
    res = load(sys.argv[1])
    out = pathlib.Path(sys.argv[2])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(res))
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
