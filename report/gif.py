#!/usr/bin/env python3
"""
Builds the live-detection GIF: a split-pane terminal, attacker running escapes
on the left, escapewatch catching them on the right. Alert content comes from
data/results.json, so it's a real run, not a mockup.

    python report/gif.py data/results.json docs/detect.gif

Renders each frame as HTML, screenshots them, stitches them with Pillow.
"""

import asyncio
import io
import json
import os
import pathlib
import sys

from PIL import Image
from playwright.async_api import async_playwright

VOID = "#0b0b0b"
PANEL = "#0e1112"
HAIR = "#2b2f30"
WHITE = "#ffffff"
ASH = "#cecece"
MUTE = "#7f8384"
EMBER = "#cc6437"
GREEN = "#7bbf6a"
SEVCOL = {"critical": "#cc6437", "high": "#c98a52", "medium": "#b9b087"}

# The attacker command shown for each technique, and how the technique reads in
# the detection pane. Kept to a strong subset so the GIF stays short.
SCRIPT = [
    ("EW-005", "mount -t ext4 /dev/sda1 /mnt/host", "mount the host disk from inside the container"),
    ("EW-002", "curl --unix-socket /var/run/docker.sock http://localhost/containers/json", "talk to the docker socket"),
    ("EW-001", "cat payload > /proc/self/exe", "overwrite the runtime binary (runC CVE-2019-5736)"),
    ("EW-004", "nsenter --mount=/proc/1/ns/mnt /bin/sh", "switch into a host namespace"),
    ("EW-C02", "setns(hostfd); execve(/bin/sh)", "namespace switch then exec (multi-step)"),
]


def load(path):
    return json.loads(pathlib.Path(path).read_text())


def alert_for(res, tech_id):
    for a in res["alerts"]:
        if a["technique_id"] == tech_id:
            return a
    return None


def frame_html(left_lines, right_lines, cursor_side):
    def render(lines, side):
        out = []
        for kind, text in lines:
            if kind == "cmd":
                out.append(f'<div class="ln"><span class="pr">$</span> <span class="cmd">{text}</span></div>')
            elif kind == "cmt":
                out.append(f'<div class="ln cmt"># {text}</div>')
            elif kind == "out":
                out.append(f'<div class="ln out">{text}</div>')
            elif kind == "alert-h":
                out.append(f'<div class="al-h" style="color:{text[1]}">{text[0]}</div>')
            elif kind == "alert-l":
                out.append(f'<div class="al-l">{text}</div>')
            elif kind == "spacer":
                out.append('<div class="sp"></div>')
        if side == cursor_side:
            out.append('<span class="cur">▋</span>')
        return "\n".join(out)

    return TEMPLATE.replace("__LEFT__", render(left_lines, "L")).replace("__RIGHT__", render(right_lines, "R"))


TEMPLATE = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<style>
@import url('https://fonts.googleapis.com/css2?family=Roboto+Mono:wght@400;500&display=swap');
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ background:{VOID}; font-family:'Roboto Mono',monospace; }}
.win {{ width:1200px; height:640px; background:{VOID}; border:1px solid {HAIR}; border-radius:10px; overflow:hidden; }}
.bar {{ height:38px; background:#080a0a; border-bottom:1px solid {HAIR}; display:flex; align-items:center; padding:0 16px; gap:8px; }}
.dot {{ width:11px; height:11px; border-radius:50%; }}
.title {{ margin-left:14px; color:{MUTE}; font-size:12px; letter-spacing:1px; text-transform:uppercase; }}
.title b {{ color:{EMBER}; }}
.cols {{ display:flex; height:602px; }}
.col {{ width:50%; padding:16px 18px; overflow:hidden; }}
.col.left {{ border-right:1px solid {HAIR}; }}
.ch {{ font-size:11px; letter-spacing:1px; text-transform:uppercase; color:{MUTE}; margin-bottom:14px; padding-bottom:8px; border-bottom:1px solid {HAIR}; }}
.ch b {{ color:{ASH}; }}
.ch.att b {{ color:{ASH}; }}
.ch.ag b {{ color:{EMBER}; }}
.ln {{ font-size:13px; line-height:1.7; color:{ASH}; white-space:nowrap; }}
.pr {{ color:{EMBER}; }}
.cmd {{ color:{WHITE}; }}
.cmt {{ color:{MUTE}; }}
.out {{ color:{MUTE}; font-size:12px; }}
.al-h {{ font-size:13px; line-height:1.7; font-weight:500; margin-top:6px; }}
.al-l {{ font-size:12px; line-height:1.6; color:{MUTE}; padding-left:2px; }}
.al-l b {{ color:{ASH}; font-weight:400; }}
.sp {{ height:8px; }}
.cur {{ color:{EMBER}; animation:none; }}
</style></head><body>
<div class="win">
  <div class="bar">
    <span class="dot" style="background:#e5534b"></span>
    <span class="dot" style="background:#d6a047"></span>
    <span class="dot" style="background:#7bbf6a"></span>
    <span class="title">◆ <b>escapewatch</b> — live container escape detection</span>
  </div>
  <div class="cols">
    <div class="col left">
      <div class="ch att">▸ attacker &mdash; <b>shell inside a workload container</b></div>
      __LEFT__
    </div>
    <div class="col right">
      <div class="ch ag">▸ <b>escapewatch agent</b> &mdash; kernel eBPF</div>
      __RIGHT__
    </div>
  </div>
</div>
</body></html>"""


def build_steps(res):
    """Return a list of (left_lines, right_lines, cursor_side, hold_ms)."""
    steps = []
    left, right = [], []

    def snap(cursor, hold=600):
        steps.append(([l[:] for l in [left]][0][:], right[:], cursor, hold))

    # intro
    left.append(("cmt", "shell popped inside a container, hunting for the host"))
    steps.append((left[:], right[:], "L", 900))

    for tech_id, cmd, desc in SCRIPT:
        a = alert_for(res, tech_id)
        # attacker types the command
        left.append(("cmt", desc))
        steps.append((left[:], right[:], "L", 500))
        left.append(("cmd", cmd))
        steps.append((left[:], right[:], "L", 700))

        if not a:
            continue
        # agent reacts
        sev = a["severity"]
        col = SEVCOL.get(sev, EMBER)
        ts = a["ts"][11:23]
        cont = a.get("container") or {}
        where = cont.get("name") or cont.get("short_id") or "host"
        ev = a["events"][-1] if a.get("events") else {}
        comm = ev.get("comm", "?")
        pid = ev.get("pid", 0)
        lat = a.get("detect_latency_us", 0)
        kindtag = f'  [chain {a["chain"]["id"]}]' if a.get("kind") == "chain" and a.get("chain") else ""

        right.append(("alert-h", (f'{ts}  {sev.upper():8s} {a["technique_id"]}  {a["technique"]}{kindtag}', col)))
        right.append(("alert-l", f'container <b>{where}</b> &nbsp; mitre <b>{a.get("mitre","")}</b>'))
        right.append(("alert-l", f'pid <b>{pid}</b> comm <b>{comm}</b> &nbsp; syscall&#8594;alert <b>{lat:.0f}&micro;s</b>'))
        right.append(("spacer", ""))
        steps.append((left[:], right[:], "R", 1100))

    # closing counter
    c = res["counters"]
    detected = sum(1 for t in res["techniques"] if t["detected"])
    right.append(("alert-h", (f'{detected}/{len(res["techniques"])} techniques detected &middot; '
                              f'{c["suppressed_total"]} runtime-init events suppressed', EMBER)))
    steps.append((left[:], right[:], "R", 2200))
    return steps


async def main():
    res = load(sys.argv[1])
    out = pathlib.Path(sys.argv[2])
    exe = os.environ.get("CHROME_EXE")

    steps = build_steps(res)
    frames, durations = [], []

    async with async_playwright() as p:
        launch = {"executable_path": exe} if exe else {}
        b = await p.chromium.launch(**launch)
        pg = await b.new_page(viewport={"width": 1240, "height": 680}, device_scale_factor=2)
        for i, (left, right, cursor, hold) in enumerate(steps):
            await pg.set_content(frame_html(left, right, cursor))
            if i == 0:
                try:
                    await pg.evaluate("document.fonts.ready")
                except Exception:
                    pass
                await pg.wait_for_timeout(700)
            el = await pg.query_selector(".win")
            png = await el.screenshot()
            frames.append(Image.open(io.BytesIO(png)).convert("RGB"))
            durations.append(hold)
        await b.close()

    # downscale for a reasonable file size
    w, h = frames[0].size
    scale = 1000 / w
    frames = [f.resize((int(w * scale), int(h * scale)), Image.LANCZOS) for f in frames]

    frames[0].save(out, save_all=True, append_images=frames[1:], duration=durations,
                   loop=0, optimize=True, disposal=2)
    print(f"wrote {out} ({len(frames)} frames)")


asyncio.run(main())
