#!/usr/bin/env python3
"""
Screenshots an HTML element into a retina PNG with headless Chromium.

    python report/shoot.py docs/report.html docs/hero.png "#hero"
"""

import asyncio
import pathlib
import sys

from playwright.async_api import async_playwright

HTML = pathlib.Path(sys.argv[1]).resolve()
OUT = pathlib.Path(sys.argv[2]).resolve()
SEL = sys.argv[3] if len(sys.argv) > 3 else "#hero"


async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch()
        pg = await b.new_page(viewport={"width": 1400, "height": 1000},
                              device_scale_factor=2)
        await pg.goto(HTML.as_uri())
        # Wait for the web fonts to load so the condensed type renders, not a
        # fallback, in the screenshot.
        try:
            await pg.evaluate("document.fonts.ready")
        except Exception:
            pass
        await pg.wait_for_timeout(1500)
        el = await pg.query_selector(SEL)
        await (el or pg).screenshot(path=str(OUT))
        await b.close()
        print(f"wrote {OUT}")


asyncio.run(main())
