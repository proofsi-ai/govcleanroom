#!/usr/bin/env python3
"""BOOM 3 - Day-1 Live Town Preview generator (offline, $0 burn).

From a clearly labeled fictional/public-sample Oklahoma municipal text fixture,
builds:
  output/day1-town-preview-mobile.html  mobile-first town portal (lookup, Main Street, pantry)
  output/day1-lobby-qr-poster.html      print-ready 8.5x11 lobby poster with inline SVG QR

The QR code is rendered locally as inline SVG (segno if installed, otherwise the
bundled stdlib-only encoder below). No QR web API, CDN, font, or network call.
"""
from __future__ import annotations

import argparse
import html
import io
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_INPUT = HERE / "sample_data" / "sample_ok_town_ordinance_budget.txt"
DEFAULT_OUT = HERE / "output"
TOWN = "Town of Cedar Creek, OK"
QR_PAYLOAD = "day1-town-preview-mobile.html"  # local file name; the printed poster points to the offline preview copy

# Fictional Main Street directory for the sample town. No real businesses or contacts.
MAIN_STREET = [
    {"name": "Sample Prairie Tacos", "kind": "Food truck", "where": "Main Street food row"},
    {"name": "Sample Red Dirt BBQ", "kind": "Food truck", "where": "Harvest Festival fairgrounds"},
    {"name": "Sample Cedar Creek Bakery", "kind": "Main Street shop", "where": "Sample downtown block"},
    {"name": "Sample Route 66 Lemonade", "kind": "Drinks stand", "where": "Town park"},
]


def esc(s) -> str:
    return html.escape(str(s), quote=True)


# ---------------------------------------------------------------- QR (offline)
def qr_svg(payload: str, scale: int = 8, border: int = 4) -> str:
    try:
        import segno  # local library, no network
        buf = io.BytesIO()
        segno.make(payload, error="m").save(buf, kind="svg", xmldecl=False, svgns=False,
                                            omitsize=True, scale=scale, border=border,
                                            dark="#111111", light=None)
        svg = buf.getvalue().decode("utf-8")
        svg = svg.replace("<svg ", '<svg role="img" aria-label="QR code for the offline town preview" ', 1)
        return svg
    except ImportError:
        return _qr_svg_fallback(payload, scale, border)


# Minimal byte-mode QR encoder, versions 1-3, error correction level M. Stdlib only.
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256


def _gf_init():
    x = 1
    for i in range(255):
        _GF_EXP[i] = x
        _GF_LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        _GF_EXP[i] = _GF_EXP[i - 255]


_gf_init()


def _gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(n):
    g = [1]
    for i in range(n):
        ng = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            ng[j] ^= c
            ng[j + 1] ^= _gf_mul(c, _GF_EXP[i])
        g = ng
    return g


def _rs_encode(data, n):
    g = _rs_generator(n)
    res = list(data) + [0] * n
    for i in range(len(data)):
        coef = res[i]
        if coef:
            for j, gc in enumerate(g):
                res[i + j] ^= _gf_mul(gc, coef)
    return res[len(data):]


_VERSIONS_M = {1: (16, 10, []), 2: (28, 16, [18]), 3: (44, 26, [22])}


def _qr_svg_fallback(payload: str, scale: int, border: int) -> str:
    data = payload.encode("utf-8")
    version = next((v for v, (dc, _, _) in _VERSIONS_M.items() if len(data) + 2 <= dc), None)
    if version is None:
        raise ValueError("QR payload too long for fallback encoder")
    dc, ec, align = _VERSIONS_M[version]
    bits = [0, 1, 0, 0] + [(len(data) >> i) & 1 for i in range(7, -1, -1)]
    for b in data:
        bits += [(b >> i) & 1 for i in range(7, -1, -1)]
    bits += [0] * min(4, dc * 8 - len(bits))
    while len(bits) % 8:
        bits.append(0)
    cw = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = [0xEC, 0x11]
    k = 0
    while len(cw) < dc:
        cw.append(pad[k % 2])
        k += 1
    full = cw + _rs_encode(cw, ec)
    size = 17 + 4 * version
    m = [[None] * size for _ in range(size)]

    def finder(r, c):
        for dr in range(-1, 8):
            for dcc in range(-1, 8):
                rr, cc = r + dr, c + dcc
                if 0 <= rr < size and 0 <= cc < size:
                    inside = 0 <= dr <= 6 and 0 <= dcc <= 6
                    on = inside and (dr in (0, 6) or dcc in (0, 6) or (2 <= dr <= 4 and 2 <= dcc <= 4))
                    m[rr][cc] = 1 if on else 0
    finder(0, 0)
    finder(0, size - 7)
    finder(size - 7, 0)
    for i in range(8, size - 8):
        if m[6][i] is None:
            m[6][i] = 1 if i % 2 == 0 else 0
        if m[i][6] is None:
            m[i][6] = 1 if i % 2 == 0 else 0
    for ar in align:
        for ac in align:
            if m[ar][ac] is None:
                for dr in range(-2, 3):
                    for dcc in range(-2, 3):
                        m[ar + dr][ac + dcc] = 1 if max(abs(dr), abs(dcc)) != 1 else 0
    m[size - 8][8] = 1  # dark module
    reserved = [[v is not None for v in row] for row in m]
    for i in range(9):
        reserved[8][i] = reserved[i][8] = True
    for i in range(8):
        reserved[8][size - 1 - i] = reserved[size - 1 - i][8] = True

    stream = [(b >> i) & 1 for b in full for i in range(7, -1, -1)]
    idx, up, col = 0, True, size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not reserved[r][c]:
                    bit = stream[idx] if idx < len(stream) else 0
                    idx += 1
                    if (r + c) % 2 == 0:  # mask 0
                        bit ^= 1
                    m[r][c] = bit
        up = not up
        col -= 2
    # format info: EC level M (00), mask 0
    fmt = 0b00_000
    rem = fmt << 10
    for i in range(4, -1, -1):
        if rem & (1 << (i + 10)):
            rem ^= 0x537 << i
    fmt_bits = ((fmt << 10) | rem) ^ 0x5412
    fb = [(fmt_bits >> i) & 1 for i in range(14, -1, -1)]
    pos1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    pos2 = [(size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8), (size - 5, 8), (size - 6, 8), (size - 7, 8),
            (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5), (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1)]
    for bit, (r, c) in zip(fb, pos1):
        m[r][c] = bit
    for bit, (r, c) in zip(fb, pos2):
        m[r][c] = bit
    total = size + 2 * border
    rects = []
    for r in range(size):
        for c in range(size):
            if m[r][c]:
                rects.append(f'<rect x="{c + border}" y="{r + border}" width="1" height="1"/>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" role="img" aria-label="QR code" '
            f'shape-rendering="crispEdges"><rect width="{total}" height="{total}" fill="#fff"/>'
            f'<g fill="#111">{"".join(rects)}</g></svg>').replace(' xmlns="http://www.w3.org/2000/svg"', "")


# ---------------------------------------------------------------- content
def parse_fixture(text: str):
    sections, current = [], None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("SECTION "):
            current = {"title": line.split(" - ", 1)[-1].title(), "items": []}
            sections.append(current)
        elif current is not None and line.endswith("."):
            current["items"].append(line)
    return sections


BASE_CSS = """
:root{--bg:#f6f5f2;--surface:#fff;--ink:#16181d;--muted:#5b606b;--line:#e3e1db;--accent:#0f5c4c;--accent-soft:#e4f1ec;--warn:#8a4b08;--warn-soft:#fbf0df}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--surface:#171a20;--ink:#eceef2;--muted:#a1a7b3;--line:#2a2e37;--accent:#5fc4a8;--accent-soft:#14302a;--warn:#f0b35a;--warn-soft:#33260f}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
"""


def render_mobile(sections) -> str:
    chips = "".join(f'<button class="chip" type="button" data-q="{esc(q)}">{esc(q)}</button>'
                    for q in ["permit", "budget", "records", "pantry"])
    blocks = []
    for s in sections:
        items = "".join(
            f'<li class="item" data-text="{esc(i.lower())}"><span>{esc(i)}</span></li>' for i in s["items"])
        blocks.append(f'<section class="group" data-group><h3>{esc(s["title"])}</h3><ul>{items}</ul></section>')
    shops = "".join(
        f'<li class="shop"><div><b>{esc(x["name"])}</b><span>{esc(x["kind"])} &middot; {esc(x["where"])}</span></div>'
        f'<span class="soon">Preview</span></li>' for x in MAIN_STREET)
    pantry = next((i for s in sections for i in s["items"] if "pantry" in i.lower()), "No pantry listing in the sample source.")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{esc(TOWN)} - Sample Public-Data Preview</title>
<style>{BASE_CSS}
.phone{{max-width:440px;margin:0 auto;min-height:100vh;background:var(--bg);padding-bottom:84px}}
.sample{{background:var(--warn-soft);color:var(--warn);font-size:12.5px;font-weight:600;text-align:center;padding:8px 14px}}
.hero{{padding:26px 20px 18px;background:linear-gradient(180deg,var(--accent-soft),var(--bg))}}
.eyebrow{{font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--accent)}}
h1{{font-size:28px;line-height:1.12;letter-spacing:-.025em;margin:6px 0 6px}}
.hero p{{margin:0;color:var(--muted)}}
.search{{margin:16px 0 0;position:relative}}
.search input{{width:100%;font:inherit;padding:13px 14px 13px 42px;border-radius:14px;border:1px solid var(--line);background:var(--surface);color:var(--ink)}}
.search input:focus{{outline:2px solid var(--accent);outline-offset:1px}}
.search svg{{position:absolute;left:14px;top:50%;transform:translateY(-50%);width:18px;height:18px;stroke:var(--muted)}}
.chips{{display:flex;gap:8px;overflow-x:auto;padding:12px 20px 4px}}
.chip{{flex:none;font:inherit;font-size:14px;font-weight:600;border:1px solid var(--line);background:var(--surface);color:var(--ink);border-radius:999px;padding:7px 13px;cursor:pointer}}
.chip.on{{background:var(--accent);border-color:var(--accent);color:#fff}}
main{{padding:8px 20px}}
.panel{{display:none}}.panel.on{{display:block}}
.group{{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:14px 16px;margin:12px 0}}
.group h3{{margin:0 0 6px;font-size:15px;color:var(--muted);letter-spacing:.02em}}
ul{{list-style:none;margin:0;padding:0}}
.item{{padding:10px 0;border-top:1px solid var(--line);font-size:15.5px}}
.item:first-child{{border-top:0}}
.shop{{display:flex;justify-content:space-between;align-items:center;gap:12px;background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:13px 15px;margin:10px 0}}
.shop b{{display:block}}.shop span{{color:var(--muted);font-size:13.5px}}
.soon{{font-size:12px;font-weight:700;color:var(--accent);background:var(--accent-soft);border-radius:999px;padding:4px 9px}}
.card{{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:16px;margin:12px 0}}
.card h2,.panel>h2{{font-size:20px;letter-spacing:-.015em;margin:14px 0 4px}}
.lead{{color:var(--muted);margin:0 0 8px;font-size:14.5px}}
.empty{{display:none;color:var(--muted);text-align:center;padding:28px 0}}
nav.tabs{{position:fixed;bottom:0;left:50%;transform:translateX(-50%);width:100%;max-width:440px;display:grid;grid-template-columns:repeat(3,1fr);background:var(--surface);border-top:1px solid var(--line);padding:8px 6px calc(8px + env(safe-area-inset-bottom))}}
nav.tabs button{{font:inherit;font-size:12.5px;font-weight:600;background:none;border:0;color:var(--muted);padding:8px 4px;border-radius:10px;cursor:pointer}}
nav.tabs button.on{{color:var(--accent);background:var(--accent-soft)}}
footer{{text-align:center;color:var(--muted);font-size:12px;padding:18px 20px 0}}
</style>
</head>
<body>
<div class="phone">
  <div class="sample">SAMPLE PUBLIC-DATA PREVIEW &middot; fictional town &middot; not an official town website</div>
  <header class="hero">
    <div class="eyebrow">Day-1 Live Town Preview</div>
    <h1>{esc(TOWN)}<br>(Sample Public-Data Preview)</h1>
    <p>Ordinances, budget, Main Street, and community services in one place. Works offline.</p>
    <div class="search">
      <svg viewBox="0 0 24 24" fill="none" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
      <input id="q" type="search" placeholder="Search ordinances, budget, fees" aria-label="Search town information" autocomplete="off">
    </div>
  </header>
  <div class="chips" id="chips">{chips}</div>
  <main>
    <div class="panel on" id="tab-lookup" role="tabpanel">
      {''.join(blocks)}
      <p class="empty" id="empty">No matching sample records.</p>
    </div>
    <div class="panel" id="tab-main" role="tabpanel">
      <h2>Local Food &amp; Main Street</h2>
      <p class="lead">Directory preview for the sample town. Every listing is fictional. Local businesses choose whether to be listed.</p>
      <ul>{shops}</ul>
    </div>
    <div class="panel" id="tab-pantry" role="tabpanel">
      <h2>Community Pantry</h2>
      <div class="card"><b>Sample civic hall pantry</b><p style="margin:6px 0 0">{esc(pantry)}</p></div>
      <p class="lead">Public schedule information only. No visitor names or personal details are collected or shown.</p>
    </div>
    <footer>Built from the town's publicly posted sample documents &middot; Offline prototype</footer>
  </main>
  <nav class="tabs" role="tablist" aria-label="Town sections">
    <button type="button" class="on" data-tab="tab-lookup" role="tab">Ordinances &amp; Budget</button>
    <button type="button" data-tab="tab-main" role="tab">Main Street</button>
    <button type="button" data-tab="tab-pantry" role="tab">Pantry</button>
  </nav>
</div>
<script>
(function(){{
  var tabs=document.querySelectorAll('nav.tabs button');
  function openTab(id){{
    tabs.forEach(function(b){{b.classList.toggle('on',b.getAttribute('data-tab')===id);}});
    document.querySelectorAll('.panel').forEach(function(p){{p.classList.toggle('on',p.id===id);}});
  }}
  tabs.forEach(function(b){{b.addEventListener('click',function(){{openTab(b.getAttribute('data-tab'));}});}});
  var q=document.getElementById('q'),chips=document.querySelectorAll('.chip'),empty=document.getElementById('empty');
  function filter(){{
    var term=q.value.trim().toLowerCase(),shown=0;
    document.querySelectorAll('[data-group]').forEach(function(g){{
      var any=false;
      g.querySelectorAll('.item').forEach(function(it){{
        var hit=!term||it.getAttribute('data-text').indexOf(term)!==-1||g.querySelector('h3').textContent.toLowerCase().indexOf(term)!==-1;
        it.style.display=hit?'':'none';if(hit){{any=true;shown++;}}
      }});
      g.style.display=any?'':'none';
    }});
    empty.style.display=shown?'none':'block';
    chips.forEach(function(c){{c.classList.toggle('on',c.getAttribute('data-q')===term);}});
  }}
  q.addEventListener('input',function(){{openTab('tab-lookup');filter();}});
  chips.forEach(function(c){{c.addEventListener('click',function(){{
    var v=c.getAttribute('data-q');q.value=(q.value.trim().toLowerCase()===v)?'':v;openTab('tab-lookup');filter();
  }});}});
}})();
</script>
</body>
</html>
"""


def render_poster(qr: str, sections) -> str:
    facts = []
    for s in sections:
        if s["items"]:
            facts.append(s["items"][0])
    fact_html = "".join(f"<li>{esc(f)}</li>" for f in facts[:4])
    return f"""<!doctype html>
<html lang="en">
<head>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(TOWN)} - Lobby QR Poster (Sample)</title>
<style>
@page{{size:8.5in 11in;margin:0}}
*{{box-sizing:border-box}}
html,body{{margin:0;background:#e9e7e1}}
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#14161a;-webkit-print-color-adjust:exact;print-color-adjust:exact}}
.page{{width:8.5in;height:11in;margin:24px auto;background:#fff;padding:.6in .65in;display:flex;flex-direction:column;position:relative;overflow:hidden}}
@media print{{html,body{{background:#fff}}.page{{margin:0}}}}
.sample{{align-self:flex-start;background:#fbf0df;color:#8a4b08;border:1px solid #8a4b08;border-radius:999px;font-size:11pt;font-weight:700;padding:5px 12px;letter-spacing:.02em}}
.eyebrow{{margin-top:.45in;font-size:12pt;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:#0f5c4c}}
h1{{font-size:44pt;line-height:1.02;letter-spacing:-.03em;margin:.08in 0 .12in}}
.lead{{font-size:16pt;color:#3d424c;margin:0;max-width:6.4in}}
.qrbox{{margin:.38in auto .18in;padding:.22in;border:2px solid #14161a;border-radius:.22in;width:4.1in;height:4.1in;display:flex;align-items:center;justify-content:center}}
.qrbox svg{{width:100%;height:100%;display:block}}
.scan{{text-align:center;font-size:20pt;font-weight:700;letter-spacing:-.01em}}
.scan small{{display:block;font-weight:500;font-size:12pt;color:#5b606b;margin-top:4px}}
ul{{margin:.3in 0 0;padding:0;list-style:none;display:grid;grid-template-columns:1fr 1fr;gap:.12in .25in}}
li{{font-size:11.5pt;line-height:1.35;padding:.12in .14in;background:#f3f6f4;border-radius:.1in;border-left:4px solid #0f5c4c}}
footer{{margin-top:auto;display:flex;justify-content:space-between;font-size:10pt;color:#5b606b;border-top:1px solid #e3e1db;padding-top:.14in}}
</style>
</head>
<body>
<div class="page">
  <div class="sample">SAMPLE PUBLIC-DATA PREVIEW &middot; fictional town</div>
  <div class="eyebrow">Welcome to</div>
  <h1>{esc(TOWN)}<br>Town Guide</h1>
  <p class="lead">Scan to open the town preview: ordinances, budget, Main Street businesses, and community pantry hours.</p>
  <div class="qrbox">{qr}</div>
  <div class="scan">Scan with your phone camera<small>Opens the offline preview file: {esc(QR_PAYLOAD)}</small></div>
  <ul>{fact_html}</ul>
  <footer><span>Built from publicly posted sample documents</span><span>Offline prototype &middot; Day-1 Live Town Preview</span></footer>
</div>
</body>
</html>
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    ap.add_argument("--outdir", type=Path, default=DEFAULT_OUT)
    a = ap.parse_args(argv)
    text = a.input.read_text(encoding="utf-8")
    if "FICTIONAL" not in text.upper():
        print("Refusing: prototype input must be labeled FICTIONAL sample data.", file=sys.stderr)
        return 2
    sections = parse_fixture(text)
    a.outdir.mkdir(parents=True, exist_ok=True)
    mobile = a.outdir / "day1-town-preview-mobile.html"
    poster = a.outdir / "day1-lobby-qr-poster.html"
    mobile.write_text(render_mobile(sections), encoding="utf-8")
    poster.write_text(render_poster(qr_svg(QR_PAYLOAD), sections), encoding="utf-8")
    print(f"mobile: {mobile}")
    print(f"poster: {poster}")
    print(f"sections={len(sections)} items={sum(len(s['items']) for s in sections)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
