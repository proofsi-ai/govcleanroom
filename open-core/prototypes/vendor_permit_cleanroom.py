#!/usr/bin/env python3
"""BOOM 4 - Offline Mobile-Vendor Permit & Event-Compliance Clean-Room (offline, $0 burn, stdlib only).

Reads a clearly labeled fictional sample batch of food-truck permit / COI /
propane fire-check packets, strips 100% of private owner fields by allowlist
(only public-safe fields are ever copied forward), applies deterministic
compliance rules, and writes:
  output/public-event-roster.html
  output/public-event-roster.json

Outputs contain public-safe vendor names, compliance status, a clerk summary,
and the voluntary $0 public listing opt-in notice. No owner PII is copied.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_INPUT = HERE / "sample_data" / "sample_vendor_permits.json"
DEFAULT_OUT = HERE / "output"

# Allowlist: the ONLY packet fields that may appear in public output.
PUBLIC_FIELDS = ("vendor_public_name", "cuisine", "town_permit_number")
# Private fields, used only to prove removal in the audit (values never written).
PRIVATE_FIELDS = ("owner_legal_name", "owner_ssn_like", "owner_phone", "owner_email",
                  "owner_home_address", "owner_dob", "owner_driver_license", "packet_id")

PII_PATTERNS = {
    "ssn_like": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "phone": re.compile(r"\(?\b\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
}


def evaluate(p: dict, event_date: dt.date) -> tuple[str, list[str]]:
    issues = []
    if str(p.get("town_permit_status", "")).lower() != "active":
        issues.append("Town permit expired or not active")
    elif p.get("town_permit_expires") and dt.date.fromisoformat(p["town_permit_expires"]) < event_date:
        issues.append("Town permit expires before the event")
    coi = str(p.get("coi_status", "")).lower()
    if coi != "current":
        issues.append("Expired COI" if coi == "expired" else "Missing COI")
    elif p.get("coi_expires") and dt.date.fromisoformat(p["coi_expires"]) < event_date:
        issues.append("COI expires before the event")
    if p.get("propane_used"):
        pc = str(p.get("propane_check_status", "")).lower()
        if pc != "passed":
            issues.append("Missing Propane Check" if pc in ("", "missing") else f"Propane check: {p.get('propane_check_status')}")
    return ("Approved" if not issues else "Not cleared"), issues


def esc(s) -> str:
    return html.escape(str(s), quote=True)


def render_html(roster: dict) -> str:
    rows = []
    for v in roster["vendors"]:
        ok = v["compliance_status"] == "Approved"
        issues = ", ".join(v["issues"]) if v["issues"] else "&mdash;"
        optin = "Opted in" if v["public_listing_opt_in"] else "Not opted in"
        rows.append(
            f'<tr><td><b>{esc(v["vendor_public_name"])}</b><span class="muted">{esc(v["cuisine"])}</span></td>'
            f'<td><code>{esc(v["town_permit_number"])}</code></td>'
            f'<td><span class="status {"ok" if ok else "hold"}">{"Approved" if ok else "Not cleared"}</span></td>'
            f'<td>{issues}</td><td>{optin}</td></tr>')
    s = roster["summary"]
    issue_counts = "".join(f'<li><span>{esc(k)}</span><b>{n}</b></li>' for k, n in s["issue_counts"].items()) or "<li><span>None</span><b>0</b></li>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Public Event Vendor Roster - {esc(roster["event"]["name"])}</title>
<style>
:root{{--bg:#f6f5f2;--surface:#fff;--ink:#16181d;--muted:#5b606b;--line:#e3e1db;--accent:#0f5c4c;--accent-soft:#e4f1ec;--warn:#8a4b08;--warn-soft:#fbf0df;--ok:#146c36;--ok-soft:#e3f5e9;--hold:#9b1c1c;--hold-soft:#fbe7e7}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0f1115;--surface:#171a20;--ink:#eceef2;--muted:#a1a7b3;--line:#2a2e37;--accent:#5fc4a8;--accent-soft:#14302a;--warn:#f0b35a;--warn-soft:#33260f;--ok:#6fdc95;--ok-soft:#12301d;--hold:#f28b8b;--hold-soft:#3a1717}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}}
.wrap{{max-width:1040px;margin:0 auto;padding:28px 20px 60px}}
.banner{{background:var(--warn-soft);color:var(--warn);border:1px solid var(--warn);border-radius:10px;padding:10px 14px;font-weight:600;font-size:14px}}
h1{{font-size:30px;letter-spacing:-.02em;margin:22px 0 4px}}
.sub{{color:var(--muted);margin:0 0 20px}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}}
.stat{{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:14px 16px}}
.stat b{{display:block;font-size:26px;letter-spacing:-.02em}}.stat span{{color:var(--muted);font-size:13px}}
.card{{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:18px;margin-bottom:18px;overflow-x:auto}}
.card h2{{font-size:18px;margin:0 0 12px}}
table{{width:100%;border-collapse:collapse;font-size:14.5px;min-width:640px}}
th,td{{text-align:left;padding:11px 8px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--muted);font-weight:600;font-size:13px}}
td .muted{{display:block;color:var(--muted);font-size:13px}}
.status{{display:inline-block;border-radius:999px;padding:3px 10px;font-size:13px;font-weight:700}}
.status.ok{{background:var(--ok-soft);color:var(--ok)}}.status.hold{{background:var(--hold-soft);color:var(--hold)}}
code{{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}}
.two{{display:grid;grid-template-columns:1fr 1fr;gap:18px}}
@media (max-width:760px){{.two{{grid-template-columns:1fr}}}}
ul.counts{{list-style:none;margin:0;padding:0}}
ul.counts li{{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--line)}}
.optin{{border-left:4px solid var(--accent)}}
.note{{color:var(--muted);font-size:13px}}
</style>
</head>
<body>
<main class="wrap">
  <div class="banner">FICTIONAL SAMPLE DATA &middot; {esc(roster["event"]["name"])} &middot; No real vendors, owners, or personal information</div>
  <h1>Public Event Vendor Roster</h1>
  <p class="sub">{esc(roster["event"]["venue"])} &middot; {esc(roster["event"]["date"])} &middot; Prepared offline for the clerk &middot; Generated {esc(roster["generated_at_local"])}</p>
  <div class="stats">
    <div class="stat"><b>{s["packets_reviewed"]}</b><span>Packets reviewed</span></div>
    <div class="stat"><b>{s["approved"]}</b><span>Approved vendors</span></div>
    <div class="stat"><b>{s["not_cleared"]}</b><span>Not cleared</span></div>
    <div class="stat"><b>{s["private_fields_removed"]}</b><span>Private fields removed</span></div>
  </div>
  <section class="card">
    <h2>Roster (public-safe)</h2>
    <table>
      <thead><tr><th>Vendor</th><th>Permit #</th><th>Status</th><th>Clerk notes</th><th>public listing</th></tr></thead>
      <tbody>{''.join(rows)}</tbody>
    </table>
  </section>
  <div class="two">
    <section class="card">
      <h2>Compliance summary for the clerk</h2>
      <ul class="counts">{issue_counts}</ul>
      <p class="note">Rules: town permit active through the event date, certificate of liability insurance current through the event date, and a passed propane fire check when propane is used.</p>
    </section>
    <section class="card">
      <h2>Privacy check</h2>
      <ul class="counts">
        <li><span>Private owner fields removed</span><b>{s["private_fields_removed"]}</b></li>
        <li><span>PII pattern hits in this roster</span><b>{s["pii_pattern_hits_in_output"]}</b></li>
        <li><span>Network calls</span><b>0</b></li>
      </ul>
      <p class="note">Only vendor name, cuisine, permit number, compliance status, and voluntary listing choice are carried forward. Owner names, ID numbers, phones, emails, home addresses, birth dates, and license numbers stay out.</p>
    </section>
  </div>
  <section class="card optin">
    <h2>Optional: free public listing</h2>
    <p style="margin:0">Approved vendors may choose, at no cost, to be listed publicly. Listing is voluntary, never required for a permit or event spot, and a vendor can opt out at any time. Vendors who do not opt in are not listed.</p>
  </section>
</main>
</body>
</html>
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    ap.add_argument("--outdir", type=Path, default=DEFAULT_OUT)
    a = ap.parse_args(argv)
    raw = a.input.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    if "FICTIONAL" not in str(data.get("_label", "")).upper():
        print("Refusing: prototype input must be labeled FICTIONAL sample data.", file=sys.stderr)
        return 2
    event = data["event"]
    event_date = dt.date.fromisoformat(event["date"])
    vendors, removed = [], 0
    issue_counts: dict[str, int] = {}
    for p in data["packets"]:
        removed += sum(1 for f in PRIVATE_FIELDS if f in p)
        status, issues = evaluate(p, event_date)
        for i in issues:
            issue_counts[i] = issue_counts.get(i, 0) + 1
        row = {f: p.get(f) for f in PUBLIC_FIELDS}
        row["compliance_status"] = status
        row["issues"] = issues
        # Voluntary opt-in is shown only for vendors who chose it; never inferred.
        row["public_listing_opt_in"] = bool(p.get("public_listing_opt_in")) and status == "Approved"
        vendors.append(row)
    vendors.sort(key=lambda v: (v["compliance_status"] != "Approved", v["vendor_public_name"]))
    now = dt.datetime.now().astimezone()
    roster = {
        "label": "FICTIONAL SAMPLE DATA - public-safe event roster generated offline",
        "event": event,
        "generated_at_local": now.isoformat(timespec="seconds"),
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "summary": {
            "packets_reviewed": len(vendors),
            "approved": sum(v["compliance_status"] == "Approved" for v in vendors),
            "not_cleared": sum(v["compliance_status"] != "Approved" for v in vendors),
            "issue_counts": issue_counts,
            "private_fields_removed": removed,
            "voluntary_public_listing_opt_ins": sum(v["public_listing_opt_in"] for v in vendors),
            "pii_pattern_hits_in_output": 0,
        },
        "vendors": vendors,
        "opt_in_notice": "Approved vendors may choose, at no cost, to be listed publicly. Listing is voluntary and never required for a permit or event spot.",
    }
    json_text = json.dumps(roster, indent=2, ensure_ascii=False)
    html_text = render_html(roster)
    hits = sum(len(rx.findall(json_text)) + len(rx.findall(html_text)) for rx in PII_PATTERNS.values())
    roster["summary"]["pii_pattern_hits_in_output"] = hits
    json_text = json.dumps(roster, indent=2, ensure_ascii=False)
    html_text = render_html(roster)
    a.outdir.mkdir(parents=True, exist_ok=True)
    (a.outdir / "public-event-roster.json").write_text(json_text + "\n", encoding="utf-8")
    (a.outdir / "public-event-roster.html").write_text(html_text, encoding="utf-8")
    print(f"roster json: {a.outdir / 'public-event-roster.json'}")
    print(f"roster html: {a.outdir / 'public-event-roster.html'}")
    print(f"reviewed={len(vendors)} approved={roster['summary']['approved']} not_cleared={roster['summary']['not_cleared']} private_fields_removed={removed} pii_hits={hits}")
    return 0 if hits == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
