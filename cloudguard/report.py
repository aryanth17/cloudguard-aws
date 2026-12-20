import html
import json
from collections import Counter
from datetime import datetime, timezone
from .scanner import risk_score

COLORS = {"CRITICAL": "#b42318", "HIGH": "#dc6803", "MEDIUM": "#ca8504", "LOW": "#475467"}


def to_json(findings, errors):
    return json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "risk_score": risk_score(findings),
        "summary": Counter(f.severity.name for f in findings),
        "findings": [f.to_dict() for f in findings],
        "errors": errors,
    }, indent=2, default=str)


def to_console(findings):
    lines = [f"CloudGuard found {len(findings)} issue(s). Risk score: {risk_score(findings)}/100", ""]
    for f in findings:
        lines.append(f"[{f.severity.name:<8}] {f.check_id:<8} {f.title}")
        lines.append(f"           {f.resource} ({f.region})")
        lines.append(f"           Fix: {f.remediation}")
    return "\n".join(lines)


def to_html(findings, errors):
    counts = Counter(f.severity.name for f in findings)
    rows = "".join(
        f"<tr><td><span class='sev' style='background:{COLORS[f.severity.name]}'>{f.severity.name}</span></td>"
        f"<td>{html.escape(f.check_id)}</td><td>{html.escape(f.title)}<div class='d'>{html.escape(f.description)}</div></td>"
        f"<td>{html.escape(f.resource)}<div class='d'>{html.escape(f.region)}</div></td>"
        f"<td>{html.escape(f.cis_control)}<div class='d'>{html.escape(f.mitre_technique)}</div></td>"
        f"<td>{html.escape(f.remediation)}</td></tr>" for f in findings)
    cards = "".join(f"<div class='card'><b style='color:{c}'>{counts.get(s, 0)}</b>{s.title()}</div>"
                    for s, c in COLORS.items())
    err = "".join(f"<li>{html.escape(e)}</li>" for e in errors)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>CloudGuard Report</title>
<style>body{{font-family:system-ui,sans-serif;margin:32px;color:#101828}}table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid #eaecf0;padding:8px;text-align:left;vertical-align:top;font-size:14px}}
.sev{{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px}}.d{{color:#667085;font-size:12px}}
.cards{{display:flex;gap:12px;margin:16px 0}}.card{{border:1px solid #eaecf0;border-radius:8px;padding:12px 20px}}
.card b{{display:block;font-size:24px}}</style></head><body>
<h1>CloudGuard AWS Security Report</h1><p>Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC} ·
Risk score <b>{risk_score(findings)}/100</b></p><div class="cards">{cards}</div>
<table><tr><th>Severity</th><th>ID</th><th>Finding</th><th>Resource</th><th>Framework</th><th>Remediation</th></tr>{rows}</table>
{"<h3>Scan errors</h3><ul>" + err + "</ul>" if errors else ""}</body></html>"""
