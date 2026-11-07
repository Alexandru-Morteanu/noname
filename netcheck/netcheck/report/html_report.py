"""FR-14: a one-page HTML report a user can print to PDF and send to their IT supplier.

Rendered from report.analysis_to_dict (the same data as the CLI and the CSV), so the
report cannot disagree with them. Everything from the scan is HTML-escaped (NFR-03:
banners and titles are untrusted). Self-contained: inline CSS with print rules, no
JavaScript, no external requests. Severity is shown with an icon + word, never colour
alone (NFR-08). User-facing text is Romanian or English (NFR-09).
"""

from __future__ import annotations

import html
import time
from typing import Optional

from ..analysis.rules import Analysis
from .report import analysis_to_dict, score_band

# Icon + word per severity, so colour is never the only signal.
_SEV_ICON = {"high": "⛔", "medium": "⚠️", "low": "ℹ️", "info": "✓"}

_UI = {
    "title": {"en": "Network security report", "ro": "Raport de securitate a rețelei"},
    "generated": {"en": "Generated", "ro": "Generat"},
    "file": {"en": "Scan file", "ro": "Fișier scanat"},
    "score": {"en": "Network score", "ro": "Scorul rețelei"},
    "out_of": {"en": "out of 100", "ro": "din 100"},
    "band_good": {"en": "Good", "ro": "Bine"},
    "band_medium": {"en": "Needs attention", "ro": "Necesită atenție"},
    "band_high": {"en": "At risk", "ro": "În pericol"},
    "fix_first": {"en": "Fix this first", "ro": "Rezolvă mai întâi"},
    "devices": {"en": "Devices", "ro": "Dispozitive"},
    "findings": {"en": "Findings (most serious first)", "ro": "Probleme găsite (cele mai grave primele)"},
    "no_findings": {"en": "No findings - nothing from the catalog is exposed.",
                    "ro": "Nicio problemă - nimic din catalog nu este expus."},
    "col_ip": {"en": "IP", "ro": "IP"},
    "col_type": {"en": "Type (guess)", "ro": "Tip (estimat)"},
    "col_vendor": {"en": "Vendor", "ro": "Producător"},
    "col_host": {"en": "Hostname", "ro": "Nume"},
    "col_mac": {"en": "MAC (masked)", "ro": "MAC (mascat)"},
    "col_risk": {"en": "Risk points", "ro": "Puncte de risc"},
    "severity": {"en": "Severity", "ro": "Gravitate"},
    "where": {"en": "Where", "ro": "Unde"},
    "what": {"en": "What it means", "ro": "Ce înseamnă"},
    "how": {"en": "How to fix", "ro": "Cum rezolvi"},
    "evidence": {"en": "Evidence from the scan", "ro": "Dovadă din scanare"},
    "refs": {"en": "References", "ro": "Referințe"},
    "sev_high": {"en": "High", "ro": "Mare"},
    "sev_medium": {"en": "Medium", "ro": "Mediu"},
    "sev_low": {"en": "Low", "ro": "Mic"},
    "sev_info": {"en": "Info", "ro": "Info"},
    "footer": {"en": "Produced by netcheck from a single nmap scan. Findings and score are computed by fixed "
                     "rules, identical on every run.",
               "ro": "Produs de netcheck dintr-o singură scanare nmap. Problemele și scorul sunt calculate de "
                     "reguli fixe, identice la fiecare rulare."},
}

_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
       font-size: 16px; line-height: 1.5; color: #1a1a1a; margin: 0; padding: 24px;
       max-width: 900px; margin: 0 auto; background: #fff; }
h1 { font-size: 1.6rem; margin: 0 0 4px; }
h2 { font-size: 1.2rem; margin: 28px 0 10px; border-bottom: 2px solid #e2e2e2; padding-bottom: 4px; }
.meta { color: #555; font-size: 0.95rem; margin-bottom: 16px; }
.score { display: flex; align-items: baseline; gap: 12px; padding: 14px 18px; border-radius: 10px;
         border: 2px solid; font-weight: 700; }
.score .num { font-size: 2.2rem; }
.band-good { background: #e7f6e7; border-color: #1e7a1e; color: #11520f; }
.band-medium { background: #fff6e0; border-color: #a66b00; color: #6d4700; }
.band-high { background: #fde8e8; border-color: #a11; color: #7a0c0c; }
.fixfirst { margin: 16px 0; padding: 14px 18px; border-left: 6px solid #a66b00; background: #fff9ec; border-radius: 6px; }
.fixfirst .label { font-weight: 700; text-transform: uppercase; font-size: 0.8rem; letter-spacing: .03em; color: #6d4700; }
table { width: 100%; border-collapse: collapse; margin-top: 8px; }
th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid #e2e2e2; vertical-align: top; }
th { font-size: 0.85rem; text-transform: uppercase; letter-spacing: .02em; color: #444; }
.finding { margin: 14px 0; padding: 14px 16px; border: 1px solid #ddd; border-radius: 8px; page-break-inside: avoid; }
.finding h3 { margin: 0 0 6px; font-size: 1.05rem; }
.sev { display: inline-block; font-weight: 700; padding: 1px 8px; border-radius: 999px; font-size: 0.85rem; }
.sev-high { background: #fde8e8; color: #7a0c0c; }
.sev-medium { background: #fff6e0; color: #6d4700; }
.sev-low { background: #eaf1fb; color: #1b3a6b; }
.sev-info { background: #eee; color: #333; }
.where { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: #333; }
ol { margin: 6px 0 6px 1.1rem; padding: 0; }
.evidence { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85rem;
            color: #444; background: #f6f6f6; padding: 6px 8px; border-radius: 5px; margin-top: 6px; }
.refs { font-size: 0.85rem; color: #555; margin-top: 6px; }
footer { margin-top: 32px; padding-top: 10px; border-top: 1px solid #e2e2e2; color: #666; font-size: 0.85rem; }
@media print { body { padding: 0; } h2 { break-after: avoid; } a { color: inherit; text-decoration: none; } }
"""


def _u(key: str, lang: str) -> str:
    entry = _UI[key]
    return entry.get(lang) or entry["en"]


def _esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def render_report(analysis: Analysis, gateway: Optional[str] = None, lang: str = "en") -> str:
    if lang not in ("en", "ro"):
        lang = "en"
    data = analysis_to_dict(analysis, gateway)
    style, band_key = score_band(data["network_score"])
    band_css = {"good": "band-good", "medium": "band-medium", "high": "band-high"}[style]
    band_word = _u({"band_good": "band_good", "band_medium": "band_medium", "band_high": "band_high"}[band_key], lang)
    when = time.strftime("%Y-%m-%d %H:%M")

    parts = [
        "<!DOCTYPE html>",
        f'<html lang="{lang}"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{_esc(_u('title', lang))} - {_esc(data['file'])}</title>",
        f"<style>{_CSS}</style></head><body>",
        f"<h1>{_esc(_u('title', lang))}</h1>",
        f'<p class="meta">{_esc(_u("file", lang))}: <strong>{_esc(data["file"])}</strong> · '
        f'{_esc(_u("generated", lang))}: {when}</p>',
        f'<div class="score {band_css}"><span class="num">{data["network_score"]}</span>'
        f'<span>{_esc(_u("score", lang))} · {_esc(band_word)} · {_esc(_u("out_of", lang))}</span></div>',
    ]

    # Fix this first
    ff = data["first_fix"]
    if ff:
        finding = next((f for f in data["findings"] if f["ip"] == ff["ip"] and f["port"] == ff["port"]
                        and f["code"] == ff["code"]), None)
        if finding:
            where = f'{finding["ip"]}:{finding["port"]}' if finding["port"] is not None else finding["ip"]
            step1 = finding["fix_steps"][lang][0] if finding["fix_steps"][lang] else ""
            parts.append(
                f'<div class="fixfirst"><div class="label">{_esc(_u("fix_first", lang))}</div>'
                f'<div><strong>{_esc(finding["title"][lang])}</strong> '
                f'(<span class="where">{_esc(where)}</span>)</div>'
                f'<div>{_esc(step1)}</div></div>'
            )

    # Devices
    parts.append(f"<h2>{_esc(_u('devices', lang))} ({len(data['hosts'])})</h2>")
    parts.append("<table><thead><tr>"
                 + "".join(f"<th>{_esc(_u(k, lang))}</th>" for k in
                           ("col_ip", "col_type", "col_vendor", "col_host", "col_mac", "col_risk"))
                 + "</tr></thead><tbody>")
    for h in data["hosts"]:
        parts.append(
            "<tr>"
            f'<td class="where">{_esc(h["ip"])}</td>'
            f'<td>{_esc(h["device_type_label"][lang])}</td>'
            f'<td>{_esc(h["vendor"] or "-")}</td>'
            f'<td>{_esc(h["hostname"] or "-")}</td>'
            f'<td class="where">{_esc(h["mac_masked"])}</td>'
            f'<td>{h["risk_points"]}</td>'
            "</tr>"
        )
    parts.append("</tbody></table>")

    # Findings
    parts.append(f"<h2>{_esc(_u('findings', lang))} ({len(data['findings'])})</h2>")
    if not data["findings"]:
        parts.append(f"<p>{_esc(_u('no_findings', lang))}</p>")
    for f in data["findings"]:
        sev = f["severity"]
        where = f'{f["ip"]}:{f["port"]}' if f["port"] is not None else f["ip"]
        steps = "".join(f"<li>{_esc(s)}</li>" for s in f["fix_steps"][lang])
        refs = "; ".join(_esc(r) for r in f["references"])
        parts.append(
            '<div class="finding">'
            f'<h3>{_SEV_ICON.get(sev, "")} {_esc(f["title"][lang])} '
            f'<span class="sev sev-{sev}">{_esc(_u("sev_" + sev, lang))}</span></h3>'
            f'<p class="where">{_esc(f["code"])} · {_esc(where)}</p>'
            f'<p>{_esc(f["explanation"][lang])}</p>'
            f'<p><strong>{_esc(_u("how", lang))}:</strong></p><ol>{steps}</ol>'
            f'<p class="evidence">{_esc(_u("evidence", lang))}: {_esc(f["evidence"])}</p>'
            + (f'<p class="refs">{_esc(_u("refs", lang))}: {refs}</p>' if refs else "")
            + "</div>"
        )

    parts.append(f"<footer>{_esc(_u('footer', lang))}</footer>")
    parts.append("</body></html>")
    return "\n".join(parts)
