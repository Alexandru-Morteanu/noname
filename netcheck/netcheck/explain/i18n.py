"""User-facing interface strings in English and Romanian (NFR-09)."""

from __future__ import annotations

import os

LANGS = ("en", "ro")

STRINGS = {
    "scanned": {"en": "scanned {when} · nmap {ver} · {n} device(s) up",
                "ro": "scanat {when} · nmap {ver} · {n} dispozitiv(e) active"},
    "unknown_time": {"en": "unknown time", "ro": "dată necunoscută"},
    "score": {"en": "NETWORK SCORE", "ro": "SCORUL REȚELEI"},
    "band_good": {"en": "GOOD", "ro": "BINE"},
    "band_medium": {"en": "NEEDS ATTENTION", "ro": "NECESITĂ ATENȚIE"},
    "band_high": {"en": "AT RISK", "ro": "ÎN PERICOL"},
    "most_dangerous": {"en": "Most dangerous device: {ip} ({name}, {kind}) - {pts} risk points",
                       "ro": "Cel mai periculos dispozitiv: {ip} ({name}, {kind}) - {pts} puncte de risc"},
    "do_first": {"en": "What to do first", "ro": "Ce faci mai întâi"},
    "unnamed": {"en": "unnamed device", "ro": "dispozitiv fără nume"},
    "devices": {"en": "DEVICES", "ro": "DISPOZITIVE"},
    "col_ip": {"en": "IP", "ro": "IP"},
    "col_mac": {"en": "MAC (masked)", "ro": "MAC (mascat)"},
    "col_vendor": {"en": "Vendor", "ro": "Producător"},
    "col_host": {"en": "Hostname", "ro": "Nume"},
    "col_type": {"en": "Type (guess)", "ro": "Tip (estimat)"},
    "private_mac": {"en": "private MAC", "ro": "MAC privat"},
    "not_open": {"en": "(not open - ignored)", "ro": "(nu e deschis - ignorat)"},
    "findings": {"en": "FINDINGS", "ro": "PROBLEME GĂSITE"},
    "most_first": {"en": "most dangerous first", "ro": "cele mai periculoase primele"},
    "no_findings": {"en": "No findings - nothing from the catalog is exposed.",
                    "ro": "Nicio problemă - nimic din catalog nu este expus."},
    "evidence": {"en": "evidence", "ro": "dovadă"},
    "how_to_fix": {"en": "How to fix", "ro": "Cum rezolvi"},
    "refs": {"en": "references", "ro": "referințe"},
    "sev_high": {"en": "HIGH", "ro": "MARE"},
    "sev_medium": {"en": "MEDIUM", "ro": "MEDIU"},
    "sev_low": {"en": "LOW", "ro": "MIC"},
    "sev_info": {"en": "INFO", "ro": "INFO"},
    # history / diff
    "changes": {"en": "CHANGES", "ro": "SCHIMBĂRI"},
    "score_trend": {"en": "Score", "ro": "Scor"},
    "better": {"en": "better", "ro": "mai bine"},
    "worse": {"en": "worse", "ro": "mai rău"},
    "same": {"en": "no change", "ro": "neschimbat"},
    "resolved": {"en": "RESOLVED findings", "ro": "Probleme REZOLVATE"},
    "tag_resolved": {"en": "RESOLVED", "ro": "REZOLVAT"},
    "tag_new": {"en": "NEW     ", "ro": "NOU     "},
    "new_findings": {"en": "NEW findings", "ro": "Probleme NOI"},
    "new_devices": {"en": "New devices", "ro": "Dispozitive noi"},
    "removed_devices": {"en": "Devices no longer seen", "ro": "Dispozitive care nu mai apar"},
    "opened_ports": {"en": "Newly opened ports", "ro": "Porturi deschise de curând"},
    "closed_ports": {"en": "Closed ports", "ro": "Porturi închise"},
    "none": {"en": "none", "ro": "niciunul"},
    "alerts": {"en": "ALERTS", "ro": "ALERTE"},
    "alert_device": {"en": "New device on the network: {what}", "ro": "Dispozitiv nou în rețea: {what}"},
    "alert_port": {"en": "Newly opened port: {what}", "ro": "Port deschis nou: {what}"},
    "no_alerts": {"en": "No new devices or newly opened ports.", "ro": "Niciun dispozitiv nou și niciun port deschis nou."},
    "first_scan": {"en": "This is the first scan of this network in the history - nothing to compare yet.",
                   "ro": "Aceasta este prima scanare a acestei rețele în istoric - încă nu avem cu ce compara."},
    "history": {"en": "HISTORY", "ro": "ISTORIC"},
    "history_empty": {"en": "History is empty.", "ro": "Istoricul este gol."},
    # recheck: one device again, after a fix
    "recheck": {"en": "RECHECK {ip} - compared with the scan of {when}",
                "ro": "VERIFICARE {ip} - comparat cu scanarea din {when}"},
    "recheck_resolved": {"en": "Resolved", "ro": "Rezolvat"},
    "recheck_still_open": {"en": "Still open", "ro": "Încă deschis"},
    "recheck_new": {"en": "New since that scan", "ro": "Nou față de acea scanare"},
    "recheck_all_clear": {"en": "This device has no findings left.", "ro": "Acest dispozitiv nu mai are nicio problemă."},
    "recheck_unreachable": {
        "en": "The device did not answer, so nothing can be confirmed as fixed. Is it switched on and on the hotspot?",
        "ro": "Dispozitivul nu a răspuns, deci nu putem confirma nicio reparație. Este pornit și conectat la hotspot?"},
    "recheck_note": {
        "en": "A recheck looks at this one device only; the network score and its history stay as they were.",
        "ro": "O verificare privește doar acest dispozitiv; scorul rețelei și istoricul ei rămân neschimbate."},
    "recheck_no_base": {
        "en": "There is no earlier scan of {ip} in the history, so there is nothing to compare with. Run a full scan first: netcheck scan --confirm",
        "ro": "Nu există o scanare anterioară a lui {ip} în istoric, deci nu avem cu ce compara. Fă întâi o scanare completă: netcheck scan --confirm"},
    # I1-b best-next-fix plan
    "fix_plan": {"en": "FIX PLAN - biggest win first", "ro": "PLAN DE REPARARE - cel mai mare câștig întâi"},
    "fix_plan_empty": {"en": "Nothing to fix - the network is already clean.",
                       "ro": "Nimic de reparat - rețeaua este deja curată."},
    "fix_plan_step": {"en": "Fix this -> score {before} -> {after} · {effort}",
                      "ro": "Rezolvă asta -> scor {before} -> {after} · {effort}"},
    "fix_plan_gain": {"en": "+{gain} points", "ro": "+{gain} puncte"},
    # I5-b "something new"
    "new_nothing": {"en": "Nothing new since the last scan.", "ro": "Nimic nou de la ultima scanare."},
    "new_device_plain": {"en": "A new device appeared: {where}.", "ro": "A apărut un dispozitiv nou: {where}."},
    "new_port_plain": {"en": "On {ip}, {what} is now open.", "ro": "Pe {ip}, {what} este acum deschis."},
    # I3-b helper card
    "helper_plain_title": {"en": "For you", "ro": "Pentru tine"},
    "helper_tech_title": {"en": "For the person who helps you", "ro": "Pentru cine te ajută"},
}


def default_lang() -> str:
    lang = os.environ.get("NETCHECK_LANG", "en").lower()
    return lang if lang in LANGS else "en"


def t(key: str, lang: str = "en", **kw) -> str:
    entry = STRINGS[key]
    text = entry.get(lang) or entry["en"]
    return text.format(**kw) if kw else text
