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
    # labels in front of messages
    "label_refused": {"en": "REFUSED: ", "ro": "REFUZAT: "},
    "label_warning": {"en": "WARNING: ", "ro": "ATENȚIE: "},
    "label_error": {"en": "error: ", "ro": "eroare: "},
    # guardrail (FR-02): every refusal happens before nmap starts
    "scope_empty": {"en": "empty target", "ro": "țintă goală"},
    "scope_not_ip": {
        "en": "'{value}' is not an IPv4 address or CIDR range - hostnames and other formats are refused",
        "ro": "'{value}' nu este o adresă IPv4 sau un interval CIDR - numele de calculatoare și alte formate sunt refuzate"},
    "scope_invalid": {"en": "'{value}' is not a valid IPv4 address or range ({detail})",
                      "ro": "'{value}' nu este o adresă sau un interval IPv4 valid ({detail})"},
    "scope_ipv4_only": {"en": "only IPv4 ranges are supported for live scans",
                        "ro": "scanarea live acceptă doar intervale IPv4"},
    "scope_allow_public": {"en": "allowlist entry {net} is a public range - refused",
                           "ro": "intrarea {net} din lista permisă este un interval public - refuzat"},
    "scope_allow_not_attached": {
        "en": "allowlist entry {net} is not a network this laptop is connected to ({on}) - refused",
        "ro": "intrarea {net} din lista permisă nu este o rețea la care e conectat acest laptop ({on}) - refuzat"},
    "scope_public": {
        "en": "{net} is outside private address space (public IP / operator network / this computer) - scanning it is not allowed",
        "ro": "{net} este în afara adreselor private (IP public / rețeaua operatorului / acest calculator) - scanarea nu este permisă"},
    "scope_allow_empty": {"en": "allowlist is empty (network not detected) - pass --allow <your-subnet>",
                          "ro": "lista permisă e goală (rețeaua nu a fost detectată) - folosește --allow <subrețeaua-ta>"},
    "scope_outside": {"en": "{net} is outside the allowlist ({allowed}) - refused",
                      "ro": "{net} este în afara listei permise ({allowed}) - refuzat"},
    "scope_too_big": {"en": "{net} has {count} addresses; the limit is {limit} - scan a smaller range",
                      "ro": "{net} are {count} adrese; limita este {limit} - scanează un interval mai mic"},
    "scope_no_target": {"en": "no target given and no network detected",
                        "ro": "nu ai dat o țintă și nu am detectat nicio rețea"},
    "refuse_second_network": {
        "en": "this laptop is also connected to {others}. The scanner must be on the team hotspot only: disconnect "
              "the other network(s), or name the hotspot interface with --interface (detected default: {iface}).",
        "ro": "acest laptop este conectat și la {others}. Scanarea se face doar de pe hotspot-ul echipei: deconectează "
              "celelalte rețele sau numește interfața hotspot-ului cu --interface (implicit detectată: {iface})."},
    "refuse_wrong_wifi": {
        "en": "this laptop is on the Wi-Fi '{ssid}', not the team hotspot ({prefix}<team-number>). Connect to the team hotspot first.",
        "ro": "acest laptop este pe rețeaua Wi-Fi '{ssid}', nu pe hotspot-ul echipei ({prefix}<număr-echipă>). Conectează-te întâi la hotspot-ul echipei."},
    "warn_wifi_unknown": {
        "en": "could not read the Wi-Fi name of {iface} (cable, USB tethering, or the system hides it). "
              "Make sure this is the team hotspot {prefix}<team-number>.",
        "ro": "nu am putut citi numele rețelei Wi-Fi pe {iface} (cablu, USB tethering sau sistemul îl ascunde). "
              "Verifică să fie hotspot-ul echipei {prefix}<număr-echipă>."},
    "refuse_range": {"en": "{target} is a range - recheck takes one device (an IP address)",
                     "ro": "{target} este un interval - verificarea se face pentru un singur dispozitiv (o adresă IP)"},
    "refuse_self": {"en": "{ip} is this computer - recheck a device on the network",
                    "ro": "{ip} este chiar acest calculator - verifică un dispozitiv din rețea"},
    "no_network": {"en": "cannot detect your network ({detail}) - connect to the team hotspot",
                   "ro": "nu pot detecta rețeaua ({detail}) - conectează-te la hotspot-ul echipei"},
    # live scan
    "in_scope": {"en": "In scope: {target} (allowlist: {allowlist})",
                 "ro": "Permis: {target} (lista permisă: {allowlist})"},
    "dry_run": {"en": "Dry run - nothing was scanned. Command that would run:",
                "ro": "Simulare - nu s-a scanat nimic. Comanda care ar rula:"},
    "dry_run_hint": {"en": "Add --confirm to start the live scan (only on a network you own!).",
                     "ro": "Adaugă --confirm ca să pornești scanarea live (doar pe o rețea care îți aparține!)."},
    "scanning": {"en": "Scanning {target} at <= {rate} packets/s. This can take a few minutes...",
                 "ro": "Scanez {target} cu cel mult {rate} pachete/s. Poate dura câteva minute..."},
    "sudo_note": {"en": "nmap needs administrator rights for this scan - you may be asked for your password.",
                  "ro": "nmap are nevoie de drepturi de administrator pentru această scanare - s-ar putea să ți se ceară parola."},
    "saved_scan": {"en": "Saved scan: {path}", "ro": "Scanare salvată: {path}"},
    # scan files that cannot be used (live check 5)
    "cannot_analyse": {"en": "{name}: cannot be analysed - {reason}", "ro": "{name}: nu poate fi analizat - {reason}"},
    "not_added": {"en": "{name}: not added - {reason}", "ro": "{name}: nu a fost adăugat - {reason}"},
    "file_missing": {"en": "file not found or not a regular file", "ro": "fișierul nu există sau nu este un fișier obișnuit"},
    "file_unreadable": {"en": "cannot read file ({detail})", "ro": "fișierul nu poate fi citit ({detail})"},
    "file_empty": {"en": "file is empty", "ro": "fișierul este gol"},
    "file_too_big": {"en": "file is larger than {mb} MB", "ro": "fișierul este mai mare de {mb} MB"},
    "file_not_xml": {"en": "not valid XML ({detail})", "ro": "XML invalid ({detail})"},
    "file_entities": {"en": "file declares XML entities - refused for safety",
                      "ro": "fișierul declară entități XML - refuzat din motive de siguranță"},
    "file_external": {"en": "file references external XML resources - refused for safety",
                      "ro": "fișierul face trimitere la resurse XML externe - refuzat din motive de siguranță"},
    "file_broken_xml": {"en": "not valid XML - {reason} at line {line} (file truncated or damaged?)",
                        "ro": "XML invalid - {reason} la linia {line} (fișier trunchiat sau deteriorat?)"},
    "file_not_nmap": {"en": "not an nmap XML file (root element is <{tag}>)",
                      "ro": "nu este un fișier XML de la nmap (elementul rădăcină este <{tag}>)"},
    "file_bad_ip": {"en": "invalid IP address in host entry: {value}", "ro": "adresă IP invalidă la un dispozitiv: {value}"},
    "file_bad_port": {"en": "invalid port number {value}", "ro": "număr de port invalid {value}"},
    "file_port_range": {"en": "port number out of range: {port}", "ro": "număr de port în afara limitelor: {port}"},
    # network detection (FR-01)
    "net_cmd_missing": {"en": "command not found: {cmd}", "ro": "comanda nu există: {cmd}"},
    "net_cmd_error": {"en": "could not run {cmd}: {detail}", "ro": "nu am putut rula {cmd}: {detail}"},
    "net_cmd_failed": {"en": "{cmd} failed: {detail}", "ro": "{cmd} a eșuat: {detail}"},
    "net_unsupported_os": {"en": "unsupported operating system: {system}", "ro": "sistem de operare nesuportat: {system}"},
    "net_no_route": {"en": "no default route - are you connected to the hotspot?",
                     "ro": "nicio rută implicită - ești conectat la hotspot?"},
    "net_no_ipv4": {"en": "interface {iface} has no IPv4 address (interfaces with IPv4: {names})",
                    "ro": "interfața {iface} nu are o adresă IPv4 (interfețe cu IPv4: {names})"},
    "net_bad_settings": {"en": "could not understand network settings: {detail}",
                         "ro": "nu am putut înțelege setările de rețea: {detail}"},
    # delete my history (NFR-02)
    "clear_intro": {"en": "This deletes {count} history record(s) and all saved live scans in {home}.",
                    "ro": "Se vor șterge {count} înregistrare(i) din istoric și toate scanările live salvate în {home}."},
    "clear_need_yes": {"en": "add --yes to confirm", "ro": "adaugă --yes ca să confirmi"},
    "clear_prompt": {"en": "Type 'yes' to delete: ", "ro": "Scrie 'yes' ca să ștergi: "},
    "clear_nothing": {"en": "Nothing deleted.", "ro": "Nu s-a șters nimic."},
    "clear_done": {"en": "Deleted {count} file(s). Your history is gone.",
                   "ro": "Am șters {count} fișier(e). Istoricul tău a fost șters."},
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
    # I2-b proof receipt: what one recheck proves
    "receipt": {"en": "PROOF RECEIPT {ip}", "ro": "DOVADA REPARĂRII {ip}"},
    "receipt_before": {"en": "Before", "ro": "Înainte"},
    "receipt_after": {"en": "After", "ro": "După"},
    "receipt_verdict_fixed": {"en": "Fixed: nothing is left open on this device.",
                              "ro": "Reparat: pe acest dispozitiv nu a mai rămas nimic deschis."},
    "receipt_verdict_partly_fixed": {"en": "Partly fixed: some problems are closed, some are still open.",
                                     "ro": "Reparat parțial: unele probleme sunt închise, altele încă deschise."},
    "receipt_verdict_not_fixed": {"en": "Not fixed yet: nothing closed since the scan.",
                                  "ro": "Încă nereparat: nimic nu s-a închis de la scanare."},
    "receipt_verdict_clean": {"en": "Nothing to fix: this device had no findings.",
                              "ro": "Nimic de reparat: acest dispozitiv nu avea probleme."},
    "receipt_verdict_unreachable": {"en": "Not proven: the device did not answer.",
                                    "ro": "Nedovedit: dispozitivul nu a răspuns."},
    "receipt_closed": {"en": "Closed", "ro": "Închis"},
    "receipt_score": {"en": "Network score {before} -> about {after} (if nothing else changed; a full scan makes it official)",
                      "ro": "Scorul rețelei {before} -> aproximativ {after} (dacă nimic altceva nu s-a schimbat; o scanare completă îl face oficial)"},
    "receipt_fingerprint": {"en": "Receipt fingerprint (SHA-256)", "ro": "Amprenta dovezii (SHA-256)"},
    "receipt_file_match": {"en": "file on this computer matches", "ro": "fișierul de pe acest calculator corespunde"},
    "receipt_file_changed": {"en": "FILE CHANGED since the receipt", "ro": "FIȘIERUL S-A SCHIMBAT după dovadă"},
    "receipt_file_missing": {"en": "file not on this computer", "ro": "fișierul nu este pe acest calculator"},
    "receipt_edited": {"en": "The receipt was edited after it was made.", "ro": "Dovada a fost modificată după ce a fost făcută."},
    "receipt_not_recheck": {"en": "a proof receipt needs a recheck record", "ro": "dovada are nevoie de o verificare (recheck)"},
    "receipt_mismatch": {"en": "recheck {recheck} was not compared with scan {scan}",
                         "ro": "verificarea {recheck} nu a fost comparată cu scanarea {scan}"},
    "receipt_none": {"en": "No recheck in the history yet. After a fix run: netcheck recheck <IP> --confirm",
                     "ro": "Nu există încă nicio verificare în istoric. După o reparare rulează: netcheck recheck <IP> --confirm"},
    "receipt_unknown": {"en": "no recheck '{ref}' in the history", "ro": "nu există verificarea '{ref}' în istoric"},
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
