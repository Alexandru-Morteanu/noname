"""FR-07 / FR-08: plain-language explanations and step-by-step fixes, in English and Romanian.

Built-in text (no LLM needed, so it always works and never invents anything).
Placeholders are filled ONLY from the scan itself (NFR-06):
  {where}   "192.168.1.1 (router.lan, Router / gateway)"
  {ip}      device IP            {port}     port number
  {service} product or service   {version}  version string
  {title}   web page title
Rules for the text: max 2 sentences per explanation, 1-5 steps per fix, every
technical word explained in brackets the first time it appears.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ..parse.devices import device_label, guess_device_type
from ..core.models import Finding, Host
from ..analysis.rules import Analysis, http_title

LANGS = ("en", "ro")


@dataclass(frozen=True)
class Explanation:
    code: str
    lang: str
    title: str
    text: str
    steps: List[str]
    refs: List[str] = field(default_factory=list)
    analogy: str = ""          # I8: one memorable everyday comparison
    effort: str = ""           # I1-b: how hard the first fix is, in plain words


# Recognised references (bonus signal): OWASP IoT Top 10 (2018) and CIS Controls v8(.1).
# Verified against owasp.org and csf.tools (CIS v8.1). Safeguard titles:
#   OWASP I2 Insecure Network Services · I3 Insecure Ecosystem Interfaces
#   I5 Use of Insecure or Outdated Components · I6 Insufficient Privacy Protection
#   I7 Insecure Data Transfer and Storage · I8 Lack of Device Management · I9 Insecure Default Settings
#   CIS 1.1 Establish and Maintain Detailed Enterprise Asset Inventory · 1.2 Address Unauthorized Assets
#   CIS 2.2 Ensure Authorized Software is Currently Supported · 3.3 Configure Data Access Control Lists
#   CIS 3.10 Encrypt Sensitive Data in Transit · 4.6 Securely Manage Enterprise Assets and Software
#   CIS 4.7 Manage Default Accounts · 4.8 Uninstall or Disable Unnecessary Services
#   CIS 5.2 Use Unique Passwords · Control 6 Access Control Management
#   Control 7 Continuous Vulnerability Management · Control 12 Network Infrastructure Management
REFS: Dict[str, List[str]] = {
    "TELNET_OPEN": ["OWASP IoT I2 Insecure Network Services",
                    "OWASP IoT I7 Insecure Data Transfer and Storage", "CIS 4.6", "CIS 4.8"],
    "RDP_EXPOSED": ["OWASP IoT I2 Insecure Network Services", "CIS 4.8", "CIS Control 6 Access Control Management"],
    "VNC_EXPOSED": ["OWASP IoT I2 Insecure Network Services", "CIS 4.8"],
    "DB_EXPOSED": ["OWASP IoT I2 Insecure Network Services", "CIS 3.3", "CIS 4.8"],
    "CAMERA_STREAM_EXPOSED": ["OWASP IoT I6 Insufficient Privacy Protection", "OWASP IoT I9 Insecure Default Settings", "CIS 4.8"],
    "OUTDATED_SERVICE": ["OWASP IoT I5 Use of Insecure or Outdated Components", "CIS 2.2",
                         "CIS Control 7 Continuous Vulnerability Management"],
    "FTP_CLEARTEXT": ["OWASP IoT I7 Insecure Data Transfer and Storage", "CIS 3.10"],
    "HTTP_ADMIN_CLEARTEXT": ["OWASP IoT I3 Insecure Ecosystem Interfaces",
                             "OWASP IoT I7 Insecure Data Transfer and Storage", "CIS 3.10", "CIS 4.6"],
    "SMB_EXPOSED": ["OWASP IoT I2 Insecure Network Services", "CIS 4.8"],
    "MQTT_EXPOSED": ["OWASP IoT I2 Insecure Network Services", "OWASP IoT I3 Insecure Ecosystem Interfaces", "CIS 4.8"],
    "UPNP_EXPOSED": ["OWASP IoT I9 Insecure Default Settings", "CIS 4.8", "CIS Control 12 Network Infrastructure Management"],
    "SNMP_EXPOSED": ["OWASP IoT I9 Insecure Default Settings", "CIS 4.7", "CIS 4.8"],
    "PRINTER_RAW_EXPOSED": ["OWASP IoT I2 Insecure Network Services", "CIS 4.8"],
    "UNKNOWN_DEVICE": ["OWASP IoT I8 Lack of Device Management", "CIS 1.1", "CIS 1.2"],
    "SSH_OPEN": ["CIS 4.8", "CIS 5.2"],
}

# I8 - "everyday comparisons": one memorable line per code, RO + EN. These are
# flavour, never a claim about the scan, so they take no placeholders.
ANALOGIES: Dict[str, Dict[str, str]] = {
    "TELNET_OPEN": {
        "en": "Telnet is like shouting your password across a crowded room - everyone nearby hears it.",
        "ro": "Telnet e ca și cum ți-ai striga parola într-o cameră plină - o aude toată lumea din jur.",
    },
    "RDP_EXPOSED": {
        "en": "It is like leaving the key to your whole computer under the doormat for anyone who knocks.",
        "ro": "E ca și cum ai lăsa cheia întregului calculator sub preș, pentru oricine bate la ușă.",
    },
    "VNC_EXPOSED": {
        "en": "It is like a window with the curtains open - anyone passing by can watch, and some can climb in.",
        "ro": "E ca o fereastră cu perdelele trase - oricine trece poate privi, iar unii pot și intra.",
    },
    "DB_EXPOSED": {
        "en": "It is like leaving your filing cabinet unlocked in a public hallway.",
        "ro": "E ca și cum ai lăsa dulapul cu dosare descuiat pe un hol public.",
    },
    "CAMERA_STREAM_EXPOSED": {
        "en": "It is like putting your home-camera feed on a screen in the front window.",
        "ro": "E ca și cum ai pune imaginea camerei de acasă pe un ecran în vitrina de la stradă.",
    },
    "OUTDATED_SERVICE": {
        "en": "It is like a lock whose master key was leaked years ago - thieves already have a copy.",
        "ro": "E ca o broască a cărei cheie universală s-a aflat acum ani - hoții au deja o copie.",
    },
    "FTP_CLEARTEXT": {
        "en": "It is like mailing your letters on open postcards that every postman can read.",
        "ro": "E ca și cum ai trimite scrisorile pe cărți poștale deschise, pe care le citește orice poștaș.",
    },
    "HTTP_ADMIN_CLEARTEXT": {
        "en": "It is like typing your password on a sign everyone on the street can read.",
        "ro": "E ca și cum ți-ai scrie parola pe o pancartă pe care o citește oricine de pe stradă.",
    },
    "SMB_EXPOSED": {
        "en": "It is like leaving your front door open with a sign saying 'files inside, help yourself'.",
        "ro": "E ca și cum ai lăsa ușa deschisă cu un anunț: „fișiere înăuntru, serviți-vă”.",
    },
    "MQTT_EXPOSED": {
        "en": "It is like a house intercom anyone outside can listen to - and press the buttons on.",
        "ro": "E ca un interfon al casei pe care oricine de afară îl poate asculta - și apăsa butoanele.",
    },
    "UPNP_EXPOSED": {
        "en": "It is a door that lets your gadgets cut new doors into the house without asking you.",
        "ro": "E o ușă care le permite gadgeturilor să mai taie uși în casă fără să te întrebe.",
    },
    "SNMP_EXPOSED": {
        "en": "It is like an info desk that answers anyone's questions about your house - often with the factory password 'public'.",
        "ro": "E ca un birou de informații care răspunde oricui despre casa ta - deseori cu parola din fabrică „public”.",
    },
    "PRINTER_RAW_EXPOSED": {
        "en": "It is like a letterbox anyone on the street can post pages into.",
        "ro": "E ca o cutie poștală în care oricine de pe stradă poate băga pagini.",
    },
    "UNKNOWN_DEVICE": {
        "en": "It is like a stranger standing in your hallway that nobody in the house recognises.",
        "ro": "E ca un necunoscut care stă pe holul tău și pe care nimeni din casă nu-l recunoaște.",
    },
    "SSH_OPEN": {
        "en": "It is a solid, locked door - safe as long as the key (its password) is strong.",
        "ro": "E o ușă solidă și încuiată - sigură atâta timp cât cheia (parola) e puternică.",
    },
}

# I1-b - how much work the first fix is, in plain words. Used by report.fix_plan
# to say "about 2 min, no tools". Keyed by catalog code; RO + EN.
EFFORT: Dict[str, Dict[str, str]] = {
    # a setting you toggle off in a menu
    "TELNET_OPEN": {"en": "about 5 min, settings only", "ro": "circa 5 min, doar din setări"},
    "RDP_EXPOSED": {"en": "about 2 min, settings only", "ro": "circa 2 min, doar din setări"},
    "VNC_EXPOSED": {"en": "about 2 min, settings only", "ro": "circa 2 min, doar din setări"},
    "FTP_CLEARTEXT": {"en": "about 5 min, settings only", "ro": "circa 5 min, doar din setări"},
    "SMB_EXPOSED": {"en": "about 5 min, settings only", "ro": "circa 5 min, doar din setări"},
    "UPNP_EXPOSED": {"en": "about 2 min on the router", "ro": "circa 2 min, din router"},
    "SNMP_EXPOSED": {"en": "about 5 min, settings only", "ro": "circa 5 min, doar din setări"},
    "PRINTER_RAW_EXPOSED": {"en": "about 5 min, settings only", "ro": "circa 5 min, doar din setări"},
    "HTTP_ADMIN_CLEARTEXT": {"en": "about 10 min, settings only", "ro": "circa 10 min, doar din setări"},
    "MQTT_EXPOSED": {"en": "about 10 min, settings only", "ro": "circa 10 min, doar din setări"},
    # needs a password or a key
    "DB_EXPOSED": {"en": "about 15 min, set a password", "ro": "circa 15 min, pune o parolă"},
    "CAMERA_STREAM_EXPOSED": {"en": "about 10 min, change the password", "ro": "circa 10 min, schimbă parola"},
    # needs an update, which takes longer
    "OUTDATED_SERVICE": {"en": "about 20 min, needs an update", "ro": "circa 20 min, necesită o actualizare"},
    # identify / check
    "UNKNOWN_DEVICE": {"en": "about 10 min to track it down", "ro": "circa 10 min ca să-l depistezi"},
    "SSH_OPEN": {"en": "about 5 min if you want to turn it off", "ro": "circa 5 min dacă vrei să-l oprești"},
}

# I1-b - rough effort rank (lower = easier) for ordering the fix plan when two
# fixes give the same point gain: a menu toggle beats a password beats an update.
EFFORT_RANK: Dict[str, int] = {
    "RDP_EXPOSED": 1, "VNC_EXPOSED": 1, "UPNP_EXPOSED": 1,
    "TELNET_OPEN": 2, "FTP_CLEARTEXT": 2, "SMB_EXPOSED": 2, "SNMP_EXPOSED": 2,
    "PRINTER_RAW_EXPOSED": 2, "SSH_OPEN": 2,
    "HTTP_ADMIN_CLEARTEXT": 3, "MQTT_EXPOSED": 3, "UNKNOWN_DEVICE": 3,
    "CAMERA_STREAM_EXPOSED": 4, "DB_EXPOSED": 4,
    "OUTDATED_SERVICE": 5,
}

TEXTS: Dict[str, Dict[str, dict]] = {
    "TELNET_OPEN": {
        "en": {
            "title": "Old remote login without a lock",
            "text": "The device {where} lets people log in from another computer with Telnet, an old method that sends "
                    "your password as plain, readable text. Anyone on your Wi-Fi could read it and take control of the device.",
            "steps": [
                "Open the device's settings page or app (for a router: type http://{ip} in your browser).",
                "Look for \"Telnet\" (often under Administration, System or Advanced) and switch it off.",
                "If there is no such switch, install the newest update (firmware) from the maker - new versions usually remove Telnet.",
                "Change the device's password to a long one that you use nowhere else.",
                "Scan again with netcheck to check that the problem is gone.",
            ],
        },
        "ro": {
            "title": "Conectare de la distanță veche, fără lacăt",
            "text": "Dispozitivul {where} permite conectarea de pe alt calculator prin Telnet, o metodă veche care trimite "
                    "parola ca text simplu, ușor de citit. Oricine e pe Wi-Fi-ul tău o poate vedea și poate prelua controlul dispozitivului.",
            "steps": [
                "Deschide pagina de setări sau aplicația dispozitivului (pentru router: scrie http://{ip} în browser).",
                "Caută opțiunea „Telnet” (de obicei la Administrare, Sistem sau Avansat) și dezactiveaz-o.",
                "Dacă opțiunea nu există, instalează cea mai nouă actualizare (firmware) de la producător - versiunile noi de obicei elimină Telnet.",
                "Schimbă parola dispozitivului cu una lungă, pe care nu o folosești în altă parte.",
                "Scanează din nou cu netcheck ca să verifici că problema a dispărut.",
            ],
        },
    },
    "RDP_EXPOSED": {
        "en": {
            "title": "Remote Desktop is switched on",
            "text": "The computer {where} accepts Remote Desktop, which lets someone see and control the whole computer "
                    "from somewhere else. Attackers often try to guess these passwords, so keep it on only if you really use it.",
            "steps": [
                "On that Windows computer open Settings > System > Remote Desktop.",
                "If you do not use it, switch Remote Desktop off.",
                "If you need it, keep \"Require Network Level Authentication\" on and give every account a long, unique password.",
                "In your router settings, under \"Port forwarding\", delete any rule that points to this computer, so it cannot be reached from the internet.",
                "Install all Windows updates (Settings > Windows Update).",
            ],
        },
        "ro": {
            "title": "Desktop la distanță este pornit",
            "text": "Calculatorul {where} acceptă Desktop la distanță (Remote Desktop), prin care cineva poate vedea și controla "
                    "tot calculatorul din altă parte. Atacatorii încearcă des să ghicească aceste parole, așa că lasă-l pornit doar dacă îl folosești.",
            "steps": [
                "Pe acel calculator cu Windows deschide Setări > Sistem > Desktop la distanță.",
                "Dacă nu îl folosești, dezactivează Desktop la distanță.",
                "Dacă ai nevoie de el, lasă activă opțiunea „Necesită autentificare la nivel de rețea” și pune fiecărui cont o parolă lungă și unică.",
                "În setările routerului, la „Port forwarding” (redirecționare), șterge orice regulă către acest calculator, ca să nu poată fi accesat din internet.",
                "Instalează toate actualizările Windows (Setări > Windows Update).",
            ],
        },
    },
    "VNC_EXPOSED": {
        "en": {
            "title": "Screen sharing is open",
            "text": "The device {where} runs VNC, a screen-sharing program that lets someone watch and control the screen "
                    "from another device. Many VNC setups have a weak password or none, so strangers on your network could use it.",
            "steps": [
                "Find the screen-sharing program on that device (for example VNC Server or TightVNC; on a Mac: System Settings > General > Sharing > Screen Sharing).",
                "Turn it off if you do not need it.",
                "If you need it, set a long, unique password and allow only your own devices.",
                "In your router settings, under \"Port forwarding\", delete any rule that points to this device.",
            ],
        },
        "ro": {
            "title": "Partajarea ecranului este deschisă",
            "text": "Dispozitivul {where} rulează VNC, un program de partajare a ecranului prin care cineva poate vedea și controla "
                    "ecranul de pe alt dispozitiv. Multe instalări VNC au parolă slabă sau deloc, așa că persoane străine din rețea l-ar putea folosi.",
            "steps": [
                "Găsește programul de partajare a ecranului pe acel dispozitiv (de exemplu VNC Server sau TightVNC; pe Mac: Setări sistem > General > Partajare > Partajare ecran).",
                "Oprește-l dacă nu ai nevoie de el.",
                "Dacă ai nevoie de el, pune o parolă lungă și unică și permite accesul doar de pe dispozitivele tale.",
                "În setările routerului, la „Port forwarding” (redirecționare), șterge orice regulă către acest dispozitiv.",
            ],
        },
    },
    "DB_EXPOSED": {
        "en": {
            "title": "Database open to the network",
            "text": "The device {where} runs a database ({service}) that other devices on your network can connect to directly. "
                    "If it has no password or a weak one, anyone on your Wi-Fi could read, change or delete the stored data.",
            "steps": [
                "Ask yourself (or whoever installed it) whether other devices really need this database.",
                "If not, set it to accept connections only from the same computer: in its settings file use 127.0.0.1 (meaning \"this computer only\") as the listen address.",
                "Turn on a password for every database user (for Redis: the \"requirepass\" setting).",
                "Turn on the computer's firewall (the built-in traffic filter) and allow the database only from the devices that need it.",
                "Restart the database and scan again.",
            ],
        },
        "ro": {
            "title": "Bază de date deschisă în rețea",
            "text": "Dispozitivul {where} rulează o bază de date ({service}) la care alte dispozitive din rețea se pot conecta direct. "
                    "Dacă nu are parolă sau are una slabă, oricine e pe Wi-Fi poate citi, modifica sau șterge datele.",
            "steps": [
                "Întreabă-te (sau întreabă pe cine a instalat-o) dacă alte dispozitive chiar au nevoie de această bază de date.",
                "Dacă nu, setează-o să accepte conexiuni doar de pe același calculator: în fișierul ei de setări folosește adresa 127.0.0.1 (adică „doar acest calculator”).",
                "Activează o parolă pentru fiecare utilizator al bazei de date (pentru Redis: setarea „requirepass”).",
                "Pornește firewall-ul calculatorului (filtrul de trafic inclus) și permite accesul la baza de date doar de pe dispozitivele care au nevoie.",
                "Repornește baza de date și scanează din nou.",
            ],
        },
    },
    "CAMERA_STREAM_EXPOSED": {
        "en": {
            "title": "Camera video can be watched on the network",
            "text": "The camera {where} sends its live video over RTSP, a streaming method that often needs no password or "
                    "still uses the factory one. Anyone on your Wi-Fi might be able to watch what the camera films.",
            "steps": [
                "Open the camera's app or its settings page (for example http://{ip}).",
                "Change the factory password to a long, unique one.",
                "Turn RTSP off if you only watch the camera in its app, or turn on a password (\"authentication\") for RTSP.",
                "Install the newest update (firmware) from the maker.",
                "If your router has a guest Wi-Fi, move the cameras there so they are kept apart from your computers.",
            ],
        },
        "ro": {
            "title": "Imaginea camerei poate fi văzută în rețea",
            "text": "Camera {where} transmite imaginea live prin RTSP, o metodă de streaming care de multe ori nu cere parolă "
                    "sau folosește încă parola din fabrică. Oricine e pe Wi-Fi-ul tău ar putea vedea ce filmează camera.",
            "steps": [
                "Deschide aplicația camerei sau pagina ei de setări (de exemplu http://{ip}).",
                "Schimbă parola din fabrică cu una lungă și unică.",
                "Dezactivează RTSP dacă te uiți la cameră doar din aplicație, sau activează o parolă („autentificare”) pentru RTSP.",
                "Instalează cea mai nouă actualizare (firmware) de la producător.",
                "Dacă routerul are rețea Wi-Fi pentru oaspeți, mută camerele acolo, ca să fie separate de calculatoare.",
            ],
        },
    },
    "OUTDATED_SERVICE": {
        "en": {
            "title": "Old software with known security holes",
            "text": "The device {where} runs {service} {version}, a version that is known to have security holes. "
                    "Attackers have ready-made tools for old versions like this, so it should be updated or switched off.",
            "steps": [
                "Look in the device's update menu or on the maker's website for a newer version of {service}.",
                "Install the update (on Linux, for example: sudo apt update && sudo apt upgrade).",
                "If there is no update or you do not need this program, switch it off or uninstall it.",
                "If the device is too old to get updates, plan to replace it.",
                "Scan again to confirm that the old version is gone.",
            ],
        },
        "ro": {
            "title": "Program vechi cu probleme de securitate cunoscute",
            "text": "Dispozitivul {where} rulează {service} {version}, o versiune despre care se știe că are probleme de securitate. "
                    "Atacatorii au unelte gata făcute pentru versiuni vechi ca aceasta, așa că trebuie actualizată sau oprită.",
            "steps": [
                "Caută în meniul de actualizări al dispozitivului sau pe site-ul producătorului o versiune mai nouă de {service}.",
                "Instalează actualizarea (pe Linux, de exemplu: sudo apt update && sudo apt upgrade).",
                "Dacă nu există actualizare sau nu ai nevoie de acest program, oprește-l sau dezinstalează-l.",
                "Dacă dispozitivul e prea vechi ca să mai primească actualizări, plănuiește să-l înlocuiești.",
                "Scanează din nou ca să confirmi că versiunea veche a dispărut.",
            ],
        },
    },
    "FTP_CLEARTEXT": {
        "en": {
            "title": "Files sent without protection",
            "text": "The device {where} offers FTP, an old way to copy files that sends passwords and files as plain, readable text. "
                    "Anyone on your Wi-Fi could catch and read them.",
            "steps": [
                "Open the settings of the FTP program or app on that device.",
                "If you do not use it, stop the FTP server.",
                "If you need to share files, switch to a safer option such as SFTP or FTPS (versions that lock the data while it travels).",
                "Change the FTP password, because others may already have seen it.",
            ],
        },
        "ro": {
            "title": "Fișiere trimise fără protecție",
            "text": "Dispozitivul {where} oferă FTP, o metodă veche de copiere a fișierelor care trimite parolele și fișierele ca text simplu, ușor de citit. "
                    "Oricine e pe Wi-Fi-ul tău le-ar putea intercepta și citi.",
            "steps": [
                "Deschide setările programului sau aplicației FTP de pe acel dispozitiv.",
                "Dacă nu îl folosești, oprește serverul FTP.",
                "Dacă ai nevoie să partajezi fișiere, treci la o variantă mai sigură, ca SFTP sau FTPS (versiuni care încuie datele cât timp circulă).",
                "Schimbă parola FTP, pentru că e posibil să fi văzut-o deja alții.",
            ],
        },
    },
    "HTTP_ADMIN_CLEARTEXT": {
        "en": {
            "title": "Settings page without a padlock",
            "text": "The settings page of the device {where}, called \"{title}\", opens over plain HTTP, without the padlock (HTTPS) you know from your browser. "
                    "The password you type there travels unprotected, so others on your Wi-Fi could read it.",
            "steps": [
                "Open the settings page (http://{ip}:{port}) and look for \"HTTPS\", \"SSL\" or \"Secure management\" (often under Administration or System).",
                "Turn HTTPS on and turn plain HTTP access off.",
                "From now on open the page with https:// - a warning the first time is normal for home devices.",
                "If there is no HTTPS option, install the newest update (firmware) and log in only from your own, trusted devices.",
                "Change the admin password, because others may already have seen it.",
            ],
        },
        "ro": {
            "title": "Pagină de setări fără lacăt",
            "text": "Pagina de setări a dispozitivului {where}, numită „{title}”, se deschide prin HTTP simplu, fără lacătul (HTTPS) pe care îl știi din browser. "
                    "Parola pe care o scrii acolo circulă neprotejată, așa că alții de pe Wi-Fi ar putea s-o citească.",
            "steps": [
                "Deschide pagina de setări (http://{ip}:{port}) și caută „HTTPS”, „SSL” sau „Administrare securizată” (de obicei la Administrare sau Sistem).",
                "Activează HTTPS și dezactivează accesul prin HTTP simplu.",
                "De acum deschide pagina cu https:// - un avertisment la prima deschidere e normal la dispozitivele de acasă.",
                "Dacă nu există opțiunea HTTPS, instalează cea mai nouă actualizare (firmware) și conectează-te doar de pe dispozitivele tale de încredere.",
                "Schimbă parola de administrator, pentru că e posibil să fi văzut-o deja alții.",
            ],
        },
    },
    "SMB_EXPOSED": {
        "en": {
            "title": "File sharing is open",
            "text": "The device {where} shares folders over the network with Windows file sharing (SMB). "
                    "If a folder is shared with everyone or the password is weak, others on your Wi-Fi can open, copy or delete your files.",
            "steps": [
                "Check which folders are shared (Windows: right-click Start > Computer Management > Shared Folders > Shares; on a NAS: open its admin app).",
                "Stop sharing the folders you do not need and remove access for \"Everyone\" and \"Guest\".",
                "Give every account that can open the shared folders a long, unique password.",
                "If you never share files, turn off \"File and printer sharing\" (Windows: Settings > Network & internet > Advanced sharing settings).",
                "In your router settings, under \"Port forwarding\", make sure no rule points to this device.",
            ],
        },
        "ro": {
            "title": "Partajarea de fișiere este deschisă",
            "text": "Dispozitivul {where} partajează foldere în rețea prin partajarea de fișiere Windows (SMB). "
                    "Dacă un folder e partajat cu toată lumea sau parola e slabă, alții de pe Wi-Fi îți pot deschide, copia sau șterge fișierele.",
            "steps": [
                "Verifică ce foldere sunt partajate (Windows: clic dreapta pe Start > Gestionare computer > Foldere partajate > Partajări; la un NAS: deschide aplicația lui de administrare).",
                "Oprește partajarea folderelor de care nu ai nevoie și scoate accesul pentru „Everyone” (Oricine) și „Guest” (Invitat).",
                "Pune o parolă lungă și unică fiecărui cont care poate deschide folderele partajate.",
                "Dacă nu partajezi niciodată fișiere, dezactivează „Partajarea fișierelor și a imprimantelor” (Windows: Setări > Rețea și internet > Setări de partajare avansate).",
                "În setările routerului, la „Port forwarding” (redirecționare), verifică să nu existe nicio regulă către acest dispozitiv.",
            ],
        },
    },
    "MQTT_EXPOSED": {
        "en": {
            "title": "Smart-home message system is open",
            "text": "The device {where} runs an MQTT broker, the \"post office\" that smart-home devices use to send each other messages and commands. "
                    "Without a password, anyone on your Wi-Fi could read those messages or switch your devices on and off.",
            "steps": [
                "Open the settings of the MQTT program (for example Mosquitto, or the MQTT add-on in Home Assistant).",
                "Turn off access without a password (in Mosquitto: allow_anonymous false) and create a user with a long, unique password.",
                "Update your smart-home devices so they log in with that user.",
                "In your router settings, under \"Port forwarding\", make sure no rule points to this device.",
            ],
        },
        "ro": {
            "title": "Sistemul de mesaje al casei inteligente este deschis",
            "text": "Dispozitivul {where} rulează un broker MQTT, „oficiul poștal” prin care dispozitivele casei inteligente își trimit mesaje și comenzi. "
                    "Fără parolă, oricine e pe Wi-Fi poate citi mesajele sau îți poate porni și opri dispozitivele.",
            "steps": [
                "Deschide setările programului MQTT (de exemplu Mosquitto sau extensia MQTT din Home Assistant).",
                "Dezactivează accesul fără parolă (în Mosquitto: allow_anonymous false) și creează un utilizator cu o parolă lungă și unică.",
                "Setează dispozitivele casei inteligente să se conecteze cu acel utilizator.",
                "În setările routerului, la „Port forwarding” (redirecționare), verifică să nu existe nicio regulă către acest dispozitiv.",
            ],
        },
    },
    "UPNP_EXPOSED": {
        "en": {
            "title": "Devices can open doors in your router by themselves",
            "text": "The device {where} has UPnP switched on, which lets any program or gadget on your network open a door from the internet into your home without asking you. "
                    "A hacked gadget could use it to make itself or other devices reachable from the internet.",
            "steps": [
                "Open your router's settings page (for example http://{ip}) and log in.",
                "Find \"UPnP\" (often under Advanced, NAT or Forwarding) and switch it off.",
                "If a game console or app stops working, add by hand only the one rule it needs instead of switching UPnP back on.",
                "Save, restart the router and scan again.",
            ],
        },
        "ro": {
            "title": "Dispozitivele pot deschide singure „uși” în router",
            "text": "Dispozitivul {where} are UPnP pornit, care permite oricărui program sau gadget din rețea să deschidă o „ușă” din internet spre casa ta, fără să te întrebe. "
                    "Un gadget spart ar putea folosi asta ca să se facă accesibil din internet, pe el sau alte dispozitive.",
            "steps": [
                "Deschide pagina de setări a routerului (de exemplu http://{ip}) și autentifică-te.",
                "Găsește „UPnP” (de obicei la Avansat, NAT sau Redirecționare) și dezactivează-l.",
                "Dacă o consolă de jocuri sau o aplicație nu mai merge, adaugă manual doar regula de care are nevoie, în loc să repornești UPnP.",
                "Salvează, repornește routerul și scanează din nou.",
            ],
        },
    },
    "SNMP_EXPOSED": {
        "en": {
            "title": "Device management service is open",
            "text": "The device {where} answers SNMP, a management service that can reveal details about the device and sometimes change its settings. "
                    "It often still uses the factory password \"public\", which everybody knows.",
            "steps": [
                "Open the device's settings page (for example http://{ip}) and look for \"SNMP\" (often under Administration or System).",
                "Switch SNMP off if you do not use a monitoring program (most homes do not).",
                "If you need it, change the \"community\" name (its password) from \"public\" to a long, unique one, or use SNMPv3 with a password.",
                "Save and scan again.",
            ],
        },
        "ro": {
            "title": "Serviciul de administrare a dispozitivului este deschis",
            "text": "Dispozitivul {where} răspunde la SNMP, un serviciu de administrare care poate dezvălui detalii despre dispozitiv și uneori îi poate schimba setările. "
                    "Deseori folosește încă parola din fabrică „public”, pe care o știe toată lumea.",
            "steps": [
                "Deschide pagina de setări a dispozitivului (de exemplu http://{ip}) și caută „SNMP” (de obicei la Administrare sau Sistem).",
                "Dezactivează SNMP dacă nu folosești un program de monitorizare (în majoritatea caselor nu e cazul).",
                "Dacă ai nevoie de el, schimbă numele „community” (parola lui) din „public” în unul lung și unic, sau folosește SNMPv3 cu parolă.",
                "Salvează și scanează din nou.",
            ],
        },
    },
    "PRINTER_RAW_EXPOSED": {
        "en": {
            "title": "Anyone can print on your printer",
            "text": "The printer {where} accepts print jobs directly through its raw printing service (JetDirect), without asking who you are. "
                    "Anyone on your Wi-Fi could print pages, waste paper and ink, or change some printer settings.",
            "steps": [
                "Open the printer's settings page (type http://{ip} in your browser) or use the printer's own screen.",
                "Look for \"Raw printing\", \"JetDirect\" or \"Port 9100\" (often under Network > Protocols) and switch it off if your computers print another way (AirPrint or IPP).",
                "Set an admin password on the printer's settings page.",
                "If your router has a guest Wi-Fi, give guests that one, so they cannot reach the printer.",
            ],
        },
        "ro": {
            "title": "Oricine poate tipări la imprimanta ta",
            "text": "Imprimanta {where} acceptă lucrări de tipărire direct, prin serviciul de tipărire brută (JetDirect), fără să întrebe cine ești. "
                    "Oricine e pe Wi-Fi poate tipări pagini, risipi hârtie și cerneală sau schimba unele setări ale imprimantei.",
            "steps": [
                "Deschide pagina de setări a imprimantei (scrie http://{ip} în browser) sau folosește ecranul imprimantei.",
                "Caută „Raw printing”, „JetDirect” sau „Port 9100” (de obicei la Rețea > Protocoale) și dezactivează-l dacă tipărești în alt mod (AirPrint sau IPP).",
                "Pune o parolă de administrator în pagina de setări a imprimantei.",
                "Dacă routerul are rețea Wi-Fi pentru oaspeți, dă-le oaspeților acea rețea, ca să nu ajungă la imprimantă.",
            ],
        },
    },
    "UNKNOWN_DEVICE": {
        "en": {
            "title": "Unknown device on your network",
            "text": "The device {where} accepts connections but shows no name and no maker, so we cannot tell what it is. "
                    "It might be a forgotten gadget, a phone with a private address, or something that should not be there.",
            "steps": [
                "Open your router's list of connected devices (often called \"Connected devices\" or \"DHCP clients\") and find {ip}.",
                "Switch your devices off one by one, or check their Wi-Fi settings, to find out which one it is.",
                "If it is yours, give it a name in the router so you recognise it next time.",
                "If it is not yours, block it in the router and change your Wi-Fi password.",
            ],
        },
        "ro": {
            "title": "Dispozitiv necunoscut în rețeaua ta",
            "text": "Dispozitivul {where} acceptă conexiuni, dar nu are nume și nici producător cunoscut, așa că nu putem spune ce este. "
                    "Poate fi un gadget uitat, un telefon cu adresă privată sau ceva ce nu ar trebui să fie acolo.",
            "steps": [
                "Deschide în router lista dispozitivelor conectate (de obicei „Dispozitive conectate” sau „Clienți DHCP”) și caută {ip}.",
                "Oprește-ți dispozitivele pe rând sau verifică setările lor Wi-Fi, ca să afli care este.",
                "Dacă e al tău, dă-i un nume în router, ca să-l recunoști data viitoare.",
                "Dacă nu e al tău, blochează-l din router și schimbă parola Wi-Fi.",
            ],
        },
    },
    "SSH_OPEN": {
        "en": {
            "title": "Secure remote login is on (for your information)",
            "text": "The device {where} accepts SSH, a secure way for administrators to log in from another computer. "
                    "This is fine if you use it, but it is only as safe as its password.",
            "steps": [
                "If you do not use SSH on this device, switch it off in its settings (Raspberry Pi: sudo raspi-config > Interface Options > SSH).",
                "If you use it, give every account a long, unique password, or better, log in with SSH keys (a key file instead of a password).",
                "Keep the device updated.",
            ],
        },
        "ro": {
            "title": "Conectare securizată de la distanță pornită (informativ)",
            "text": "Dispozitivul {where} acceptă SSH, o metodă sigură prin care administratorii se pot conecta de pe alt calculator. "
                    "E în regulă dacă îl folosești, dar e la fel de sigur ca parola lui.",
            "steps": [
                "Dacă nu folosești SSH pe acest dispozitiv, dezactivează-l din setări (Raspberry Pi: sudo raspi-config > Interface Options > SSH).",
                "Dacă îl folosești, pune fiecărui cont o parolă lungă și unică sau, mai bine, conectează-te cu chei SSH (un fișier-cheie în loc de parolă).",
                "Ține dispozitivul actualizat.",
            ],
        },
    },
}


class _Safe(dict):
    """Missing placeholder -> empty string (never a crash, never invented data)."""

    def __missing__(self, key):
        return ""


def describe_where(host: Optional[Host], ip: str, lang: str, gateway: Optional[str] = None) -> str:
    if host is None:
        return ip
    label = device_label(guess_device_type(host, gateway), lang)
    if host.hostname:
        return f"{ip} ({host.hostname}, {label})"
    return f"{ip} ({label})"


def _context(f: Finding, host: Optional[Host], lang: str, gateway: Optional[str]) -> _Safe:
    ctx = _Safe(where=describe_where(host, f.ip, lang, gateway), ip=f.ip, port="" if f.port is None else f.port)
    if host is not None and f.port is not None:
        for p in host.ports:
            if p.portid == f.port and (f.protocol is None or p.protocol == f.protocol):
                ctx["service"] = p.service.product or p.service.name
                ctx["version"] = p.service.version
                ctx["title"] = http_title(p) or ""
                break
    return ctx


def explain_finding(f: Finding, host: Optional[Host], lang: str = "en", gateway: Optional[str] = None) -> Explanation:
    lang = lang if lang in LANGS else "en"
    tpl = TEXTS[f.code][lang]
    ctx = _context(f, host, lang, gateway)
    fill = lambda s: " ".join(s.format_map(ctx).split())  # noqa: E731 - also collapses empty placeholders
    return Explanation(
        code=f.code,
        lang=lang,
        title=tpl["title"],
        text=fill(tpl["text"]),
        steps=[fill(s) for s in tpl["steps"]],
        refs=list(REFS.get(f.code, [])),
        analogy=ANALOGIES.get(f.code, {}).get(lang, ""),
        effort=EFFORT.get(f.code, {}).get(lang, ""),
    )


def explain_all(analysis: Analysis, lang: str = "en", gateway: Optional[str] = None) -> Dict[tuple, Explanation]:
    hosts = {h.ip: h for h in analysis.scan.hosts}
    return {(f.ip, f.port, f.code): explain_finding(f, hosts.get(f.ip), lang, gateway) for f in analysis.findings}


def helper_card(f: Finding, host: Optional[Host], lang: str = "en", gateway: Optional[str] = None) -> dict:
    """I3-b: a two-layer "ask my helper" card for one finding, text only.

    - plain:     what a non-technical owner needs - the problem and the first step.
    - technical: what the nephew / IT person needs - device, port, service, version
                 and the MASKED MAC (never the raw one, NFR-02).
    - share_text: a compact plain-text block the UI can turn into a QR code so the
                  owner can send it on WhatsApp. No internet is needed to build it.

    The QR image itself is drawn by the UI; this function only returns the text.
    """
    from ..explain.i18n import t  # local import keeps module start-up light

    lang = lang if lang in LANGS else "en"
    ex = explain_finding(f, host, lang, gateway)

    service = product = version = title = ""
    mac_masked = ""
    if host is not None:
        from ..parse.devices import mask_mac
        mac_masked = mask_mac(host.mac)
        if f.port is not None:
            for p in host.ports:
                if p.portid == f.port and (f.protocol is None or p.protocol == f.protocol):
                    service = p.service.name or ""
                    product = p.service.product or ""
                    version = p.service.version or ""
                    title = http_title(p) or ""
                    break

    where_label = f"{f.ip}:{f.port}" if f.port is not None else f.ip
    technical_lines = [where_label]
    if f.protocol and f.port is not None:
        technical_lines.append(f"{f.protocol}/{f.port}")
    svc = " ".join(x for x in (product or service, version) if x)
    if svc:
        technical_lines.append(svc)
    if title:
        technical_lines.append(f'"{title}"')
    technical_lines.append(f"code {f.code}")
    if mac_masked and mac_masked != "-":
        technical_lines.append(f"MAC {mac_masked}")

    plain_lines = [ex.title, ex.text]
    if ex.steps:
        plain_lines.append(ex.steps[0])

    share_text = "netcheck\n" + "\n".join(plain_lines + ["", "---"] + technical_lines)

    return {
        "ip": f.ip,
        "port": f.port,
        "code": f.code,
        "severity": f.severity,
        "plain": {
            "heading": t("helper_plain_title", lang),
            "title": ex.title,
            "text": ex.text,
            "first_step": ex.steps[0] if ex.steps else "",
        },
        "technical": {
            "heading": t("helper_tech_title", lang),
            "where": where_label,
            "protocol": f.protocol,
            "port": f.port,
            "service": service,
            "product": product,
            "version": version,
            "http_title": title,
            "mac_masked": mac_masked,
            "code": f.code,
        },
        "share_text": share_text,
    }
