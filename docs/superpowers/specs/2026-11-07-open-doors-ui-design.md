# Open Doors: design UI

*„Close the doors for a safe house.”* · 7 noiembrie 2026 · R Systems Hackathon 2026

## 1. De ce

Hackathon-ul cere o interfață simplă (FR-11, **Must**), care arată scorul, dispozitivele, constatările,
remedierile și istoricul. Interfața e pentru un părinte sau un bunic, nu pentru un expert. netcheck face
deja toată analiza din linia de comandă, dar nu are interfață. **Open Doors** este interfața web a lui
netcheck. Ea folosește povestea pe care am stabilit-o: rețeaua este o casă, fiecare problemă găsită este
o ușă deschisă, iar becul arată cât de sigură e casa.

Brief-ul cere ca „the same results must also be visible in your UI” și ca rezultatele să fie produse
de tool. Interfața nu calculează nimic singură. Tot ce afișează vine din netcheck.

## 2. Obiective, ce nu facem și ce ar fi un eșec

**Obiective**
- Interfața acoperă toate comenzile netcheck: `detect`, `scan` (cu guardrail), `analyze`, `diff`,
  `history add/list/diff/clear`, `export`, `validate`.
- Adăugăm raportul de o pagină (FR-14), pe care utilizatorul îl poate trimite furnizorului IT. Se poate
  printa sau salva ca PDF și se poate descărca ca fișier HTML.
- Interfața are texte în română și engleză, cu un comutator RO/EN. Implicit este româna.
- Interfața se folosește la demo-ul de la juriu: arată Validation Set-ul, Test Set-ul de la ora 20,
  perechea înainte/după și refuzul guardrail-ului.

**Ce nu facem acum**
- Asistentul AI de întrebări (FR-12) se face separat, după.
- Scena 3D din Spline. Casa este în SVG pentru acum. Spline poate înlocui componenta casei mai târziu.
- Nu modificăm pachetul Python `netcheck/`.
- Nu facem conturi, deploy online sau mod multi-utilizator. Aplicația rulează doar pe laptopul echipei.

**Ce ar fi un eșec, chiar dacă aplicația merge**
- Interfața arată ceva ce scanarea nu a produs: date mock, scoruri recalculate în TypeScript sau texte
  inventate.
- O ușă apare „închisă” doar pentru că utilizatorul a bifat pașii. O ușă se închide numai atunci când
  o scanare nouă dovedește asta.
- Interfața ocolește guardrail-ul. Nu rulează niciodată nmap direct, doar prin `netcheck scan`.
- Partea vizuală strică ceva obligatoriu: scorurile din interfață nu se potrivesc cu `scores.csv` sau
  un fișier stricat blochează pagina.

## 3. Constrângeri

- Rulează pe laptopul echipei (macOS, Node 23, Python 3.9+), cu `npm run dev` sau `npm run build && npm start`.
- Serverul ascultă **doar pe 127.0.0.1**, fiindcă la hackathon laptopul este pe hotspot-ul echipei.
- Orice intrare e ostilă, inclusiv fișierele urcate și câmpurile din formulare. Comenzile se rulează cu
  `execFile` fără shell, cu argumente dintr-o listă fixă. Numele de fișiere se verifică cu un regex
  strict, fără path traversal. Ținta de scanare nu poate începe cu `-`, ca să nu fie citită ca flag.
- Datele de pe dispozitive sunt date personale. MAC-urile vin deja mascate de netcheck. Fișierele urcate
  se salvează cu permisiuni doar pentru proprietar, sub `$NETCHECK_HOME/uploads/`. Aplicația nu face
  apeluri externe și nu are analytics.
- Merge și fără internet după `npm install`.

## 4. Variante de construcție

| Variantă | Avantaje | Dezavantaje |
|---|---|---|
| **A. Next.js cheamă CLI-ul** (rute API care rulează `python3 -m netcheck … --json`) | Un singur proces de pornit. Python rămâne neatins. Rezultatele vin 100% din tool. | Pornește un proces Python la fiecare cerere (~100 ms, acceptabil). Export și validate scot text sau CSV, deci trebuie citite. |
| B. Server HTTP în Python + Next.js ca front-end | JSON direct pentru toate comenzile | Modifică pachetul Python, care are acum modificări necomise. Două procese de pornit la demo. |
| C. JSON generat dinainte + site static | Cel mai simplu | Fără upload, scanare sau istoric din interfață. Doar arată, nu face. |

**Ales: A.** Utilizatorul a ales Next.js + Tailwind și mi-a lăsat restul (alegerea mea). B adaugă risc
în codul Python chiar în timpul hackathon-ului. C nu îndeplinește „working tool + simple UI”.

## 5. Ce a decis utilizatorul

- Numele este **Open Doors**, iar ideea este „close the doors for a safe house”.
- Stack-ul este **Next.js + Tailwind**.
- În interfață intră **toate comenzile existente și raportul HTML** (FR-14). Asistentul AI rămâne pe mai târziu.
- Pornim de la povestea „Casa cu uși deschise”: casa, ușile și becul. Lumina înseamnă vizibilitate,
  ușile închise înseamnă acțiune, iar scanarea nouă este dovada.

## 6. Designul

### 6.1 Structură

```
public_validation_set/
  netcheck/            # neatins
  open-doors/          # aplicația nouă (Next.js App Router, TypeScript, Tailwind)
    app/               # paginile și app/api/*
    lib/netcheck.ts    # singurul loc care pornește procesul Python
    lib/sources.ts     # rezolvă fișierele permise (fără căi arbitrare)
    lib/report.ts      # șablonul HTML al raportului
```

Configurare prin variabile de mediu: `NETCHECK_DIR` (implicit `../netcheck`), `PYTHON` (implicit
`python3`) și `NETCHECK_HOME` (implicit `~/.netcheck`, la fel ca în netcheck), care se transmite mai
departe către CLI.

### 6.2 Surse de fișiere de scanare

Interfața nu acceptă niciodată o cale scrisă de mână. Lucrează doar cu aceste surse:

| Sursă | Folder |
|---|---|
| `validation` | `netcheck/tests/fixtures/validation/` (are și răspunsurile oficiale) |
| `lab` | `netcheck/lab_scans/` |
| `live` | `$NETCHECK_HOME/scans/` (scanările live salvate de netcheck) |
| `upload:<set>` | `$NETCHECK_HOME/uploads/<set>/`, cu seturi create prin upload (de exemplu Test Set-ul de la ora 20) |

Un fișier se identifică prin `sursă + nume`, de exemplu `validation/V6a_before.xml`. Numele trebuie să
respecte `^[A-Za-z0-9._-]{1,128}\.xml$`, iar seturile `^[A-Za-z0-9_-]{1,64}$`. Upload-ul acceptă doar
fișiere `.xml` de maximum 20 MB fiecare (aceeași limită ca netcheck). Opțional se pot urca
`expected_findings.csv` și `expected_scores.csv`, ca setul să poată fi validat.

### 6.3 Rute API → comenzi

| Rută | Comandă netcheck | Răspuns |
|---|---|---|
| `GET /api/detect` | `detect --json` | interfață, IP, subrețea, gateway |
| `GET /api/files` | (listare foldere) | sursele de mai sus, cu fișierele lor |
| `POST /api/upload` | (fără comandă) | fișierele salvate în `uploads/<set>/` |
| `GET /api/analyze?file=` | `analyze FILE --json` | analiza completă sau `{error, network_score:"ERROR"}` |
| `GET /api/diff?old=&new=` | `diff OLD NEW --json` | rezolvate/noi, dispozitive, porturi, delta scor |
| `GET /api/history` | `history list --json` | lista de scanări și trendul |
| `GET /api/history/diff?old=&new=` | `history diff [A B] --json` | ca la diff (implicit ultimele două) |
| `POST /api/history/add` | `history add FILE…` | ieșirea text și codul de ieșire, apoi interfața reîncarcă lista |
| `POST /api/history/clear` | `history clear --yes` | numai după un dialog de confirmare în interfață |
| `POST /api/scan/check` | `scan TARGET [--allow CIDR…]` (dry run) | `ok` / `refused`, motivul și comanda care ar rula |
| `POST /api/scan/run` | `scan TARGET [--allow…] --confirm` | ieșirea, sau eroare `needs_root` cu comanda pentru terminal |
| `POST /api/export` | `export FOLDER -o <tmp>` | rândurile din `findings.csv` și `scores.csv` |
| `GET /api/export/download?set=&kind=` | (fișierul CSV generat) | CSV-ul exact, pentru descărcare |
| `POST /api/validate` | `validate FOLDER` | PASS/FAIL din codul de ieșire și sumarul (rânduri, scoruri, MISSING/EXTRA/SCORE) |
| `GET /api/report?file=&compare=&lang=` | `analyze` (+ `diff` dacă există `compare`) | pagină HTML de sine stătătoare |

`lib/netcheck.ts` are un timeout de 30 s pentru comenzile obișnuite și de 30 min pentru `scan --confirm`.
Interpretează codurile de ieșire astfel: 0 = OK, 3 = REFUSED, altele = eroare cu stderr afișat simplu.
Dacă JSON-ul nu se poate citi, ruta returnează eroare. Nu ghicim niciodată.

**Scanarea live și sudo:** netcheck rulează `sudo -- nmap`. Pornit din serverul web, sudo nu are
terminal unde să ceară parola, așa că apelul eșuează. În cazul ăsta, ruta returnează `needs_root`, iar
interfața arată comanda exactă pentru terminal (cu butonul „Copiază”). După ce rulezi comanda, scanarea
apare singură în sursa `live` și în istoric, pentru că netcheck o adaugă automat. Dacă serverul rulează
deja ca root, butonul scanează direct.

### 6.4 Ecrane

Navigarea e în bara de sus și are șapte pagini: Casa · Camere · Uși · Istoric · Scanare · Rezultate ·
Raport. În aceeași bară sunt și **selectorul de scanare** (sursă + fișier, fiecare pagină lucrează pe
fișierul ales) și comutatorul **RO/EN**. Scanarea aleasă stă în URL (`?file=validation/V6a_before.xml`),
iar ultima alegere se ține în localStorage. Implicit se deschide cea mai nouă scanare `live`. Dacă nu
există, se deschide cea mai nouă din `lab`, iar dacă nici aceea nu există, `validation/V6a_before.xml`.

**1. Casa (`/`)**: rezumatul pentru omul obișnuit.
```
┌ Open Doors ───────────── [scanare: V6a_before ▾] [RO|EN] ┐
│        💡  (culoarea becului = scorul)                      │
│       /\                    Scor 60/100                     │
│      /  \   ▯ ▯ ▯           ● Câteva uși deschise          │
│     |🚪🚪🚪|  3 uși deschise  Cea mai periculoasă: router   │
│                             Ce faci primul: [pagina setări] │
│  Ultima comparație: 3 uși închise, scor 60 → 100  [Istoric]│
└────────────────────────────────────────────────────────────┘
```
- Casa e un SVG cu câte o ușă pentru fiecare constatare. Se afișează cel mult 6 uși, iar dacă sunt mai
  multe apare „+N”. Culoarea ușii arată gravitatea: high roșu, medium chihlimbar, low galben, info gri.
  O ușă se deschide la click, adică te duce la constatarea ei în pagina Uși.
- Becul și semaforul arată scorul standard: de la 80 în sus e verde („Casă sigură”), între 50 și 79
  chihlimbar („Câteva uși deschise”), sub 50 roșu („Uși larg deschise”). Pragurile sunt alegerea mea.
- „Cea mai periculoasă” și „Ce faci primul” vin din `most_dangerous_ip` și `first_fix`. Nu le recalculăm.
- Banda „Ultima comparație” apare doar dacă istoricul are cel puțin două scanări ale aceleiași rețele
  (`history diff`).
- Un fișier stricat (V7) arată un card prietenos: „Fișierul nu poate fi citit”, cu motivul și scorul
  ERROR. Restul aplicației merge mai departe.

**2. Camere (`/devices`)**: FR-03 și FR-04. Fiecare dispozitiv e un card („cameră”) cu: tipul ghicit
(eticheta RO/EN și o iconiță), IP-ul, MAC-ul mascat, vendorul, hostname-ul și punctele de risc. Dedesubt
e lista porturilor deschise: protocol/port, serviciu, produs, versiune, titlu HTTP. Cardurile sunt
sortate după risc.

**3. Uși (`/doors`)**: FR-06, FR-07 și FR-08. Constatările sunt ordonate după puncte, apoi după
gravitate. Pentru fiecare se vede:
- titlul pe înțelesul tuturor, insigna de gravitate, `ip:port` și punctele;
- **„Văzut în scanare:”** urmat de `evidence`, exact cum îl dă netcheck;
- explicația în cel mult două propoziții, pașii 1–5 ca listă de bifat și referințele (OWASP/CIS) într-o
  secțiune care se poate deschide.

Bifele de pe pași sunt doar un ajutor local, salvat în localStorage. Când toți pașii sunt bifați, apare
„Acum scanează din nou ca să închizi ușa”, cu link spre Scanare. Ușa nu se marchează ca închisă.
`UNKNOWN_DEVICE` nu are port, așa că afișăm doar IP-ul.

**4. Istoric (`/history`)**: FR-10 și FR-13. Are trei zone:
- **Trendul:** un grafic SVG cu scorul în timp, pe fiecare rețea, și un tabel cu toate scanările (dată,
  fișier, scor, numărul de constatări).
- **Compară:** alegi două scanări din istoric (implicit ultimele două) sau, în tab-ul „Două fișiere”,
  oricare două fișiere (`diff`). Rezultatul e o casă „înainte → după”, în care ușile rezolvate se închid
  animat și primesc lacăt. Dedesubt sunt listele: rezolvate, noi, dispozitive noi sau dispărute, porturi
  deschise sau închise, delta scorului. Alertele (dispozitiv nou, port nou deschis) apar sus, cu roșu.
- **Administrare:** „Adaugă în istoric” (pentru scanarea selectată sau un set întreg) și „Șterge
  istoricul”. Ștergerea cere un dialog de confirmare cu textul „Se șterg toate înregistrările și
  scanările live salvate. Nu se poate anula.”

**5. Scanare (`/scan`)**: FR-01, FR-02 și FR-04.
- **Rețeaua ta:** cardul de la `detect`, cu interfața, IP-ul, subrețeaua și gateway-ul.
- **Țintă:** precompletată cu subrețeaua detectată. Lângă ea e un câmp opțional „Allowlist” (CIDR,
  repetabil). Butonul „Verifică” face dry run și arată fie un verdict verde „În scope”, cu comanda care
  ar rula, fie unul roșu **REFUSED**, cu motivul de la netcheck. Ăsta e momentul de demo cu `8.8.8.8`.
- **Scanează acum:** butonul devine activ doar după un verdict „În scope” și după bifa „Confirm că
  rețeaua e a mea” (echivalentul `--confirm`). În timpul scanării se vede o stare de așteptare. La final
  apare un link spre Casa, cu noua scanare selectată. Pentru `needs_root`, vezi 6.3.
- Mesajul permanent pe pagină: „Scanăm doar casa ta.”

**6. Rezultate (`/results`)**: FR-15 și validarea.
- Alegi setul: Validation Set, lab, live sau un set urcat. Zona de upload (drag & drop pentru mai multe
  XML-uri) creează un set nou. Așa intră Test Set-ul de la ora 20.
- Butonul „Generează” rulează `export` și arată două tabele, `findings.csv` și `scores.csv` (cu ERROR
  marcat clar), plus butoane de descărcare pentru fiecare CSV.
- Butonul „Validează” e activ doar dacă setul are fișiere `expected_*`. Arată PASS sau FAIL, „24/24
  rânduri · 8/8 scoruri” și rândurile MISSING/EXTRA/SCORE.
- O notă reamintește că predarea oficială se face cu CSV-urile generate de tool, fără editare manuală.

**7. Raport (`/report`)**: FR-14. Arată o previzualizare în iframe (`srcdoc` din `/api/report`) a unei
pagini A4, cu:
- antetul (Open Doors, rețeaua, data scanării, fișierul) și scorul standard cu semaforul;
- cea mai periculoasă ușă și primul pas;
- tabelul de dispozitive și constatările cu explicație și pași;
- secțiunea „Înainte/după”, opțională, dacă alegi o scanare cu care să compari;
- subsolul: „Generat de Open Doors din scanarea X. Conține doar ce a găsit scanarea.”

Limba raportului e cea aleasă. Butoanele sunt „Printează / Salvează PDF” (`window.print()` pe iframe)
și „Descarcă .html”, care descarcă exact același HTML, cu CSS inline și fără resurse externe. Raportul
și previzualizarea folosesc același șablon (`lib/report.ts`).

### 6.5 Aspect vizual

Vizualul vine din poveste. Fundalul e albastru-noapte, interiorul casei are lumină caldă, iar culorile
de alertă sunt coral/chihlimbar. Dispozitivele și ușile au colțuri rotunjite, în stil „jucărie” de lut.
Textele sunt scurte și fără jargon. Fiecare termen tehnic are lângă el o explicație între paranteze, pe
modelul textelor din netcheck. Totul trebuie să meargă și pe ecran îngust, pentru că juriul poate
deschide aplicația pe telefon. Animațiile respectă `prefers-reduced-motion`.

Textele interfeței stau într-un dicționar RO/EN (`lib/i18n.ts`). Textele constatărilor vin deja în
ambele limbi din JSON-ul netcheck.

## 7. Ce rămâne la alegerea constructorului

- Fonturile, paleta exactă, iconițele de dispozitiv și desenul SVG al casei, cu condiția să funcționeze
  offline.
- Dacă folosește React Server Components sau fetch din client pe fiecare pagină.
- Biblioteca de grafic. Un grafic SVG simplu e suficient și e de preferat, fără dependențe în plus.
- Câte teste automate scrie. Minimul: teste pentru validarea numelor și a surselor (path traversal,
  ținte care încep cu `-`). Verificarea finală se face în browser pe Validation Set: scorurile din
  interfață sunt egale cu `expected_scores.csv`, sunt 24 de rânduri la export, V7 apare ca ERROR fără să
  blocheze nimic, V6a → V6b are 3 uși închise, iar `8.8.8.8` primește REFUSED.

## 8. Alegeri făcute de mine (de verificat la citire)

1. Aplicația stă în `open-doors/`, lângă `netcheck/`, și nu modifică nimic în `netcheck/`.
2. Scanarea live: dacă sudo nu poate cere parola, interfața arată comanda pentru terminal în loc să o ruleze.
3. Pragurile semaforului: ≥80 verde, 50–79 chihlimbar, <50 roșu.
4. Româna e limba implicită, cu comutator EN.
5. O ușă se închide doar printr-o scanare nouă. Bifele de pe pași sunt doar un ajutor local.
6. Scanarea implicită la deschidere e cea mai nouă `live`, apoi cea mai nouă din `lab`, apoi `V6a_before`.
7. Seturile urcate (Test Set) se salvează sub `$NETCHECK_HOME/uploads/`, cu permisiuni doar pentru proprietar.
