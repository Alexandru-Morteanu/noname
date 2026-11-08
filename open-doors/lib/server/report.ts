import { bandOf, REPORT_BAND_COLOR as BAND_COLOR, SEVERITY_ORDER } from "../score";
import type { Analysis, AnalyzeResult, Catalog, Diff, Finding, Host, Lang, Severity } from "../types";
import { isAnalysisError } from "../types";

/*
 * The printable report (FR-14), written so a grandparent can follow it and an IT supplier can act on it:
 *   page 1   the answer: a verdict sentence, the score, the change since an earlier scan, and the list
 *            of things to do in order, one line each (this page alone is the one-page summary);
 *   next     every problem on its own block: on which device, what it means, steps with tick boxes;
 *   last     "For your technician": devices, addresses, ports and finding codes in small print.
 * Self-contained HTML (no external resources, strict CSP set by the route); A4 print CSS; every
 * string from the scan is escaped. All numbers and findings come from netcheck's analysis.
 */

const T = {
  ro: {
    brand: "Open Doors",
    title: "Raportul de siguranță al rețelei tale",
    checked: "Verificat pe {date}",
    of100: "din 100",
    found: "Am găsit {problems} pe {devices}.",
    foundNone: "Nu am găsit nicio problemă pe {devices}.",
    urgent1: " Una este urgentă.",
    urgentN: " {n} sunt urgente.",
    problem1: "o problemă",
    problemN: "{n} probleme",
    device1: "un aparat",
    deviceN: "{n} aparate",
    better: "Față de verificarea din {date}, scorul a crescut de la {a} la {b}.",
    worse: "Față de verificarea din {date}, scorul a scăzut de la {a} la {b}.",
    same: "Față de verificarea din {date}, scorul a rămas {b}.",
    fixed1: " Ai rezolvat o problemă.",
    fixedN: " Ai rezolvat {n} probleme.",
    opened1: " A apărut o problemă nouă.",
    openedN: " Au apărut {n} probleme noi.",
    todo: "Ce ai de făcut, pe rând",
    todoHint: "Începe cu prima. Pașii pentru fiecare sunt pe paginile următoare.",
    nothingToDo: "Nu ai nimic de reparat. Verifică din nou peste o lună.",
    more: "…și încă {n}, pe paginile următoare.",
    on: "pe {device}",
    scale: "Cum citești scorul: 80–100 casă sigură · 50–79 câteva uși deschise · sub 50 uși larg deschise.",
    howTo: "Cum repari fiecare problemă",
    howToHint: "Bifează fiecare pas după ce l-ai făcut. Dacă un pas e greu, cere ajutorul cuiva din familie sau al firmei de internet.",
    device: "Aparatul",
    meaning: "Ce înseamnă",
    steps: "Pașii",
    doors2: "{n} uși de același fel",
    afterFix: "După ce termini, verifică din nou rețeaua: scorul crește doar când scanarea arată ușa închisă.",
    tech: "Pentru tehnicianul tău",
    techHint: "Detaliile tehnice ale scanării, pentru cine te ajută. Adresele MAC sunt mascate.",
    devicesTitle: "Aparate găsite",
    findingsTitle: "Constatări (cod, adresă, dovadă)",
    ip: "IP",
    type: "Tip",
    name: "Nume",
    vendor: "Producător",
    mac: "MAC (mascat)",
    ports: "Porturi deschise",
    code: "Cod",
    where: "Adresă",
    evidence: "Văzut în scanare",
    pts: "Puncte",
    none: "–",
    scan: "Fișierul scanării",
    generated: "Raport generat pe {date}",
    footer: "Open Doors · raport făcut pe calculatorul tău, din scanarea rețelei tale. Nimic nu a fost trimis pe internet.",
    pageWord: "Pagina",
    ofWord: "din",
    error: "Fișierul de scanare nu poate fi citit",
    errorText: "netcheck a marcat scanarea ca ERROR. Fă o scanare nouă și generează din nou raportul.",
    prio: { high: "Urgent", medium: "Important", low: "Când ai timp", info: "De știut" },
    verdict: {
      safe: "Rețeaua ta e în siguranță.",
      some: "Rețeaua ta are câteva uși deschise.",
      wide: "Rețeaua ta are uși larg deschise.",
      error: "Scanarea nu poate fi citită.",
    },
  },
  en: {
    brand: "Open Doors",
    title: "Your home network safety report",
    checked: "Checked on {date}",
    of100: "out of 100",
    found: "We found {problems} on {devices}.",
    foundNone: "We found no problems on {devices}.",
    urgent1: " One is urgent.",
    urgentN: " {n} are urgent.",
    problem1: "one problem",
    problemN: "{n} problems",
    device1: "one device",
    deviceN: "{n} devices",
    better: "Since the check on {date}, the score went up from {a} to {b}.",
    worse: "Since the check on {date}, the score went down from {a} to {b}.",
    same: "Since the check on {date}, the score stayed at {b}.",
    fixed1: " You fixed one problem.",
    fixedN: " You fixed {n} problems.",
    opened1: " One new problem appeared.",
    openedN: " {n} new problems appeared.",
    todo: "What to do, in order",
    todoHint: "Start with the first one. The steps for each are on the next pages.",
    nothingToDo: "Nothing to fix. Check again in a month.",
    more: "…and {n} more, on the next pages.",
    on: "on {device}",
    scale: "How to read the score: 80–100 safe · 50–79 a few doors open · below 50 doors wide open.",
    howTo: "How to fix each problem",
    howToHint: "Tick each step once it is done. If a step is hard, ask someone in the family or your internet provider for help.",
    device: "Device",
    meaning: "What it means",
    steps: "Steps",
    doors2: "{n} doors of the same kind",
    afterFix: "When you are done, check your network again: the score only goes up when the scan shows the door closed.",
    tech: "For your technician",
    techHint: "The technical details of the scan, for whoever helps you. MAC addresses are masked.",
    devicesTitle: "Devices found",
    findingsTitle: "Findings (code, address, evidence)",
    ip: "IP",
    type: "Type",
    name: "Name",
    vendor: "Maker",
    mac: "MAC (masked)",
    ports: "Open ports",
    code: "Code",
    where: "Address",
    evidence: "Seen in the scan",
    pts: "Points",
    none: "–",
    scan: "Scan file",
    generated: "Report generated on {date}",
    footer: "Open Doors · made on your own computer from a scan of your own network. Nothing was sent to the internet.",
    pageWord: "Page",
    ofWord: "of",
    error: "The scan file cannot be read",
    errorText: "netcheck marked this scan as ERROR. Run a new scan and generate the report again.",
    prio: { high: "Urgent", medium: "Important", low: "When you have time", info: "Good to know" },
    verdict: {
      safe: "Your network is safe.",
      some: "Your network has a few doors open.",
      wide: "Your network has doors wide open.",
      error: "The scan cannot be read.",
    },
  },
} as const;

/** Print colours for each priority: strong enough on white paper and in greyscale. */
const PRIO_COLOR: Record<Severity, string> = { high: "#B42318", medium: "#B54708", low: "#475467", info: "#1F4FD1" };

function esc(v: unknown): string {
  return String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Fill {name} placeholders; values are escaped here, the template is ours. */
function fill(s: string, vars: Record<string, string | number> = {}): string {
  let out = esc(s);
  for (const [k, v] of Object.entries(vars)) out = out.replaceAll(`{${k}}`, esc(v));
  return out;
}

/** Romanian puts "de" after numbers whose last two digits are 00 or 20-99 ("20 de probleme"). */
const de = (n: number, lang: Lang) => (lang === "ro" && (n % 100 === 0 || n % 100 >= 20) ? `${n} de` : String(n));

const locale = (lang: Lang) => (lang === "ro" ? "ro-RO" : "en-GB");

/** "8 noiembrie 2026, la 00:04" / "8 November 2026, at 00:04". */
function longDate(epoch: number | null | undefined, lang: Lang): string {
  if (!epoch) return "–";
  const d = new Date(epoch * 1000);
  const day = d.toLocaleDateString(locale(lang), { day: "numeric", month: "long", year: "numeric" });
  const time = d.toLocaleTimeString(locale(lang), { hour: "2-digit", minute: "2-digit" });
  return lang === "ro" ? `${day}, la ${time}` : `${day}, at ${time}`;
}
const shortDate = (epoch: number | null | undefined, lang: Lang) =>
  epoch ? new Date(epoch * 1000).toLocaleDateString(locale(lang), { day: "numeric", month: "long" }) : "–";

export interface ReportInput {
  lang: Lang;
  current: AnalyzeResult;
  compare?: AnalyzeResult | null;
  diff?: Diff | null;
  catalog?: Catalog | null;
}

/** One problem as the reader sees it: the same kind of door on the same device is one item. */
interface Problem {
  first: Finding;
  all: Finding[];
  host: Host | undefined;
}

function problemsOf(a: Analysis): Problem[] {
  const groups = new Map<string, Problem>();
  const sorted = [...a.findings].sort((x, y) => SEVERITY_ORDER[x.severity] - SEVERITY_ORDER[y.severity] || y.points - x.points);
  for (const f of sorted) {
    const k = `${f.code}|${f.ip}`;
    const g = groups.get(k);
    if (g) g.all.push(f);
    else groups.set(k, { first: f, all: [f], host: a.hosts.find((h) => h.ip === f.ip) });
  }
  return [...groups.values()];
}

const deviceName = (h: Host | undefined, ip: string, lang: Lang) => (h ? (h.hostname ?? h.device_type_label[lang]) : ip);

/** A CSS string literal: the text is ours (labels and a formatted date), escaped anyway. */
const cssStr = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/[\r\n]+/g, " ")}"`;

/**
 * Print: every A4 sheet gets the same margins, with the brand and scan date at the top and the
 * privacy line and "Page X of Y" at the bottom (CSS page-margin boxes); the on-screen header and
 * footer of each section are hidden then. A long "how to fix" section flows over sheets, keeping a
 * problem's heading with its first lines and never splitting a step.
 */
function style(top: string, foot: string, pageWord: string, ofWord: string): string {
  const box = "font-family: -apple-system, 'Segoe UI', Roboto, Arial, sans-serif; font-size: 8.5pt; color: #667085;";
  return `${STYLE}
  @page {
    size: A4;
    margin: 20mm 17mm 18mm;
    @top-left { content: "OPEN DOORS"; ${box} font-weight: 800; letter-spacing: .14em; color: #101828; }
    @top-right { content: ${cssStr(top)}; ${box} }
    @bottom-left { content: ${cssStr(foot)}; ${box} }
    @bottom-right { content: ${cssStr(pageWord)} " " counter(page) " ${ofWord.replace(/[^A-Za-zăâîșțĂÂÎȘȚ]/g, "")} " counter(pages); ${box} }
  }
  @media print {
    html { background: none; }
    header.top, footer.foot { display: none; }
    .page { padding: 0; min-height: 0; break-before: page; }
    .page:first-child { break-before: auto; }
    .page + .page { border-top: 0; }
    h1 { margin-top: 0; }
  }`;
}

const STYLE = `
  :root { --ink:#101828; --muted:#475467; --faint:#667085; --line:#D0D5DD; --soft:#F5F6F8; --paper:#fff; }
  * { box-sizing: border-box; }
  html { background: #E4E6EB; }
  body { margin: 0 auto; max-width: 210mm; background: var(--paper); color: var(--ink);
         font: 13pt/1.5 -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .page { padding: 16mm 17mm 14mm; min-height: 297mm; position: relative; }
  .page + .page { border-top: 1px dashed #B8BCC6; }
  h1, h2, h3, p { margin: 0; }
  header.top { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; padding-bottom: 10px; border-bottom: 2px solid var(--ink); }
  .brand { font-size: 10pt; font-weight: 800; letter-spacing: .14em; text-transform: uppercase; }
  .when { font-size: 11pt; color: var(--muted); }
  h1 { font-size: 26pt; line-height: 1.15; letter-spacing: -0.015em; margin-top: 14px; }
  h2 { font-size: 19pt; line-height: 1.2; letter-spacing: -0.01em; }
  .hint { color: var(--muted); margin-top: 4px; }

  .verdict { margin-top: 18px; border: 2px solid; border-radius: 16px; padding: 18px 20px; display: grid; grid-template-columns: auto 1fr; gap: 6px 22px; align-items: center; }
  .score { font-size: 54pt; font-weight: 800; line-height: .95; letter-spacing: -0.03em; }
  .score small { display: block; font-size: 12pt; font-weight: 600; color: var(--muted); letter-spacing: 0; margin-top: 6px; }
  .verdict .say { font-size: 18pt; font-weight: 700; line-height: 1.25; }
  .bar { grid-column: 1 / -1; height: 12px; border-radius: 99px; background: #E4E7EC; overflow: hidden; margin-top: 8px; }
  .bar i { display: block; height: 100%; border-radius: 99px; }
  .found { font-size: 14pt; margin-top: 14px; }
  .change { margin-top: 12px; padding: 12px 16px; border-radius: 12px; background: var(--soft); border-left: 6px solid; font-size: 13pt; }

  .todo { margin-top: 22px; }
  ol.list { list-style: none; margin: 12px 0 0; padding: 0; }
  ol.list li { display: grid; grid-template-columns: 38px 1fr; gap: 12px; align-items: start; padding: 10px 0; border-bottom: 1px solid var(--line); break-inside: avoid; }
  .num { width: 34px; height: 34px; border-radius: 50%; color: #fff; font-weight: 800; font-size: 14pt; display: flex; align-items: center; justify-content: center; }
  .prio { font-size: 9.5pt; font-weight: 800; letter-spacing: .08em; text-transform: uppercase; }
  .what { font-size: 14pt; font-weight: 650; line-height: 1.3; }
  .where { color: var(--muted); font-size: 11.5pt; }
  .scale { margin-top: 14px; font-size: 10.5pt; color: var(--faint); }

  .problem { margin-top: 14px; border: 1px solid var(--line); border-left: 8px solid; border-radius: 12px; padding: 14px 18px; }
  .problem h3 { font-size: 15.5pt; line-height: 1.25; margin-top: 2px; }
  .problem .row { margin-top: 8px; }
  .problem .k { font-weight: 700; }
  ul.steps { list-style: none; margin: 6px 0 0; padding: 0; }
  ul.steps li { display: grid; grid-template-columns: 26px 1fr; gap: 10px; padding: 5px 0; }
  .box { width: 18px; height: 18px; border: 2px solid var(--ink); border-radius: 4px; margin-top: 4px; }
  .after { margin-top: 16px; padding: 12px 16px; border-radius: 12px; background: var(--soft); font-size: 12pt; }

  .tech { font-size: 9.5pt; line-height: 1.4; }
  .tech h2 { font-size: 15pt; }
  .tech h3 { font-size: 11pt; margin: 14px 0 6px; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 5px 6px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { color: var(--muted); font-weight: 700; font-size: 8.5pt; text-transform: uppercase; letter-spacing: .04em; }
  td.mono, .mono { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 8.5pt; }
  .meta { margin-top: 12px; color: var(--faint); font-size: 8.5pt; }

  footer.foot { position: absolute; left: 17mm; right: 17mm; bottom: 8mm; padding-top: 6px; border-top: 1px solid var(--line); color: var(--faint); font-size: 8.5pt; }

  @media (max-width: 640px) {
    .page { padding: 18px; min-height: 0; }
    .verdict { grid-template-columns: 1fr; }
    footer.foot { position: static; margin-top: 18px; }
    .tech table { display: block; overflow-x: auto; }
  }
  ol.list li, ul.steps li, .problem .head, .verdict, .change { break-inside: avoid; }
  .problem .head { break-after: avoid; }
`;

export function renderReportHtml({ lang, current, compare, diff, catalog }: ReportInput): string {
  const t = T[lang];
  const pages = isAnalysisError(current)
    ? [
        page(
          lang,
          `<section class="verdict" style="border-color:${BAND_COLOR.error}">
  <div class="score" style="color:${BAND_COLOR.error}">—</div>
  <div><p class="say">${fill(t.error)}</p><p class="hint">${fill(t.errorText)}</p><p class="hint mono">${esc(current.file)}: ${esc(current.error)}</p></div>
</section>`,
          null,
        ),
      ]
    : renderPages(current, lang, compare, diff, catalog);

  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(t.brand)} · ${esc(t.title)} · ${esc(current.file)}</title>
<style>${style(
    isAnalysisError(current) ? "" : T[lang].checked.replace("{date}", longDate(current.scan_start, lang)),
    T[lang].footer,
    T[lang].pageWord,
    T[lang].ofWord,
  )}</style>
</head>
<body>
${pages.join("\n")}
</body>
</html>`;
}

/** One A4 sheet: the header with the scan date, the content, the privacy line at the bottom. */
function page(lang: Lang, content: string, scanStart: number | null, withTitle = true): string {
  const t = T[lang];
  return `<section class="page">
<header class="top"><span class="brand">${esc(t.brand)}</span><span class="when">${scanStart ? fill(t.checked, { date: longDate(scanStart, lang) }) : ""}</span></header>
${withTitle ? `<h1>${fill(t.title)}</h1>` : ""}
${content}
<footer class="foot">${fill(t.footer)}</footer>
</section>`;
}

function renderPages(a: Analysis, lang: Lang, compare?: AnalyzeResult | null, diff?: Diff | null, catalog?: Catalog | null): string[] {
  const t = T[lang];
  const band = bandOf(a.network_score);
  const color = BAND_COLOR[band];
  const problems = problemsOf(a);
  const real = problems.filter((p) => p.first.severity !== "info");
  const urgent = real.filter((p) => p.first.severity === "high").length;
  const devicesText = a.hosts.length === 1 ? t.device1 : fill(t.deviceN, { n: de(a.hosts.length, lang) });

  // ---- page 1: the answer ----
  let found = real.length
    ? fill(t.found, { problems: real.length === 1 ? t.problem1 : t.problemN.replace("{n}", de(real.length, lang)), devices: devicesText })
    : fill(t.foundNone, { devices: devicesText });
  if (urgent) found += urgent === 1 ? fill(t.urgent1) : fill(t.urgentN, { n: de(urgent, lang) });

  let change = "";
  if (diff && compare && !isAnalysisError(compare)) {
    const d = diff.new.score - diff.old.score;
    const vars = { date: shortDate(compare.scan_start, lang), a: diff.old.score, b: diff.new.score };
    let text = d > 0 ? fill(t.better, vars) : d < 0 ? fill(t.worse, vars) : fill(t.same, vars);
    const fixed = diff.resolved_findings.length;
    const opened = diff.new_findings.length;
    if (fixed) text += fixed === 1 ? fill(t.fixed1) : fill(t.fixedN, { n: de(fixed, lang) });
    if (opened) text += opened === 1 ? fill(t.opened1) : fill(t.openedN, { n: de(opened, lang) });
    const tone = d > 0 ? "#12B76A" : d < 0 ? PRIO_COLOR.high : "#98A2B3";
    change = `<p class="change" style="border-color:${tone}">${text}</p>`;
  }

  const SHOW = 6;
  const todo = problems.length
    ? `<ol class="list">${problems
        .slice(0, SHOW)
        .map((p, i) => {
          const c = PRIO_COLOR[p.first.severity];
          return `<li><span class="num" style="background:${c}">${i + 1}</span><div>
  <span class="prio" style="color:${c}">${esc(t.prio[p.first.severity])}</span>
  <p class="what">${esc(p.first.title[lang])}</p>
  <p class="where">${fill(t.on, { device: deviceName(p.host, p.first.ip, lang) })}</p></div></li>`;
        })
        .join("")}</ol>${problems.length > SHOW ? `<p class="hint">${fill(t.more, { n: problems.length - SHOW })}</p>` : ""}`
    : `<p class="found">${fill(t.nothingToDo)}</p>`;

  const page1 = page(
    lang,
    `<section class="verdict" style="border-color:${color}">
  <div class="score" style="color:${color}">${a.network_score}<small>${fill(t.of100)}</small></div>
  <div><p class="say">${fill(t.verdict[band])}</p></div>
  <div class="bar"><i style="width:${Math.max(2, a.network_score)}%;background:${color}"></i></div>
</section>
<p class="found">${found}</p>
${change}
<section class="todo"><h2>${fill(t.todo)}</h2>${problems.length ? `<p class="hint">${fill(t.todoHint)}</p>` : ""}${todo}</section>
<p class="scale">${fill(t.scale)}</p>`,
    a.scan_start,
  );

  const pages = [page1];

  // ---- next pages: how to fix each problem ----
  if (problems.length) {
    const blocks = problems
      .map((p, i) => {
        const c = PRIO_COLOR[p.first.severity];
        const n = p.all.length;
        return `<article class="problem" style="border-left-color:${c}">
  <div class="head">
  <span class="prio" style="color:${c}">${i + 1}. ${esc(t.prio[p.first.severity])}</span>
  <h3>${esc(p.first.title[lang])}</h3>
  <p class="row"><span class="k">${fill(t.device)}:</span> ${esc(deviceName(p.host, p.first.ip, lang))}${n > 1 ? ` · ${fill(t.doors2, { n })}` : ""}</p>
  <p class="row"><span class="k">${fill(t.meaning)}:</span> ${esc(p.first.explanation[lang])}</p>
  <p class="row k">${fill(t.steps)}:</p>
  </div>
  <ul class="steps">${p.first.fix_steps[lang].map((s) => `<li><span class="box"></span><span>${esc(s)}</span></li>`).join("")}</ul>
</article>`;
      })
      .join("\n");
    pages.push(
      page(lang, `<h2 style="margin-top:14px">${fill(t.howTo)}</h2><p class="hint">${fill(t.howToHint)}</p>${blocks}<p class="after">${fill(t.afterFix)}</p>`, a.scan_start, false),
    );
  }

  // ---- last page: for the technician ----
  const title = (code: string) => catalog?.titles[code]?.[lang] ?? code;
  const devRows = a.hosts
    .map(
      (h) => `<tr><td>${esc(h.hostname ?? h.device_type_label[lang])}</td><td>${esc(h.device_type_label[lang])}</td><td class="mono">${esc(h.ip)}</td><td>${esc(
        h.vendor ?? t.none,
      )}</td><td class="mono">${esc(h.mac_masked ?? t.none)}</td><td class="mono">${
        h.ports.length ? h.ports.map((p) => esc(`${p.protocol}/${p.port} ${p.service}`)).join("<br>") : esc(t.none)
      }</td></tr>`,
    )
    .join("\n");
  const findRows = [...a.findings]
    .sort((x, y) => SEVERITY_ORDER[x.severity] - SEVERITY_ORDER[y.severity] || y.points - x.points)
    .map(
      (f) =>
        `<tr><td class="mono">${esc(f.code)}</td><td>${esc(title(f.code))}</td><td class="mono">${esc(f.port == null ? f.ip : `${f.ip}:${f.port}`)}</td><td>${f.points}</td><td class="mono">${esc(
          f.evidence,
        )}</td></tr>`,
    )
    .join("\n");
  pages.push(
    page(
      lang,
      `<section class="tech">
<h2 style="margin-top:14px">${fill(t.tech)}</h2><p class="hint">${fill(t.techHint)}</p>
<h3>${fill(t.devicesTitle)}</h3>
<table><thead><tr><th>${fill(t.name)}</th><th>${fill(t.type)}</th><th>${fill(t.ip)}</th><th>${fill(t.vendor)}</th><th>${fill(t.mac)}</th><th>${fill(t.ports)}</th></tr></thead><tbody>${devRows}</tbody></table>
${
  a.findings.length
    ? `<h3>${fill(t.findingsTitle)}</h3><table><thead><tr><th>${fill(t.code)}</th><th>${fill(t.name)}</th><th>${fill(t.where)}</th><th>${fill(t.pts)}</th><th>${fill(
        t.evidence,
      )}</th></tr></thead><tbody>${findRows}</tbody></table>`
    : ""
}
<p class="meta">${fill(t.scan)}: <span class="mono">${esc(a.file)}</span> · ${fill(t.generated, { date: longDate(Date.now() / 1000, lang) })}</p>
</section>`,
      a.scan_start,
      false,
    ),
  );
  return pages;
}
