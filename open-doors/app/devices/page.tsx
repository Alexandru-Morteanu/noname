"use client";

import Link from "next/link";
import { DeviceIcon } from "@/components/DeviceIcon";
import { PageHeader, SeverityBadge } from "@/components/ui";
import { useApp } from "@/lib/client/app-context";
import { useAnalysis } from "@/lib/client/useAnalysis";
import { useHashScroll } from "@/lib/client/useHashScroll";
import { findingKey } from "@/lib/types";

export default function DevicesPage() {
  const { t, lang, href } = useApp();
  const { analysis: a, fallback } = useAnalysis();
  useHashScroll(Boolean(a));

  return (
    <div>
      <PageHeader eyebrow={`02 — ${t("nav.devices")}`} title={t("devices.title")} accent={t("devices.accent")} subtitle={t("devices.subtitle")}>
        {a && <span className="od-eyebrow">{t("devices.count", { n: a.hosts.length })}</span>}
      </PageHeader>
      {fallback}
      {a && (
        <div className="grid gap-4 lg:grid-cols-2">
          {[...a.hosts]
            .sort((x, y) => y.risk_points - x.risk_points)
            .map((h) => {
              const doors = a.findings.filter((f) => f.ip === h.ip);
              const quiet = h.ports.filter((p) => !doors.some((f) => f.port === p.port));
              return (
                <section key={h.ip} id={`dev-${h.ip}`} className="scroll-mt-40 rounded-3xl border border-line bg-surface p-5 transition-shadow sm:p-6">
                  <div className="flex items-start gap-3.5">
                    <span className="flex h-11 w-11 flex-none items-center justify-center rounded-xl bg-surface-2 text-ink">
                      <DeviceIcon type={h.device_type} className="h-5 w-5" />
                    </span>
                    <div className="min-w-0 flex-1">
                      <h2 className="text-[17px] font-semibold leading-tight">{h.device_type_label[lang]}</h2>
                      <p className="mt-1 break-words font-mono text-xs leading-relaxed text-muted">
                        {[h.hostname ?? t("devices.unknown"), h.ip, h.vendor ?? t("devices.unknown"), h.mac_masked ?? "–"].join(" · ")}
                      </p>
                    </div>
                    <span className={`flex-none font-mono text-xs ${h.risk_points ? "text-accent-text" : "text-muted"}`}>
                      {h.risk_points} {t("devices.riskPoints")}
                    </span>
                  </div>

                  {doors.length > 0 ? (
                    <ul className="mt-4 space-y-2">
                      {doors.map((f) => (
                        <li key={findingKey(f)}>
                          <Link
                            href={href("/doors", `#door-${findingKey(f)}`)}
                            className={`od-btn flex items-center gap-3 rounded-2xl border px-3.5 py-3 ${
                              f.severity === "high" ? "border-accent bg-accent/10" : "border-line hover:border-line-2"
                            }`}
                          >
                            <SeverityBadge severity={f.severity} />
                            <span className="min-w-0 flex-1">
                              <span className="block text-sm font-medium">{f.title[lang]}</span>
                              <span className="block font-mono text-xs text-muted">
                                {f.ip} · {f.port == null ? t("doors.wholeDevice") : `${f.protocol}/${f.port}`}
                              </span>
                            </span>
                            <span className="font-mono text-xs text-muted">−{f.points}</span>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-4 flex items-center gap-2 text-sm">
                      <span className="text-safe">✓</span>
                      <b>{t("devices.noDoors")}</b>
                    </p>
                  )}

                  {quiet.length > 0 && (
                    <p className="mt-3 text-sm text-muted">
                      <span className="font-semibold text-ink">{t("devices.otherPorts")}</span>{" "}
                      {quiet
                        .map(
                          (p) =>
                            `${p.protocol}/${p.port} ${p.service || "?"}${[p.product, p.version].filter(Boolean).length ? ` (${[p.product, p.version].filter(Boolean).join(" ")})` : ""}${
                              p.http_title ? ` “${p.http_title}”` : ""
                            }`,
                        )
                        .join(", ")}
                    </p>
                  )}
                  {h.ports.length === 0 && <p className="mt-2 text-sm text-muted">{t("devices.noPorts")}</p>}
                </section>
              );
            })}
        </div>
      )}
    </div>
  );
}
