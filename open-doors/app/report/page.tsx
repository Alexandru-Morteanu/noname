"use client";

import { useRef, useState } from "react";
import { FilePicker } from "@/components/FilePicker";
import { Button, buttonClass, Card, Empty, PageHeader } from "@/components/ui";
import { enc } from "@/lib/client/api";
import { useApp } from "@/lib/client/app-context";

export default function ReportPage() {
  const { t, lang, fileRef } = useApp();
  const [compare, setCompare] = useState<string | null>(null);
  const frame = useRef<HTMLIFrameElement>(null);

  if (!fileRef) return <Empty title={t("home.noScanTitle")} text={t("common.pickScan")} />;

  const cmp = compare && compare !== fileRef ? compare : null;
  const url = `/api/report?file=${enc(fileRef)}&lang=${lang}${cmp ? `&compare=${enc(cmp)}` : ""}`;

  return (
    <div className="space-y-6">
      <PageHeader eyebrow={`07 — ${t("nav.report")}`} title={t("report.title")} accent={t("report.accent")} subtitle={t("report.subtitle")} />
      <Card className="flex flex-wrap items-end gap-4">
        <label className="min-w-[16rem] flex-1 text-sm">
          <span className="mb-1 block text-muted">{t("report.compare")}</span>
          <FilePicker value={compare} onChange={setCompare} emptyLabel={t("report.none")} ariaLabel={t("report.compare")} />
        </label>
        <Button kind="primary" onClick={() => frame.current?.contentWindow?.print()}>
          {t("report.print")}
        </Button>
        <a className={buttonClass()} href={`${url}&download=1`}>
          {t("report.download")}
        </a>
      </Card>
      <div className="overflow-hidden rounded-2xl border border-line bg-[#e9e9ee]">
        <iframe ref={frame} key={url} src={url} title={t("report.title")} className="block h-[1180px] w-full" />
      </div>
    </div>
  );
}
