const PATHS: Record<string, React.ReactNode> = {
  router: (
    <>
      <rect x="3" y="13" width="18" height="7" rx="2" />
      <path d="M7 13 6 5M17 13l1-8" />
      <circle cx="7.5" cy="16.5" r=".8" fill="currentColor" />
      <circle cx="10.5" cy="16.5" r=".8" fill="currentColor" />
    </>
  ),
  access_point: (
    <>
      <path d="M4.5 10a11 11 0 0 1 15 0M7.5 13a6.5 6.5 0 0 1 9 0M10.5 16a2 2 0 0 1 3 0" />
      <circle cx="12" cy="19" r="1" fill="currentColor" />
    </>
  ),
  camera: (
    <>
      <path d="M4 7h16v3a8 8 0 0 1-16 0z" />
      <circle cx="12" cy="11" r="2.5" />
      <path d="M8 20h8" />
    </>
  ),
  printer: (
    <>
      <path d="M7 9V4h10v5" />
      <rect x="3" y="9" width="18" height="8" rx="2" />
      <path d="M7 14h10v6H7z" />
    </>
  ),
  nas: (
    <>
      <rect x="5" y="3" width="14" height="18" rx="2" />
      <circle cx="12" cy="9" r="2.5" />
      <path d="M9 16h6" />
    </>
  ),
  computer: (
    <>
      <rect x="4" y="5" width="16" height="10" rx="1.5" />
      <path d="M2 19h20" />
    </>
  ),
  server: (
    <>
      <rect x="4" y="4" width="16" height="7" rx="1.5" />
      <rect x="4" y="13" width="16" height="7" rx="1.5" />
      <path d="M8 7.5h.01M8 16.5h.01" strokeWidth="2.5" />
    </>
  ),
  phone: (
    <>
      <rect x="7" y="2.5" width="10" height="19" rx="2.5" />
      <path d="M11 18.5h2" />
    </>
  ),
  smart_hub: (
    <>
      <circle cx="12" cy="12" r="8" />
      <circle cx="12" cy="12" r="2" fill="currentColor" />
      <path d="M12 4v3M12 17v3M4 12h3M17 12h3" />
    </>
  ),
  smart_plug: (
    <>
      <path d="M9 3v4M15 3v4" />
      <path d="M6 7h12v4a6 6 0 0 1-12 0z" />
      <path d="M12 17v4" />
    </>
  ),
  smart_tv: (
    <>
      <rect x="3" y="5" width="18" height="12" rx="2" />
      <path d="M8 21h8M12 17v4" />
    </>
  ),
  mini_pc: (
    <>
      <rect x="6" y="6" width="12" height="12" rx="2" />
      <path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" />
    </>
  ),
  this_computer: (
    <>
      <rect x="4" y="5" width="16" height="10" rx="1.5" />
      <path d="M2 19h20" />
      <circle cx="12" cy="10" r="2.2" fill="currentColor" stroke="none" />
    </>
  ),
  unknown: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.5v.7" />
      <circle cx="12" cy="17" r=".9" fill="currentColor" />
    </>
  ),
};

const ALIAS: Record<string, string> = { windows_pc: "computer", apple: "computer" };

export function DeviceIcon({ type, className = "h-6 w-6" }: { type: string; className?: string }) {
  const key = PATHS[type] ? type : ALIAS[type] ?? "unknown";
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden>
      {PATHS[key]}
    </svg>
  );
}

export function DoorLogo({ className = "h-[30px] w-[30px]" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={`flex-none ${className}`} aria-hidden>
      <path d="M10 4 H23 V28 H10 Z" fill="var(--accent)" />
      <path d="M10 4 L4 1.5 V30.5 L10 28 Z" fill="var(--card2)" stroke="var(--fg)" strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M10 4 H23 V28" fill="none" stroke="var(--fg)" strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M2 30.5 H27" fill="none" stroke="var(--fg)" strokeWidth="1.6" strokeLinecap="round" />
    </svg>
  );
}
