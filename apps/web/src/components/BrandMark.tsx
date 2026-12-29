// Shared geometric brand mark and UTC timestamp formatter for App.tsx and static CoveragePage.tsx.
export const formatUtc = (iso: string) => {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const s = d.toISOString();
  return `${s.slice(0, 10)} ${s.slice(11, 16)} UTC`;
};

export function BrandMark() {
  return (
    <svg className="brand-mark" width="20" height="20" viewBox="0 0 20 20" aria-hidden="true">
      <circle cx="10" cy="10" r="8" fill="none" stroke="currentColor" strokeWidth="1.5" opacity="0.45" />
      <circle cx="10" cy="10" r="4.5" fill="none" stroke="currentColor" strokeWidth="1.5" opacity="0.75" />
      <circle cx="10" cy="10" r="1.75" fill="currentColor" />
    </svg>
  );
}
