import type {
  SeverityLevel,
} from "@supply-chain-scan/shared";

interface SeverityBadgeProps {
  level: SeverityLevel;
}

function severityClasses(
  level: SeverityLevel,
): string {
  switch (level) {
    case "critical":
      return "border-red-400/40 bg-red-500/15 text-red-200";
    case "high":
      return "border-orange-400/40 bg-orange-500/15 text-orange-200";
    case "medium":
      return "border-amber-400/40 bg-amber-500/15 text-amber-100";
    case "low":
      return "border-blue-400/40 bg-blue-500/15 text-blue-200";
    default:
      return "border-slate-600 bg-slate-800 text-slate-300";
  }
}

export default function SeverityBadge({
  level,
}: SeverityBadgeProps) {
  return (
    <span
      className={`inline-flex rounded-full border px-3 py-1 text-xs font-semibold uppercase ${severityClasses(
        level,
      )}`}
    >
      {level}
    </span>
  );
}
