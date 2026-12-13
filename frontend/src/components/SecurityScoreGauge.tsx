import type { SecurityBadgeType } from '../types/security';

export function SecurityStatusBadge({ status }: { status: SecurityBadgeType | string }) {
  const map: Record<string, string> = {
    SECURE: 'bg-[#10B981]/15 text-[#10B981] border-[#10B981]/40',
    VERIFIED: 'bg-[#00F0FF]/15 text-[#00F0FF] border-[#00F0FF]/40',
    SCANNING: 'bg-[#3B82F6]/15 text-[#60A5FA] border-[#3B82F6]/40 animate-pulse',
    'REMEDIATION IN PROGRESS': 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/40',
    VULNERABLE: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/40',
    'ACTION REQUIRED': 'bg-[#F97316]/15 text-[#F97316] border-[#F97316]/40',
  };
  const cls = map[status] || 'bg-[#0F1115] text-[#A1A1AA] border-[#2E3440]';
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-mono font-semibold border ${cls}`}>
      {status}
    </span>
  );
}

export function SecurityScoreGauge({ score, size = 168 }: { score: number; size?: number }) {
  const clamped = Math.max(0, Math.min(100, score));
  const strokeWidth = 11;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    clamped >= 85 ? '#00F0FF' : clamped >= 65 ? '#10B981' : clamped >= 45 ? '#F59E0B' : '#EF4444';

  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#2E3440"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className="transition-all duration-700 ease-out"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-3xl font-bold font-display text-[#F4F4F6]">{clamped.toFixed(0)}</span>
        <span className="text-[11px] font-mono text-[#A1A1AA]">/ 100</span>
      </div>
    </div>
  );
}
