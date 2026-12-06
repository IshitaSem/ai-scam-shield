import { useId } from "react";

export function normalizeBrandCopy(text: string): string {
  return text.replace(/AI\s*Scam\s*Shield/gi, "Threatora Shield");
}

export function BrandMark({
  size = 40,
  className,
}: {
  size?: number;
  className?: string;
}) {
  const uid = useId().replace(/:/g, "");
  const gradBg = `threatora-bg-${uid}`;
  const gradShield = `threatora-shield-${uid}`;
  const gradEdge = `threatora-edge-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={className}
    >
      <defs>
        <linearGradient id={gradBg} x1="6" y1="4" x2="58" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#151D32" />
          <stop offset="100%" stopColor="#0B1020" />
        </linearGradient>
        <linearGradient id={gradShield} x1="16" y1="12" x2="48" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#3B82F6" />
          <stop offset="100%" stopColor="#8B5CF6" />
        </linearGradient>
        <linearGradient id={gradEdge} x1="14" y1="10" x2="50" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#60A5FA" stopOpacity="0.85" />
          <stop offset="100%" stopColor="#A78BFA" stopOpacity="0.85" />
        </linearGradient>
      </defs>

      {/* Rounded obsidian container */}
      <rect x="2" y="2" width="60" height="60" rx="16" fill={`url(#${gradBg})`} />
      <rect
        x="2.75"
        y="2.75"
        width="58.5"
        height="58.5"
        rx="15.25"
        stroke={`url(#${gradEdge})`}
        strokeOpacity="0.45"
        strokeWidth="1.5"
      />

      {/* Faceted geometric cyber-shield */}
      <path
        d="M32 10L50 16.5V30.5C50 42.3 42.3 50.8 32 54.2C21.7 50.8 14 42.3 14 30.5V16.5L32 10Z"
        fill={`url(#${gradShield})`}
        fillOpacity="0.18"
        stroke={`url(#${gradShield})`}
        strokeWidth="2.4"
        strokeLinejoin="round"
      />

      {/* Inner neural visor & Precision 'T' core */}
      <path
        d="M22.5 23.5H41.5L38.5 27.5H34.2V43.5L32 45L29.8 43.5V27.5H25.5L22.5 23.5Z"
        fill="#F8FAFC"
      />
      <circle cx="32" cy="18.2" r="2.2" fill="#3B82F6" />
      <path
        d="M21 34.5C22.4 39.2 26 42.8 30.2 44.4"
        stroke="#8B5CF6"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
      <path
        d="M43 34.5C41.6 39.2 38 42.8 33.8 44.4"
        stroke="#3B82F6"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function BrandLogo({
  className = "",
  showSubtitle = true,
  compact = false,
}: {
  className?: string;
  showSubtitle?: boolean;
  compact?: boolean;
}) {
  return (
    <div className={`logo-wrap ${className}`.trim()}>
      <div className="logo-mark">
        <BrandMark size={compact ? 36 : 40} />
      </div>
      <div className="logo-text-group">
        <div className="logo-name">
          Threatora <span>Shield</span>
        </div>
        {showSubtitle && (
          <div className="logo-sub">DETECT. DEFEND. STAY AHEAD.</div>
        )}
      </div>
    </div>
  );
}
