import { useId } from "react";

export function HeroShieldVisual({ className = "" }: { className?: string }) {
  const uid = useId().replace(/:/g, "");
  const gradCore = `hero-core-${uid}`;
  const gradShield = `hero-shield-${uid}`;
  const gradRing = `hero-ring-${uid}`;

  return (
    <svg
      viewBox="0 0 480 340"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      role="img"
      aria-label="Threatora Shield neural telemetry defence emblem"
      className={className}
    >
      <defs>
        <radialGradient id={gradCore} cx="50%" cy="50%" r="55%">
          <stop offset="0%" stopColor="#8B5CF6" stopOpacity="0.34" />
          <stop offset="48%" stopColor="#3B82F6" stopOpacity="0.16" />
          <stop offset="100%" stopColor="#0B1020" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={gradShield} x1="165" y1="62" x2="320" y2="274" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#3B82F6" />
          <stop offset="55%" stopColor="#6366F1" />
          <stop offset="100%" stopColor="#8B5CF6" />
        </linearGradient>
        <linearGradient id={gradRing} x1="80" y1="90" x2="400" y2="250" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#3B82F6" stopOpacity="0.7" />
          <stop offset="50%" stopColor="#8B5CF6" stopOpacity="0.8" />
          <stop offset="100%" stopColor="#3B82F6" stopOpacity="0.2" />
        </linearGradient>
      </defs>

      <rect width="480" height="340" fill="#0B1020" fillOpacity="0.45" />
      <circle cx="255" cy="170" r="160" fill={`url(#${gradCore})`} />

      {/* Precision cyber radar grid circles */}
      <circle cx="255" cy="170" r="132" stroke="#94A3B8" strokeOpacity="0.12" strokeDasharray="4 6" />
      <circle cx="255" cy="170" r="98" stroke="#3B82F6" strokeOpacity="0.2" />
      <circle cx="255" cy="170" r="64" stroke="#8B5CF6" strokeOpacity="0.22" strokeDasharray="2 5" />

      {/* Orbital telemetry rings */}
      <ellipse
        cx="255"
        cy="170"
        rx="154"
        ry="58"
        transform="rotate(-18 255 170)"
        stroke={`url(#${gradRing})`}
        strokeWidth="1.6"
      />
      <ellipse
        cx="255"
        cy="170"
        rx="142"
        ry="48"
        transform="rotate(24 255 170)"
        stroke="#8B5CF6"
        strokeOpacity="0.42"
        strokeWidth="1.2"
        strokeDasharray="6 6"
      />

      {/* Outer translucent faceted shield */}
      <path
        d="M255 58L342 90V162C342 221 304 263 255 280C206 263 168 221 168 162V90L255 58Z"
        fill="#151D32"
        fillOpacity="0.88"
        stroke={`url(#${gradShield})`}
        strokeWidth="2.8"
        strokeLinejoin="round"
      />
      <path
        d="M255 74L327 101V160C327 210 296 246 255 261C214 246 183 210 183 160V101L255 74Z"
        fill={`url(#${gradShield})`}
        fillOpacity="0.12"
        stroke="#94A3B8"
        strokeOpacity="0.2"
        strokeWidth="1"
      />

      {/* Neural defence lines inside shield */}
      <path
        d="M255 110V235M205 144L255 170L305 144M212 195L255 170L298 195"
        stroke="#60A5FA"
        strokeOpacity="0.4"
        strokeWidth="1.4"
      />

      {/* Central Threatora precision T emblem */}
      <path
        d="M220 132H290L279 148H264V212L255 220L246 212V148H231L220 132Z"
        fill="#F8FAFC"
      />
      <circle cx="255" cy="112" r="7" fill="#3B82F6" />
      <circle cx="255" cy="112" r="3" fill="#F8FAFC" />

      {/* Orbital satellite telemetry nodes */}
      <circle cx="112" cy="210" r="4.5" fill="#3B82F6" />
      <circle cx="112" cy="210" r="9" stroke="#3B82F6" strokeOpacity="0.35" />
      <circle cx="394" cy="130" r="4.5" fill="#8B5CF6" />
      <circle cx="394" cy="130" r="9" stroke="#8B5CF6" strokeOpacity="0.35" />
      <circle cx="352" cy="236" r="3" fill="#F8FAFC" fillOpacity="0.8" />
    </svg>
  );
}
