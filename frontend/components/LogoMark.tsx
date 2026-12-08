export function LogoMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 44 44"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      role="img"
      aria-label="VibeGuard logo"
    >
      <rect width="44" height="44" rx="12" fill="#d8ff7a" />
      <path
        d="M22 8.5 32.5 12.6v8.6c0 6.8-4.3 11.7-10.5 14.3-6.2-2.6-10.5-7.5-10.5-14.3v-8.6L22 8.5Z"
        fill="none"
        stroke="#0b0d10"
        strokeWidth="2.8"
        strokeLinejoin="round"
      />
      <path
        d="m17.4 18.7 4.3 3.4-4.3 3.4M24.6 25.5h4.4"
        fill="none"
        stroke="#0b0d10"
        strokeWidth="2.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
