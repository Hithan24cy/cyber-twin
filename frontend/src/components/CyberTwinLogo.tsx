interface LogoProps {
  size?: number;
  showText?: boolean;
}

export function CyberTwinLogo({ size = 34, showText = true }: LogoProps) {
  return (
    <div className="inline-flex items-center gap-3 select-none">
      <svg
        width={size}
        height={size}
        viewBox="0 0 40 40"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-label="CYBER TWIN Shield Logo"
      >
        <path
          d="M20 3L6 8.8V19.2C6 28.1 11.9 35.8 20 38C28.1 35.8 34 28.1 34 19.2V8.8L20 3Z"
          fill="#1A1D24"
          stroke="#00F0FF"
          strokeWidth="1.75"
        />
        <path
          d="M20 8.5L11 12.2V19.4C11 25.3 14.9 30.5 20 32.2C25.1 30.5 29 25.3 29 19.4V12.2L20 8.5Z"
          stroke="#2E3440"
          strokeWidth="1.25"
        />
        <circle cx="20" cy="15.5" r="2.2" fill="#00F0FF" />
        <circle cx="14.8" cy="22.8" r="2" fill="#F4F4F6" />
        <circle cx="25.2" cy="22.8" r="2" fill="#00F0FF" />
        <path
          d="M20 17.5L15.6 21.4M20 17.5L24.4 21.4M16.8 22.8H23.2"
          stroke="#00F0FF"
          strokeWidth="1.4"
          strokeLinecap="round"
        />
      </svg>
      {showText && (
        <div className="flex flex-col leading-none">
          <span className="font-display text-base font-bold tracking-tight text-[#F4F4F6]">
            CYBER <span className="text-[#00F0FF]">TWIN</span>
          </span>
          <span className="text-[10px] font-medium uppercase tracking-[0.18em] text-[#A1A1AA]">
            Simulate · Predict · Defend
          </span>
        </div>
      )}
    </div>
  );
}
