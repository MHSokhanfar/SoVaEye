export interface SoVaEyeLogoProps {
  /** 'mark' renders the geometric optical emblem; 'lockup' renders emblem + SoVaEye wordmark */
  readonly variant?: 'mark' | 'lockup';
  readonly size?: 'sm' | 'md' | 'lg';
  readonly subtitle?: string;
  readonly className?: string;
}

const MARK_DIMENSIONS: Record<NonNullable<SoVaEyeLogoProps['size']>, string> = {
  sm: 'h-8 w-8',
  md: 'h-10 w-10',
  lg: 'h-12 w-12',
};

const WORDMARK_CLASSES: Record<NonNullable<SoVaEyeLogoProps['size']>, string> = {
  sm: 'text-[16px]',
  md: 'text-xl',
  lg: 'text-2xl',
};

/**
 * Official SoVaEye geometric aperture brand mark and horizontal lockup.
 * Adapts cleanly to both Light and Dark enterprise themes with WCAG AA contrast.
 */
export function SoVaEyeLogo({
  variant = 'lockup',
  size = 'sm',
  subtitle,
  className = '',
}: SoVaEyeLogoProps) {
  const mark = (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 32 32"
      aria-hidden="true"
      className={`${MARK_DIMENSIONS[size]} shrink-0`}
    >
      <rect
        x="1"
        y="1"
        width="30"
        height="30"
        rx="7"
        className="fill-slate-900 dark:fill-[#161F30]"
      />
      <rect
        x="1.5"
        y="1.5"
        width="29"
        height="29"
        rx="6.5"
        fill="none"
        className="stroke-slate-800 dark:stroke-slate-700"
        strokeWidth="1"
      />
      <path
        d="M5.5 16C8.1 11.4 11.8 9.25 16 9.25C20.2 9.25 23.9 11.4 26.5 16C23.9 20.6 20.2 22.75 16 22.75C11.8 22.75 8.1 20.6 5.5 16Z"
        fill="none"
        className="stroke-blue-500 dark:stroke-blue-400"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <circle
        cx="16"
        cy="16"
        r="4.25"
        fill="none"
        className="stroke-slate-50"
        strokeWidth="1.8"
      />
      <circle cx="16" cy="16" r="1.7" className="fill-blue-500 dark:fill-blue-400" />
      <line
        x1="16"
        y1="6.25"
        x2="16"
        y2="8.25"
        className="stroke-slate-400 dark:stroke-slate-500"
        strokeWidth="1.4"
        strokeLinecap="round"
      />
      <line
        x1="16"
        y1="23.75"
        x2="16"
        y2="25.75"
        className="stroke-slate-400 dark:stroke-slate-500"
        strokeWidth="1.4"
        strokeLinecap="round"
      />
    </svg>
  );

  if (variant === 'mark') {
    return <span className={`inline-flex items-center ${className}`}>{mark}</span>;
  }

  return (
    <span className={`inline-flex min-w-0 items-center gap-2.5 ${className}`}>
      {mark}
      <span className="min-w-0 leading-tight">
        <span
          className={`block truncate font-bold tracking-tight text-slate-900 dark:text-slate-50 ${WORDMARK_CLASSES[size]}`}
        >
          SoVa<span className="text-blue-600 dark:text-blue-400">Eye</span>
        </span>
        {subtitle && (
          <span className="block truncate text-[11px] font-medium text-slate-500 dark:text-slate-400">
            {subtitle}
          </span>
        )}
      </span>
    </span>
  );
}
