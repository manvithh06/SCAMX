/** Shared UI primitives: button, card, badge, inputs, tooltip, loading, empty. */
import {
  forwardRef,
  type ButtonHTMLAttributes,
  type HTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type TextareaHTMLAttributes,
} from 'react';
import { cn } from '@/lib/utils';

// --- Button ---------------------------------------------------------------
type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';
type ButtonSize = 'sm' | 'md' | 'lg';

const BUTTON_VARIANTS: Record<ButtonVariant, string> = {
  primary:
    'bg-brand-500 text-slate-950 font-semibold hover:bg-brand-400 active:bg-brand-600 shadow-[0_1px_0_0_rgba(255,255,255,0.15)_inset]',
  secondary:
    'bg-elevated text-slate-200 border border-hairline hover:border-brand-500/50 hover:bg-elevated/80',
  ghost: 'text-slate-300 hover:bg-white/5 hover:text-white',
  danger:
    'bg-verdict-dangerous/15 text-verdict-dangerous border border-verdict-dangerous/30 hover:bg-verdict-dangerous/25',
};

const BUTTON_SIZES: Record<ButtonSize, string> = {
  sm: 'h-8 px-3 text-xs gap-1.5 rounded-lg',
  md: 'h-10 px-4 text-sm gap-2 rounded-lg',
  lg: 'h-12 px-6 text-base gap-2.5 rounded-xl',
};

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { className, variant = 'primary', size = 'md', loading, disabled, children, ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cn(
        'inline-flex select-none items-center justify-center whitespace-nowrap transition-colors duration-150',
        'disabled:cursor-not-allowed disabled:opacity-50',
        BUTTON_VARIANTS[variant],
        BUTTON_SIZES[size],
        className,
      )}
      {...rest}
    >
      {loading && <Spinner className="h-3.5 w-3.5" />}
      {children}
    </button>
  );
});

export function Spinner({ className }: { className?: string }) {
  return (
    <svg className={cn('animate-spin', className)} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="10" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
      <path d="M22 12a10 10 0 0 0-10-10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

// --- Card -----------------------------------------------------------------
interface CardProps extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
}

export function Card({ className, children, ...rest }: CardProps) {
  return (
    <div className={cn('panel-flat p-5', className)} {...rest}>
      {children}
    </div>
  );
}

export function CardHeader({
  title,
  description,
  icon,
  action,
}: {
  title: ReactNode;
  description?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="mb-4 flex items-start justify-between gap-4">
      <div className="flex min-w-0 items-start gap-3">
        {icon && <div className="mt-0.5 shrink-0 text-brand-400">{icon}</div>}
        <div className="min-w-0">
          <h3 className="text-sm font-semibold tracking-tight text-white">{title}</h3>
          {description && (
            <p className="mt-1 text-xs leading-relaxed text-slate-400 text-pretty">{description}</p>
          )}
        </div>
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

// --- Badge ----------------------------------------------------------------
type BadgeTone = 'neutral' | 'brand' | 'safe' | 'suspicious' | 'dangerous' | 'unknown';

const BADGE_TONES: Record<BadgeTone, string> = {
  neutral: 'bg-white/5 text-slate-300 border-white/10',
  brand: 'bg-brand-500/12 text-brand-300 border-brand-500/25',
  safe: 'bg-verdict-safe/12 text-verdict-safe border-verdict-safe/25',
  suspicious: 'bg-verdict-suspicious/12 text-verdict-suspicious border-verdict-suspicious/25',
  dangerous: 'bg-verdict-dangerous/12 text-verdict-dangerous border-verdict-dangerous/25',
  unknown: 'bg-verdict-unknown/12 text-verdict-unknown border-verdict-unknown/25',
};

export function Badge({
  tone = 'neutral',
  children,
  className,
  icon,
}: {
  tone?: BadgeTone;
  children: ReactNode;
  className?: string;
  icon?: ReactNode;
}) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-2xs font-medium uppercase tracking-wide',
        BADGE_TONES[tone],
        className,
      )}
    >
      {icon}
      {children}
    </span>
  );
}

// --- Inputs ---------------------------------------------------------------
export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(
  function Input({ className, ...rest }, ref) {
    return (
      <input
        ref={ref}
        className={cn(
          'w-full rounded-lg border border-hairline bg-canvas/70 px-3.5 py-2.5 text-sm text-slate-100',
          'placeholder:text-slate-500 transition-colors',
          'hover:border-slate-600 focus:border-brand-500/60',
          'disabled:cursor-not-allowed disabled:opacity-50',
          className,
        )}
        {...rest}
      />
    );
  },
);

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(
  function Textarea({ className, ...rest }, ref) {
    return (
      <textarea
        ref={ref}
        className={cn(
          'w-full resize-y rounded-lg border border-hairline bg-canvas/70 px-3.5 py-2.5',
          'font-mono text-[0.8125rem] leading-relaxed text-slate-100',
          'placeholder:font-sans placeholder:text-sm placeholder:text-slate-500',
          'transition-colors hover:border-slate-600 focus:border-brand-500/60',
          className,
        )}
        {...rest}
      />
    );
  },
);

export function Label({
  htmlFor,
  children,
  hint,
}: {
  htmlFor?: string;
  children: ReactNode;
  hint?: ReactNode;
}) {
  return (
    <label htmlFor={htmlFor} className="mb-1.5 flex items-baseline justify-between gap-3">
      <span className="text-xs font-medium text-slate-300">{children}</span>
      {hint && <span className="text-2xs text-slate-500">{hint}</span>}
    </label>
  );
}

// --- Tooltip (CSS-only: no portal, no positioning library) ----------------
export function Tooltip({ label, children }: { label: string; children: ReactNode }) {
  return (
    <span className="group/tip relative inline-flex">
      {children}
      <span
        role="tooltip"
        className={cn(
          'pointer-events-none absolute bottom-full left-1/2 z-50 mb-2 w-max max-w-xs -translate-x-1/2',
          'rounded-lg border border-hairline bg-elevated px-2.5 py-1.5 text-2xs font-normal normal-case',
          'leading-relaxed tracking-normal text-slate-200 opacity-0 shadow-panel transition-opacity',
          'group-hover/tip:opacity-100 group-focus-within/tip:opacity-100',
        )}
      >
        {label}
      </span>
    </span>
  );
}

// --- Loading / empty states ----------------------------------------------
export function Skeleton({ className }: { className?: string }) {
  return (
    <div aria-hidden="true" className={cn('relative overflow-hidden rounded-md bg-white/5', className)}>
      <div className="absolute inset-0 -translate-x-full animate-shimmer bg-gradient-to-r from-transparent via-white/5 to-transparent" />
    </div>
  );
}

export function LoadingSkeleton({ rows = 3, className }: { rows?: number; className?: string }) {
  return (
    <div className={cn('space-y-3', className)} role="status" aria-label="Loading">
      {Array.from({ length: rows }).map((_, i) => (
        <Skeleton key={i} className={cn('h-4', i === rows - 1 ? 'w-2/3' : 'w-full')} />
      ))}
      <span className="sr-only">Loading</span>
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: ReactNode;
  title: string;
  description?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
      {icon && (
        <div className="mb-4 grid h-12 w-12 place-items-center rounded-xl border border-hairline bg-elevated text-slate-500">
          {icon}
        </div>
      )}
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      {description && (
        <p className="mt-1.5 max-w-sm text-xs leading-relaxed text-slate-400 text-pretty">
          {description}
        </p>
      )}
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

// --- Misc -----------------------------------------------------------------
export function Divider({ className }: { className?: string }) {
  return <div className={cn('h-px w-full bg-hairline', className)} />;
}

export function StatTile({
  label,
  value,
  sublabel,
  icon,
  tone,
}: {
  label: string;
  value: ReactNode;
  sublabel?: ReactNode;
  icon?: ReactNode;
  tone?: 'safe' | 'suspicious' | 'dangerous' | 'brand';
}) {
  const accent =
    tone === 'safe'
      ? 'text-verdict-safe'
      : tone === 'suspicious'
        ? 'text-verdict-suspicious'
        : tone === 'dangerous'
          ? 'text-verdict-dangerous'
          : tone === 'brand'
            ? 'text-brand-300'
            : 'text-white';

  return (
    <div className="panel-flat p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-2xs font-medium uppercase tracking-wider text-slate-500">{label}</span>
        {icon && <span className="text-slate-600">{icon}</span>}
      </div>
      <div className={cn('mt-2 text-2xl font-semibold tabular-nums tracking-tight', accent)}>
        {value}
      </div>
      {sublabel && <div className="mt-1 text-2xs text-slate-500">{sublabel}</div>}
    </div>
  );
}
