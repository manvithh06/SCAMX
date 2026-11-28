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
    'bg-slate-50 text-slate-950 font-medium hover:bg-slate-300 active:bg-slate-400 shadow-[0_1px_2px_rgb(var(--shadow)/0.12)]',
  secondary:
    'bg-elevated text-slate-200 font-medium border border-rule/70 shadow-[0_1px_2px_rgb(var(--shadow)/0.06)] hover:border-rule hover:bg-surface',
  ghost: 'text-slate-400 font-medium hover:bg-white/5 hover:text-slate-100',
  danger:
    'bg-verdict-dangerous/10 text-verdict-dangerous font-medium border border-verdict-dangerous/30 hover:bg-verdict-dangerous/15',
};

const BUTTON_SIZES: Record<ButtonSize, string> = {
  sm: 'h-8 px-3 text-[0.8125rem] gap-1.5 rounded-lg',
  md: 'h-10 px-4 text-sm gap-2 rounded-lg',
  lg: 'h-12 px-5 text-[0.9375rem] gap-2.5 rounded-lg',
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
    <div className="mb-5 flex items-start justify-between gap-4">
      <div className="flex min-w-0 items-start gap-2.5">
        {icon && <div className="mt-[3px] shrink-0 text-slate-500 [&>svg]:h-4 [&>svg]:w-4">{icon}</div>}
        <div className="min-w-0">
          <h3 className="text-[0.9375rem] font-semibold tracking-[-0.005em] text-slate-50">{title}</h3>
          {description && (
            <p className="mt-1 text-[0.8125rem] leading-relaxed text-slate-500 text-pretty">{description}</p>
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
  neutral: 'bg-white/[0.04] text-slate-400 border-rule/60',
  brand: 'bg-brand-500/[0.07] text-brand-300 border-brand-500/25',
  safe: 'bg-verdict-safe/[0.08] text-verdict-safe border-verdict-safe/30',
  suspicious: 'bg-verdict-suspicious/[0.08] text-verdict-suspicious border-verdict-suspicious/30',
  dangerous: 'bg-verdict-dangerous/[0.08] text-verdict-dangerous border-verdict-dangerous/30',
  unknown: 'bg-verdict-unknown/[0.08] text-verdict-unknown border-verdict-unknown/30',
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
        'inline-flex items-center gap-1.5 rounded border px-1.5 py-[3px] font-mono text-[0.65rem] font-medium uppercase leading-none tracking-[0.06em]',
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
          'w-full rounded-lg border border-rule/70 bg-elevated px-3.5 py-2.5 text-sm text-slate-100',
          'shadow-[inset_0_1px_2px_rgb(var(--shadow)/0.05)] placeholder:text-slate-600 transition-colors',
          'hover:border-rule focus:border-brand-500/70',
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
          'w-full resize-y rounded-lg border border-rule/70 bg-elevated px-3.5 py-3',
          'font-mono text-[0.8125rem] leading-relaxed text-slate-100',
          'shadow-[inset_0_1px_2px_rgb(var(--shadow)/0.05)]',
          'placeholder:font-sans placeholder:text-sm placeholder:text-slate-600',
          'transition-colors hover:border-rule focus:border-brand-500/70',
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
      <span className="text-[0.8125rem] font-medium text-slate-200">{children}</span>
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
          'rounded-md bg-slate-50 px-2.5 py-1.5 font-sans text-2xs font-normal normal-case',
          'leading-relaxed tracking-normal text-slate-950 opacity-0 shadow-lift transition-opacity',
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
        <div className="mb-4 text-slate-600 [&>svg]:h-6 [&>svg]:w-6">{icon}</div>
      )}
      <h3 className="display text-xl">{title}</h3>
      {description && (
        <p className="mt-2 max-w-sm text-[0.8125rem] leading-relaxed text-slate-500 text-pretty">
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
            : 'text-slate-50';

  return (
    <div className="panel-flat px-5 pb-4 pt-4">
      <div className="flex items-center justify-between gap-2">
        <span className="eyebrow">{label}</span>
        {icon && <span className="text-slate-700 [&>svg]:h-3.5 [&>svg]:w-3.5">{icon}</span>}
      </div>
      <div className={cn('display mt-3 text-[2.5rem] leading-none tabular-nums', accent)}>
        {value}
      </div>
      {sublabel && <div className="mt-2.5 text-xs text-slate-500">{sublabel}</div>}
    </div>
  );
}
