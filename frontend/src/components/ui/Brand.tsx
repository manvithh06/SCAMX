/** The SCAMX mark and wordmark, plus the theme switch used in both headers. */
import { Moon, Sun } from 'lucide-react';
import { useTheme } from '@/hooks/useTheme';
import { cn } from '@/lib/utils';

/**
 * The mark: an X whose second stroke is broken in the middle. One line is the
 * claim, the other is the evidence that has to meet it.
 */
export function Mark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={cn('h-6 w-6', className)} aria-hidden="true">
      <rect x="2" y="2" width="28" height="28" rx="6" className="fill-slate-50" />
      <path d="M10 10 22 22" className="stroke-slate-950" strokeWidth="3" strokeLinecap="round" />
      <path
        d="M22 10 18.2 13.8M13.8 18.2 10 22"
        strokeWidth="3"
        strokeLinecap="round"
        style={{ stroke: 'rgb(var(--mark-accent))' }}
      />
    </svg>
  );
}

export function Wordmark({ className }: { className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-2.5', className)}>
      <Mark />
      <span className="text-[0.95rem] font-semibold tracking-[0.02em] text-slate-50">SCAMX</span>
    </span>
  );
}

export function ThemeToggle({ className }: { className?: string }) {
  const { theme, toggle } = useTheme();
  const next = theme === 'dark' ? 'light' : 'dark';
  return (
    <button
      type="button"
      onClick={toggle}
      aria-label={`Switch to ${next} theme`}
      title={`Switch to ${next} theme`}
      className={cn(
        'grid h-8 w-8 place-items-center rounded-lg text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-100',
        className,
      )}
    >
      {theme === 'dark' ? <Sun className="h-4 w-4" strokeWidth={1.6} /> : <Moon className="h-4 w-4" strokeWidth={1.6} />}
    </button>
  );
}
