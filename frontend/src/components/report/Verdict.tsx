/**
 * Verdict presentation.
 *
 * Two rules shape everything here:
 *
 * 1. `risk_score` and `model_confidence` are different quantities and are never
 *    shown as one number. The gauge shows the score; confidence appears beside
 *    it, labelled, with a tooltip explaining what it is.
 * 2. INSUFFICIENT_EVIDENCE is not SAFE. It gets its own colour, its own icon
 *    and no score arc at all, because drawing an arc at 0 would read as "clean".
 */
import { AlertTriangle, HelpCircle, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { ReactNode } from 'react';
import { Badge, Tooltip } from '@/components/ui/Primitives';
import { cn } from '@/lib/utils';
import type { Verdict } from '@/types/api';

interface VerdictMeta {
  label: string;
  tone: 'safe' | 'suspicious' | 'dangerous' | 'unknown';
  colour: string;
  ring: string;
  icon: ReactNode;
  headline: string;
}

export const VERDICT_META: Record<Verdict, VerdictMeta> = {
  SAFE: {
    label: 'Safe',
    tone: 'safe',
    colour: '#34d399',
    ring: 'text-verdict-safe',
    icon: <ShieldCheck className="h-full w-full" strokeWidth={1.8} />,
    headline: 'No scam indicators found',
  },
  SUSPICIOUS: {
    label: 'Suspicious',
    tone: 'suspicious',
    colour: '#fbbf24',
    ring: 'text-verdict-suspicious',
    icon: <AlertTriangle className="h-full w-full" strokeWidth={1.8} />,
    headline: 'Some scam characteristics',
  },
  DANGEROUS: {
    label: 'Dangerous',
    tone: 'dangerous',
    colour: '#fb7185',
    ring: 'text-verdict-dangerous',
    icon: <ShieldAlert className="h-full w-full" strokeWidth={1.8} />,
    headline: 'Strong signs of a scam',
  },
  INSUFFICIENT_EVIDENCE: {
    label: 'Not enough evidence',
    tone: 'unknown',
    colour: '#94a3b8',
    ring: 'text-verdict-unknown',
    icon: <HelpCircle className="h-full w-full" strokeWidth={1.8} />,
    headline: 'Cannot reach a conclusion',
  },
};

export function VerdictBadge({ verdict, className }: { verdict: Verdict; className?: string }) {
  const meta = VERDICT_META[verdict];
  return (
    <Badge tone={meta.tone} className={className}>
      <span className="h-3 w-3">{meta.icon}</span>
      {meta.label}
    </Badge>
  );
}

/**
 * Circular risk gauge.
 *
 * Deliberately shows no arc for INSUFFICIENT_EVIDENCE: a zero-length arc on a
 * green-to-red scale is read as "safe", which is precisely the wrong message.
 */
export function RiskGauge({
  score,
  verdict,
  size = 168,
}: {
  score: number;
  verdict: Verdict;
  size?: number;
}) {
  const meta = VERDICT_META[verdict];
  const scored = verdict !== 'INSUFFICIENT_EVIDENCE';
  const stroke = 10;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const fraction = scored ? Math.max(0, Math.min(100, score)) / 100 : 0;

  return (
    <div
      className="relative shrink-0"
      style={{ width: size, height: size }}
      role="img"
      aria-label={
        scored
          ? `Risk score ${score} out of 100. Verdict: ${meta.label}.`
          : `No risk score. Verdict: ${meta.label}.`
      }
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth={stroke}
          className="text-white/[0.06]"
        />
        {scored && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={meta.colour}
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={circumference * (1 - fraction)}
            style={{ transition: 'stroke-dashoffset 700ms cubic-bezier(0.16,1,0.3,1)' }}
          />
        )}
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className={cn('mb-1 h-7 w-7', meta.ring)}>{meta.icon}</div>
        {scored ? (
          <>
            <div className="text-3xl font-semibold tabular-nums leading-none text-white">
              {score}
            </div>
            <div className="mt-1 text-2xs uppercase tracking-wider text-slate-500">
              risk / 100
            </div>
          </>
        ) : (
          <div className="px-4 text-center text-2xs font-medium uppercase tracking-wider text-slate-400">
            not scored
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * The verdict header: gauge, headline, and the model/score metadata that keeps
 * the two numbers distinguishable.
 */
export function ThreatVerdict({
  verdict,
  score,
  modelConfidence,
  modelName,
  heuristicOnly,
  category,
  engineVersion,
  durationMs,
  isDemo,
  children,
}: {
  verdict: Verdict;
  score: number;
  modelConfidence: number | null;
  modelName: string | null;
  heuristicOnly: boolean;
  category: string | null;
  engineVersion: string;
  durationMs: number;
  isDemo: boolean;
  children?: ReactNode;
}) {
  const meta = VERDICT_META[verdict];

  return (
    <div className="panel-flat relative overflow-hidden p-6 sm:p-8">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 h-32 opacity-60"
        style={{
          background: `radial-gradient(60% 100% at 50% 0%, ${meta.colour}22 0%, transparent 75%)`,
        }}
      />
      <div className="relative flex flex-col items-center gap-6 sm:flex-row sm:items-start sm:gap-8">
        <RiskGauge score={score} verdict={verdict} />

        <div className="min-w-0 flex-1 text-center sm:text-left">
          <div className="flex flex-wrap items-center justify-center gap-2 sm:justify-start">
            <VerdictBadge verdict={verdict} />
            {isDemo && <Badge tone="brand">Demo data</Badge>}
            {heuristicOnly && (
              <Tooltip label="No trained model was available for this scan, so the result comes from transparent rules only.">
                <Badge tone="neutral">Heuristic only</Badge>
              </Tooltip>
            )}
          </div>

          <h2 className="mt-3 text-xl font-semibold tracking-tight text-white text-balance sm:text-2xl">
            {meta.headline}
          </h2>

          {category && (
            <p className="mt-1.5 text-sm text-slate-400">
              Possible category: <span className="text-slate-200">{category}</span>
            </p>
          )}

          {/* The two numbers, kept visibly separate. */}
          <dl className="mt-5 grid grid-cols-2 gap-x-6 gap-y-3 text-left sm:grid-cols-4">
            <MetaItem
              label="Risk score"
              tip="A 0-100 composite from SCAMX's documented evidence weighting. It is a ranking aid, not a probability of fraud."
            >
              {verdict === 'INSUFFICIENT_EVIDENCE' ? 'n/a' : `${score} / 100`}
            </MetaItem>
            <MetaItem
              label="Model confidence"
              tip="The classifier's own probability for its own narrow question. Separate from the risk score, and not calibrated."
            >
              {modelConfidence === null ? 'n/a' : `${(modelConfidence * 100).toFixed(1)}%`}
            </MetaItem>
            <MetaItem label="Model" tip="The trained artifact that produced the confidence figure.">
              {modelName ?? 'none'}
            </MetaItem>
            <MetaItem label="Analysed in" tip="Server-side processing time for this scan.">
              {durationMs} ms
            </MetaItem>
          </dl>

          <p className="mt-4 text-2xs text-slate-600">Risk engine v{engineVersion}</p>
        </div>
      </div>
      {children}
    </div>
  );
}

function MetaItem({
  label,
  tip,
  children,
}: {
  label: string;
  tip: string;
  children: ReactNode;
}) {
  return (
    <div>
      <dt className="text-2xs uppercase tracking-wider text-slate-500">
        <Tooltip label={tip}>
          <span className="cursor-help border-b border-dotted border-slate-700">{label}</span>
        </Tooltip>
      </dt>
      <dd className="mt-1 truncate text-sm font-medium tabular-nums text-slate-200">{children}</dd>
    </div>
  );
}
