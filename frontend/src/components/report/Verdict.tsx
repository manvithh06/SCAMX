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
    colour: 'rgb(var(--safe))',
    ring: 'text-verdict-safe',
    icon: <ShieldCheck className="h-full w-full" strokeWidth={1.8} />,
    headline: 'No scam indicators found',
  },
  SUSPICIOUS: {
    label: 'Suspicious',
    tone: 'suspicious',
    colour: 'rgb(var(--suspicious))',
    ring: 'text-verdict-suspicious',
    icon: <AlertTriangle className="h-full w-full" strokeWidth={1.8} />,
    headline: 'Some scam characteristics',
  },
  DANGEROUS: {
    label: 'Dangerous',
    tone: 'dangerous',
    colour: 'rgb(var(--dangerous))',
    ring: 'text-verdict-dangerous',
    icon: <ShieldAlert className="h-full w-full" strokeWidth={1.8} />,
    headline: 'Strong signs of a scam',
  },
  INSUFFICIENT_EVIDENCE: {
    label: 'Not enough evidence',
    tone: 'unknown',
    colour: 'rgb(var(--unknown))',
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
 * Two hairline ticks mark the band boundaries (25 and 60) so the reader can
 * see how close a score sits to the next verdict.
 */
export function RiskGauge({
  score,
  verdict,
  size = 176,
}: {
  score: number;
  verdict: Verdict;
  size?: number;
}) {
  const meta = VERDICT_META[verdict];
  const scored = verdict !== 'INSUFFICIENT_EVIDENCE';
  const stroke = 6;
  const radius = (size - stroke) / 2 - 6;
  const circumference = 2 * Math.PI * radius;
  const fraction = scored ? Math.max(0, Math.min(100, score)) / 100 : 0;
  const c = size / 2;
  const tick = (at: number) => {
    const angle = (at / 100) * 2 * Math.PI;
    const r1 = radius - 9;
    const r2 = radius + 9;
    return {
      x1: c + r1 * Math.cos(angle),
      y1: c + r1 * Math.sin(angle),
      x2: c + r2 * Math.cos(angle),
      y2: c + r2 * Math.sin(angle),
    };
  };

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
          cx={c}
          cy={c}
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth={stroke}
          className="text-white/[0.07]"
          strokeDasharray={scored ? undefined : '2 5'}
        />
        {scored && (
          <circle
            cx={c}
            cy={c}
            r={radius}
            fill="none"
            stroke={meta.colour}
            strokeWidth={stroke}
            strokeLinecap="butt"
            strokeDasharray={circumference}
            strokeDashoffset={circumference * (1 - fraction)}
            style={{ transition: 'stroke-dashoffset 900ms cubic-bezier(0.2,0.8,0.2,1)' }}
          />
        )}
        {[25, 60].map((at) => (
          <line key={at} {...tick(at)} stroke="currentColor" strokeWidth={1} className="text-slate-600" />
        ))}
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center">
        {scored ? (
          <>
            <div className="display text-[3.25rem] leading-none tabular-nums">{score}</div>
            <div className="mt-1.5 font-mono text-[0.65rem] uppercase tracking-[0.1em] text-slate-500">
              risk / 100
            </div>
          </>
        ) : (
          <>
            <div className={cn('mb-2 h-6 w-6', meta.ring)}>{meta.icon}</div>
            <div className="px-4 text-center font-mono text-[0.65rem] uppercase tracking-[0.1em] text-slate-500">
              not scored
            </div>
          </>
        )}
      </div>
    </div>
  );
}

/** Where a score sits on the three verdict bands. */
function BandScale({ score, verdict }: { score: number; verdict: Verdict }) {
  const scored = verdict !== 'INSUFFICIENT_EVIDENCE';
  const bands = [
    { from: 0, to: 25, label: 'Safe', tone: 'bg-verdict-safe' },
    { from: 25, to: 60, label: 'Suspicious', tone: 'bg-verdict-suspicious' },
    { from: 60, to: 100, label: 'Dangerous', tone: 'bg-verdict-dangerous' },
  ];
  return (
    <div className="mt-6" aria-hidden="true">
      <div className="relative flex h-[5px] gap-[3px]">
        {bands.map((band) => (
          <div
            key={band.label}
            className={cn('h-full rounded-[1px]', band.tone, scored ? 'opacity-80' : 'opacity-20')}
            style={{ width: `${band.to - band.from}%` }}
          />
        ))}
        {scored && (
          <div
            className="absolute -top-[5px] h-[15px] w-[3px] -translate-x-1/2 rounded-[1px] bg-slate-50 ring-2 ring-elevated"
            style={{ left: `${Math.max(0, Math.min(100, score))}%`, transition: 'left 900ms cubic-bezier(0.2,0.8,0.2,1)' }}
          />
        )}
      </div>
      <div className="mt-2 flex font-mono text-[0.65rem] uppercase tracking-[0.06em] text-slate-500">
        {bands.map((band) => (
          <span key={band.label} style={{ width: `${band.to - band.from}%` }}>
            {band.label}
          </span>
        ))}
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
    <div className="panel-flat relative overflow-hidden">
      <div aria-hidden="true" className="absolute inset-y-0 left-0 w-[3px]" style={{ background: meta.colour }} />
      <div className="relative flex flex-col items-center gap-8 p-6 sm:flex-row sm:items-center sm:p-8 sm:pl-10">
        <RiskGauge score={score} verdict={verdict} />

        <div className="min-w-0 flex-1 text-center sm:text-left">
          <div className="flex flex-wrap items-center justify-center gap-2 sm:justify-start">
            <VerdictBadge verdict={verdict} />
            {isDemo && <Badge tone="brand">Demo data</Badge>}
            {heuristicOnly && (
              <Tooltip label="No trained model was applied to this scan (unavailable, or the text is in a language it was not trained on), so the result comes from transparent rules only.">
                <Badge tone="neutral">Heuristic only</Badge>
              </Tooltip>
            )}
          </div>

          <h2 className="display mt-4 text-[2rem] leading-[1.1] text-balance sm:text-[2.5rem]">
            {meta.headline}
          </h2>

          {category && (
            <p className="mt-2 text-sm text-slate-500">
              Possible category: <span className="text-slate-200">{category}</span>
            </p>
          )}

          <BandScale score={score} verdict={verdict} />
        </div>
      </div>

      {/* The two numbers, kept visibly separate. */}
      <dl className="relative grid grid-cols-2 border-t border-hairline bg-surface text-left sm:grid-cols-5">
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
        <MetaItem label="Engine" tip="Version of the risk engine that weighed the evidence.">
          v{engineVersion}
        </MetaItem>
      </dl>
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
    <div className="border-b border-r border-hairline px-5 py-3.5 last:border-r-0 sm:border-b-0 sm:pl-6">
      <dt className="eyebrow">
        <Tooltip label={tip}>
          <span className="cursor-help border-b border-dotted border-slate-700">{label}</span>
        </Tooltip>
      </dt>
      <dd className="mt-1.5 truncate font-mono text-[0.8125rem] font-medium tabular-nums text-slate-100">{children}</dd>
    </div>
  );
}
