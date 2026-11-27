/**
 * Evidence presentation.
 *
 * The observation/inference distinction is surfaced visually, not just stored:
 * a reader must be able to tell "the hostname contains the token 'sbi'" (a fact
 * they can verify themselves) from "this domain resembles a bank" (our
 * judgement). Source and signed weight are shown for the same reason - the user
 * can see exactly what pushed the score up or down.
 */
import {
  Binary,
  Brain,
  Eye,
  Lightbulb,
  ScanText,
  Users,
  type LucideIcon,
} from 'lucide-react';
import { Badge, Tooltip } from '@/components/ui/Primitives';
import { UntrustedText } from '@/components/ui/UntrustedText';
import { cn } from '@/lib/utils';
import type { Evidence, EvidenceSource, Severity } from '@/types/api';

const SOURCE_META: Record<EvidenceSource, { icon: LucideIcon; label: string; tip: string }> = {
  parser: {
    icon: Binary,
    label: 'Parsed',
    tip: 'Read directly from the structure of what you submitted.',
  },
  heuristic: {
    icon: Lightbulb,
    label: 'Rule',
    tip: 'Matched one of SCAMX’s documented, human-written rules.',
  },
  ml_model: {
    icon: Brain,
    label: 'Model',
    tip: 'Produced by a trained classifier. Its measured accuracy is on the Settings page.',
  },
  ocr: {
    icon: ScanText,
    label: 'OCR',
    tip: 'Derived from text read out of an uploaded image.',
  },
  community: {
    icon: Users,
    label: 'Community',
    tip: 'From user reports. Unverified reports never change a verdict.',
  },
};

const SEVERITY_STYLE: Record<Severity, { bar: string; text: string; label: string }> = {
  high: { bar: 'bg-verdict-dangerous', text: 'text-verdict-dangerous', label: 'High' },
  medium: { bar: 'bg-verdict-suspicious', text: 'text-verdict-suspicious', label: 'Medium' },
  low: { bar: 'bg-brand-400', text: 'text-brand-300', label: 'Low' },
  info: { bar: 'bg-slate-500', text: 'text-slate-400', label: 'Info' },
};

export function EvidenceCard({ evidence }: { evidence: Evidence }) {
  const source = SOURCE_META[evidence.source];
  const severity = SEVERITY_STYLE[evidence.severity];
  const SourceIcon = source.icon;

  const isBenign = evidence.weight < 0;
  const isNeutral = evidence.weight === 0;

  return (
    <li className="group relative overflow-hidden rounded-lg border border-hairline bg-surface">
      {/* Severity rail */}
      <span
        aria-hidden="true"
        className={cn('absolute inset-y-0 left-0 w-0.5', isBenign ? 'bg-verdict-safe' : severity.bar)}
      />

      <div className="p-4 pl-5">
        <div className="flex items-start justify-between gap-3">
          <h4 className="min-w-0 text-sm font-medium leading-snug text-slate-100">
            {evidence.label}
          </h4>

          <Tooltip
            label={
              isNeutral
                ? 'Context only: this finding carries no risk weight.'
                : isBenign
                  ? `Reduces the risk score by ${Math.abs(evidence.weight)}.`
                  : `Adds ${evidence.weight} to the risk score, before family caps.`
            }
          >
            <span
              className={cn(
                'shrink-0 cursor-help rounded px-1.5 py-0.5 font-mono text-2xs tabular-nums',
                isNeutral
                  ? 'bg-white/5 text-slate-500'
                  : isBenign
                    ? 'bg-verdict-safe/10 text-verdict-safe'
                    : 'bg-verdict-dangerous/10 text-verdict-dangerous',
              )}
            >
              {isNeutral ? '0' : evidence.weight > 0 ? `+${evidence.weight}` : evidence.weight}
            </span>
          </Tooltip>
        </div>

        {evidence.detail && (
          <p className="mt-2 text-xs leading-relaxed text-slate-400 text-pretty">
            {evidence.detail}
          </p>
        )}

        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          {/* The load-bearing distinction. */}
          <Tooltip
            label={
              evidence.kind === 'observation'
                ? 'An observation: a fact about what you submitted, which you can check yourself.'
                : 'An inference: SCAMX’s interpretation of the evidence, not a directly observed fact.'
            }
          >
            <Badge tone={evidence.kind === 'observation' ? 'brand' : 'neutral'}>
              {evidence.kind === 'observation' ? (
                <Eye className="h-3 w-3" />
              ) : (
                <Lightbulb className="h-3 w-3" />
              )}
              {evidence.kind}
            </Badge>
          </Tooltip>

          <Tooltip label={source.tip}>
            <Badge tone="neutral">
              <SourceIcon className="h-3 w-3" />
              {source.label}
            </Badge>
          </Tooltip>

          {!isNeutral && (
            <span className={cn('text-2xs font-medium uppercase tracking-wide', severity.text)}>
              {severity.label}
            </span>
          )}

          <code className="ml-auto font-mono text-2xs text-slate-600">{evidence.code}</code>
        </div>
      </div>
    </li>
  );
}

/** Groups evidence into what argues for risk and what argues against it. */
export function EvidenceList({ evidence }: { evidence: Evidence[] }) {
  const risk = evidence.filter((e) => e.weight > 0);
  const benign = evidence.filter((e) => e.weight < 0);
  const context = evidence.filter((e) => e.weight === 0);

  return (
    <div className="space-y-6">
      {risk.length > 0 && (
        <EvidenceGroup
          title="Evidence of risk"
          count={risk.length}
          description="Signals that raised this item's score."
          items={risk}
        />
      )}
      {benign.length > 0 && (
        <EvidenceGroup
          title="Evidence against risk"
          count={benign.length}
          description="Signals that lowered the score. Benign evidence is weighted, not ignored."
          items={benign}
        />
      )}
      {context.length > 0 && (
        <EvidenceGroup
          title="Context"
          count={context.length}
          description="Noted for completeness, with no effect on the score."
          items={context}
        />
      )}
    </div>
  );
}

function EvidenceGroup({
  title,
  count,
  description,
  items,
}: {
  title: string;
  count: number;
  description: string;
  items: Evidence[];
}) {
  return (
    <section>
      <header className="mb-3">
        <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
          {title}
          <span className="rounded bg-white/5 px-1.5 py-0.5 font-mono text-2xs tabular-nums text-slate-500">
            {count}
          </span>
        </h3>
        <p className="mt-1 text-2xs text-slate-500">{description}</p>
      </header>
      <ul className="space-y-2">
        {items.map((item) => (
          <EvidenceCard key={`${item.code}-${item.label}`} evidence={item} />
        ))}
      </ul>
    </section>
  );
}

/** A labelled key/value row for technical panels. Values may be untrusted. */
export function DetailRow({
  label,
  value,
  untrusted = false,
  mono = false,
}: {
  label: string;
  value: string | number | boolean | null | undefined;
  untrusted?: boolean;
  mono?: boolean;
}) {
  if (value === null || value === undefined || value === '') return null;
  const text = typeof value === 'boolean' ? (value ? 'yes' : 'no') : String(value);

  return (
    <div className="flex items-baseline justify-between gap-4 border-b border-hairline/60 py-2 last:border-0">
      <dt className="shrink-0 text-xs text-slate-500">{label}</dt>
      <dd className={cn('min-w-0 text-right text-xs text-slate-200', mono && 'font-mono')}>
        {untrusted ? <UntrustedText mono={mono}>{text}</UntrustedText> : text}
      </dd>
    </div>
  );
}
