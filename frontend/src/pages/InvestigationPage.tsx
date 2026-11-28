/**
 * Full investigation report.
 *
 * Structure follows the evidence, not the verdict: the reader sees the verdict,
 * then the explanation, then the raw evidence, then the technical detail that
 * produced it. Anyone sceptical of the conclusion can walk down the page and
 * check the working.
 */
import {
  ArrowLeft,
  Brain,
  Check,
  Copy,
  Download,
  Flag,
  Globe,
  Network,
  ShieldQuestion,
  Trash2,
  TriangleAlert,
} from 'lucide-react';
import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { AiAnalystPanel } from '@/components/report/AiAnalystPanel';
import { isReportable, ReportIndicatorForm } from '@/components/report/CommunityReports';
import { DetailRow, EvidenceList } from '@/components/report/EvidenceCard';
import { InvestigationTimeline } from '@/components/report/InvestigationTimeline';
import { ThreatVerdict } from '@/components/report/Verdict';
import { ApiErrorNotice } from '@/components/ui/ApiErrorNotice';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Divider,
  EmptyState,
  LoadingSkeleton,
  Tooltip,
} from '@/components/ui/Primitives';
import { UntrustedText } from '@/components/ui/UntrustedText';
import { useDeleteScan, useFeedback, useScan } from '@/hooks/useApi';
import { formatDateTime } from '@/lib/utils';
import type { ScanDetail } from '@/types/api';

export function InvestigationPage() {
  const { id } = useParams<{ id: string }>();
  const { data: scan, isLoading, isError, error, refetch } = useScan(id);

  if (isError) {
    return (
      <div className="space-y-4">
        <BackLink />
        <ApiErrorNotice error={error} onRetry={() => void refetch()} />
      </div>
    );
  }

  if (isLoading || !scan) {
    return (
      <div className="space-y-5">
        <BackLink />
        <Card>
          <LoadingSkeleton rows={6} />
        </Card>
        <Card>
          <LoadingSkeleton rows={8} />
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <BackLink />
        <ReportActions scan={scan} />
      </div>

      <ThreatVerdict
        verdict={scan.verdict}
        score={scan.risk_score}
        modelConfidence={scan.model_confidence}
        modelName={scan.model_name}
        heuristicOnly={scan.heuristic_only}
        category={scan.explanation?.possible_scam_category ?? null}
        engineVersion={scan.engine_version}
        durationMs={scan.duration_ms}
        isDemo={scan.is_demo}
      />

      <AiAnalystPanel scan={scan} />

      {scan.explanation && <ExplanationPanel scan={scan} />}

      <div className="grid gap-5 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Evidence"
            description="Every signal that contributed, grouped by whether it argues for or against risk."
          />
          <EvidenceList evidence={scan.evidence} />
        </Card>

        <div className="space-y-5">
          <ScanMetadata scan={scan} />
          {scan.indicators.length > 0 && <IndicatorPanel scan={scan} />}
        </div>
      </div>

      <InvestigationTimeline scanId={scan.id} />
      <DomainIntelligencePanel scan={scan} />
      <TechnicalPanel scan={scan} />
      <FeedbackPanel scan={scan} />
    </div>
  );
}

function BackLink() {
  return (
    <Link
      to="/reports"
      className="inline-flex items-center gap-1.5 text-xs text-slate-400 transition-colors hover:text-slate-200"
    >
      <ArrowLeft className="h-3.5 w-3.5" />
      Back to reports
    </Link>
  );
}

function ExplanationPanel({ scan }: { scan: ScanDetail }) {
  const explanation = scan.explanation;
  if (!explanation) return null;

  const isLlm = explanation.generated_by.startsWith('llm');

  return (
    <Card>
      <CardHeader
        icon={isLlm ? <Brain className="h-4 w-4" /> : <ShieldQuestion className="h-4 w-4" />}
        title="Investigation summary"
        description={
          isLlm
            ? 'Written by a language model from the evidence below, and validated against it. The model is given no ability to look anything up.'
            : 'Assembled deterministically from the evidence below. Every statement traces to a listed signal.'
        }
        action={<Badge tone="neutral">{explanation.generated_by}</Badge>}
      />

      <p className="text-sm leading-relaxed text-slate-200 text-pretty">{explanation.summary}</p>

      <div className="mt-6 grid gap-6 md:grid-cols-2">
        {explanation.supporting_evidence.length > 0 && (
          <ListBlock
            title="Observed facts"
            description="Directly read from what was submitted."
            items={explanation.supporting_evidence}
          />
        )}
        {explanation.risk_factors.length > 0 && (
          <ListBlock
            title="Interpretations"
            description="SCAMX's inferences from those facts."
            items={explanation.risk_factors}
          />
        )}
        {explanation.benign_factors.length > 0 && (
          <ListBlock
            title="Evidence against risk"
            description="Signals that argued this is legitimate."
            items={explanation.benign_factors}
          />
        )}
        {explanation.recommended_actions.length > 0 && (
          <ListBlock
            title="What to do"
            description="Practical next steps."
            items={explanation.recommended_actions}
            accent
          />
        )}
      </div>

      {explanation.uncertainty.length > 0 && (
        <div className="mt-6 rounded-lg border border-hairline bg-canvas/50 p-4">
          <h4 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <TriangleAlert className="h-3.5 w-3.5" />
            Limitations of this assessment
          </h4>
          <ul className="space-y-1.5">
            {explanation.uncertainty.map((item) => (
              <li key={item} className="text-2xs leading-relaxed text-slate-400">
                {item}
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}

function ListBlock({
  title,
  description,
  items,
  accent = false,
}: {
  title: string;
  description: string;
  items: string[];
  accent?: boolean;
}) {
  return (
    <section>
      <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">{title}</h4>
      <p className="mb-2.5 mt-0.5 text-2xs text-slate-500">{description}</p>
      <ul className="space-y-2">
        {items.map((item) => (
          <li key={item} className="flex gap-2.5 text-xs leading-relaxed text-slate-300">
            <span
              aria-hidden="true"
              className={[
                'mt-1.5 h-1 w-1 shrink-0 rounded-full',
                accent ? 'bg-brand-400' : 'bg-slate-600',
              ].join(' ')}
            />
            {item}
          </li>
        ))}
      </ul>
    </section>
  );
}

function ScanMetadata({ scan }: { scan: ScanDetail }) {
  return (
    <Card>
      <CardHeader title="Scan record" />
      <dl>
        <DetailRow label="Scan ID" value={scan.id} mono />
        <DetailRow label="Performed" value={formatDateTime(scan.created_at)} />
        <DetailRow label="Input type" value={scan.scan_type.toUpperCase()} />
        <DetailRow label="Risk score" value={`${scan.risk_score} / 100`} />
        <DetailRow
          label="Model confidence"
          value={scan.model_confidence === null ? 'n/a' : `${(scan.model_confidence * 100).toFixed(2)}%`}
        />
        <DetailRow label="Model" value={scan.model_name ?? 'none'} />
        <DetailRow label="Model version" value={scan.model_version ?? 'n/a'} />
        <DetailRow label="Risk engine" value={`v${scan.engine_version}`} />
        <DetailRow label="Processing time" value={`${scan.duration_ms} ms`} />
        <DetailRow label="Demo data" value={scan.is_demo} />
      </dl>

      {scan.input_preview && (
        <>
          <Divider className="my-4" />
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Submitted content
          </h4>
          <div className="rounded-lg border border-hairline bg-canvas p-3">
            <UntrustedText as="p" mono className="text-slate-300">
              {scan.input_preview}
            </UntrustedText>
          </div>
          <p className="mt-2 text-2xs leading-relaxed text-slate-600">
            A bounded preview. With raw-content storage disabled (the default), the full submitted
            body was analysed in memory and never written to the database.
          </p>
        </>
      )}
    </Card>
  );
}

function IndicatorPanel({ scan }: { scan: ScanDetail }) {
  const [reporting, setReporting] = useState<string | null>(null);
  return (
    <Card>
      <CardHeader
        icon={<Network className="h-4 w-4" />}
        title="Extracted indicators"
        description="Each is a graph node, linked to this scan by how it was found."
        action={
          <Link to="/intelligence">
            <Button size="sm" variant="ghost">
              Graph
            </Button>
          </Link>
        }
      />
      <ul className="space-y-2">
        {scan.indicators.map((indicator) => (
          <li
            key={indicator.id}
            className="rounded-lg border border-hairline bg-surface p-3"
          >
            <div className="flex items-start justify-between gap-2">
              <span className="text-2xs uppercase tracking-wider text-slate-500">
                {indicator.kind.replace(/_/g, ' ')}
              </span>
              <Tooltip label={indicator.evidence_note ?? ''}>
                <Badge tone="neutral">{indicator.relationship_type.replace(/_/g, ' ')}</Badge>
              </Tooltip>
            </div>
            <UntrustedText as="p" mono className="mt-1.5 text-slate-200">
              {indicator.display_value ?? indicator.value}
            </UntrustedText>
            <div className="mt-1.5 flex items-center justify-between gap-2">
              <p className="text-2xs text-slate-500">
                {indicator.occurrence_count > 1 ? `Seen in ${indicator.occurrence_count} scans` : ''}
              </p>
              {isReportable(indicator.kind) && reporting !== indicator.id && (
                <button
                  type="button"
                  onClick={() => setReporting(indicator.id)}
                  className="inline-flex items-center gap-1 text-2xs text-slate-400 transition-colors hover:text-brand-300"
                  aria-label={`Report this ${indicator.kind.replace(/_/g, ' ')}`}
                >
                  <Flag className="h-3 w-3" />
                  Report
                </button>
              )}
            </div>
            {isReportable(indicator.kind) && reporting === indicator.id && (
              <ReportIndicatorForm
                kind={indicator.kind}
                value={indicator.value}
                suggestedCategory={scan.scam_category}
                onDone={() => setReporting(null)}
              />
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}

/** Website DNA: observed facts kept apart from inferred risk. */
function DomainIntelligencePanel({ scan }: { scan: ScanDetail }) {
  const dna = scan.analysis_detail?.domain_dna as
    | {
        host?: string;
        registered_domain?: string;
        suffix?: string;
        subdomain?: string;
        is_allowlisted?: boolean;
        allowlisted_brand?: string | null;
        is_punycode?: boolean;
        decoded_host?: string | null;
        mixed_scripts?: string[];
        homoglyph_folded?: string | null;
        impersonation_suspected?: boolean;
        impersonated_brand?: string | null;
        brand_matches?: Array<{
          brand: string;
          kind: string;
          similarity: number;
          matched_on: string;
          detail: string;
        }>;
      }
    | undefined;

  if (!dna || !dna.host) return null;

  return (
    <Card>
      <CardHeader
        icon={<Globe className="h-4 w-4" />}
        title="Website DNA"
        description="Structural analysis of the domain name. Entirely passive - the page was never loaded, so nothing here describes the site's content."
      />

      <div className="grid gap-6 md:grid-cols-2">
        <section>
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Observed facts
          </h4>
          <dl>
            <DetailRow label="Hostname" value={dna.host} untrusted mono />
            <DetailRow label="Registered domain" value={dna.registered_domain} untrusted mono />
            <DetailRow label="Public suffix" value={dna.suffix} untrusted mono />
            <DetailRow label="Subdomain" value={dna.subdomain || '(none)'} untrusted mono />
            <DetailRow label="Punycode encoded" value={dna.is_punycode} />
            {dna.decoded_host && (
              <DetailRow label="Displays as" value={dna.decoded_host} untrusted mono />
            )}
            {dna.mixed_scripts && dna.mixed_scripts.length > 0 && (
              <DetailRow label="Scripts mixed" value={dna.mixed_scripts.join(', ')} />
            )}
            {dna.homoglyph_folded && (
              <DetailRow label="Lookalike-folded form" value={dna.homoglyph_folded} untrusted mono />
            )}
            <DetailRow
              label="On trusted brand list"
              value={dna.is_allowlisted ? (dna.allowlisted_brand ?? 'yes') : false}
            />
          </dl>
        </section>

        <section>
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Inferred indicators
          </h4>
          {dna.brand_matches && dna.brand_matches.length > 0 ? (
            <ul className="space-y-2.5">
              {dna.brand_matches.map((match) => (
                <li key={`${match.brand}-${match.matched_on}`} className="rounded-lg border border-hairline bg-surface p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-medium text-slate-100">{match.brand}</span>
                    <Badge tone={match.kind === 'token' ? 'dangerous' : 'suspicious'}>
                      {match.kind === 'token' ? 'name borrowed' : `${(match.similarity * 100).toFixed(0)}% similar`}
                    </Badge>
                  </div>
                  <p className="mt-1.5 text-2xs leading-relaxed text-slate-400">{match.detail}</p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs leading-relaxed text-slate-500">
              No brand impersonation indicators. The domain does not borrow or closely resemble any
              name on SCAMX's brand reference list.
            </p>
          )}

          <p className="mt-4 text-2xs leading-relaxed text-slate-600">
            SCAMX performs no WHOIS, DNS or certificate lookup, so it makes no claim about when this
            domain was registered, who registered it, or where it is hosted.
          </p>
        </section>
      </div>
    </Card>
  );
}

/** Raw analyzer output, collapsed by default. */
function TechnicalPanel({ scan }: { scan: ScanDetail }) {
  const [open, setOpen] = useState(false);
  if (!scan.analysis_detail) return null;

  const breakdown = scan.analysis_detail.score_breakdown as Record<string, number> | undefined;

  return (
    <Card>
      <CardHeader
        title="Technical detail"
        description="The raw parser, feature and scoring output behind this verdict."
        action={
          <Button size="sm" variant="ghost" onClick={() => setOpen((value) => !value)}>
            {open ? 'Hide' : 'Show'}
          </Button>
        }
      />

      {breakdown && (
        <div className="mb-4">
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Score breakdown by evidence family
          </h4>
          <p className="mb-3 text-2xs leading-relaxed text-slate-500">
            Each family is capped so several views of one underlying fact cannot compound. The
            machine-learning family is capped below the DANGEROUS threshold, so a model can never
            escalate a verdict without independent corroboration.
          </p>
          <ul className="space-y-1.5">
            {Object.entries(breakdown)
              .filter(([key]) => !key.startsWith('_'))
              .sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]))
              .map(([family, value]) => (
                <li key={family} className="flex items-center gap-3">
                  <span className="w-48 shrink-0 truncate text-2xs text-slate-400">
                    {family.replace(/_/g, ' ')}
                  </span>
                  <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-white/5">
                    <span
                      className="block h-full rounded-full"
                      style={{
                        width: `${Math.min(100, (Math.abs(value) / 60) * 100)}%`,
                        background: value < 0 ? 'rgb(var(--safe))' : 'rgb(var(--dangerous))',
                      }}
                    />
                  </span>
                  <span className="w-12 shrink-0 text-right font-mono text-2xs tabular-nums text-slate-300">
                    {value > 0 ? `+${value}` : value}
                  </span>
                </li>
              ))}
          </ul>
          <div className="mt-3 flex items-center gap-3 border-t border-hairline pt-2">
            <span className="w-48 shrink-0 text-2xs font-medium text-slate-300">Final score</span>
            <span className="flex-1" />
            <span className="w-12 shrink-0 text-right font-mono text-2xs tabular-nums text-white">
              {breakdown._score}
            </span>
          </div>
        </div>
      )}

      {open && (
        <pre className="max-h-[32rem] overflow-auto rounded-lg border border-hairline bg-canvas p-4 font-mono text-2xs leading-relaxed text-slate-400">
          {JSON.stringify(scan.analysis_detail, null, 2)}
        </pre>
      )}
    </Card>
  );
}

function FeedbackPanel({ scan }: { scan: ScanDetail }) {
  const feedback = useFeedback();
  const [sent, setSent] = useState(false);

  const send = (verdict: string) => {
    feedback.mutate(
      { id: scan.id, verdict },
      { onSuccess: () => setSent(true) },
    );
  };

  return (
    <Card>
      <CardHeader
        icon={<Flag className="h-4 w-4" />}
        title="Was this verdict right?"
        description="Feedback is stored for error analysis. It does not change this verdict and does not retrain any model automatically."
      />
      {sent ? (
        <p className="flex items-center gap-2 text-xs text-verdict-safe">
          <Check className="h-4 w-4" />
          Recorded. Thank you.
        </p>
      ) : (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="secondary" onClick={() => send('correct')} loading={feedback.isPending}>
            Correct
          </Button>
          <Button size="sm" variant="secondary" onClick={() => send('false_positive')} loading={feedback.isPending}>
            Wrongly flagged (false positive)
          </Button>
          <Button size="sm" variant="secondary" onClick={() => send('false_negative')} loading={feedback.isPending}>
            Missed a scam (false negative)
          </Button>
        </div>
      )}
      {feedback.isError && <ApiErrorNotice error={feedback.error} compact />}
    </Card>
  );
}

function ReportActions({ scan }: { scan: ScanDetail }) {
  const navigate = useNavigate();
  const remove = useDeleteScan();
  const [copied, setCopied] = useState(false);
  const [confirming, setConfirming] = useState(false);

  /** A plain-text report, suitable for pasting into a ticket or an email. */
  const buildReport = (): string => {
    const lines = [
      'SCAMX INVESTIGATION REPORT',
      '='.repeat(60),
      `Scan ID:        ${scan.id}`,
      `Performed:      ${formatDateTime(scan.created_at)}`,
      `Input type:     ${scan.scan_type}`,
      `Verdict:        ${scan.verdict}`,
      `Risk score:     ${scan.verdict === 'INSUFFICIENT_EVIDENCE' ? 'n/a' : `${scan.risk_score}/100 (composite, not a probability)`}`,
      `Model:          ${scan.model_name ?? 'none'} ${scan.model_version ?? ''}`.trim(),
      `Confidence:     ${scan.model_confidence === null ? 'n/a' : `${(scan.model_confidence * 100).toFixed(2)}% (classifier probability, separate from risk score)`}`,
      `Risk engine:    v${scan.engine_version}`,
      scan.is_demo ? 'NOTE:           This scan is labelled DEMO DATA.' : '',
      '',
      'SUBMITTED CONTENT (excerpt)',
      '-'.repeat(60),
      scan.input_preview ?? '(no preview stored)',
      '',
    ];

    if (scan.explanation) {
      lines.push('SUMMARY', '-'.repeat(60), scan.explanation.summary, '');
      if (scan.explanation.recommended_actions.length) {
        lines.push('RECOMMENDED ACTIONS', '-'.repeat(60));
        scan.explanation.recommended_actions.forEach((a) => lines.push(`  * ${a}`));
        lines.push('');
      }
      if (scan.explanation.uncertainty.length) {
        lines.push('LIMITATIONS', '-'.repeat(60));
        scan.explanation.uncertainty.forEach((u) => lines.push(`  * ${u}`));
        lines.push('');
      }
    }

    lines.push('EVIDENCE', '-'.repeat(60));
    scan.evidence.forEach((item) => {
      const sign = item.weight > 0 ? `+${item.weight}` : String(item.weight);
      lines.push(`  [${item.severity.toUpperCase()}] ${sign} (${item.kind}, ${item.source})`);
      lines.push(`      ${item.label}`);
      if (item.detail) lines.push(`      ${item.detail}`);
      lines.push('');
    });

    if (scan.indicators.length) {
      lines.push('EXTRACTED INDICATORS', '-'.repeat(60));
      scan.indicators.forEach((i) =>
        lines.push(`  ${i.kind}: ${i.value}  [${i.relationship_type}]`),
      );
      lines.push('');
    }

    lines.push(
      '-'.repeat(60),
      'Generated by SCAMX. URL analysis is passive: no page was fetched, and no',
      'WHOIS, DNS or third-party threat feed was consulted.',
    );

    return lines.filter((line) => line !== undefined).join('\n');
  };

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(buildReport());
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard access can be denied; the download path still works.
    }
  };

  const download = () => {
    const blob = new Blob([buildReport()], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `scamx-investigation-${scan.id.slice(0, 8)}.txt`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button size="sm" variant="secondary" onClick={() => void copy()}>
        {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
        {copied ? 'Copied' : 'Copy report'}
      </Button>
      <Button size="sm" variant="secondary" onClick={download}>
        <Download className="h-3.5 w-3.5" />
        Download
      </Button>
      {confirming ? (
        <span className="flex items-center gap-2">
          <Button
            size="sm"
            variant="danger"
            loading={remove.isPending}
            onClick={() =>
              remove.mutate(scan.id, { onSuccess: () => navigate('/reports') })
            }
          >
            Confirm delete
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setConfirming(false)}>
            Cancel
          </Button>
        </span>
      ) : (
        <Tooltip label="Permanently deletes this scan, its evidence and its indicator links.">
          <Button size="sm" variant="ghost" onClick={() => setConfirming(true)}>
            <Trash2 className="h-3.5 w-3.5" />
            Delete
          </Button>
        </Tooltip>
      )}
    </div>
  );
}

export function InvestigationEmpty() {
  return <EmptyState title="No investigation selected" />;
}
