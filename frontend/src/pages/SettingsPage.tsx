/**
 * Settings: capability status, measured model metrics, privacy posture.
 *
 * This page is where SCAMX is held to account. It shows what is actually
 * configured, what each model really scores on held-out data, and what the
 * models cannot do. Nothing here is aspirational - if a metric is absent, it
 * says "not trained" rather than showing a placeholder.
 */
import {
  AlertTriangle,
  Brain,
  CheckCircle2,
  Database,
  Eye,
  Info,
  Lock,
  ScanText,
  Server,
  FileText,
  XCircle,
} from 'lucide-react';
import { FeatureImportance } from '@/components/charts/AnalyticsCharts';
import { DetailRow } from '@/components/report/EvidenceCard';
import { ApiErrorNotice } from '@/components/ui/ApiErrorNotice';
import {
  Badge,
  Card,
  CardHeader,
  Divider,
  LoadingSkeleton,
  Tooltip,
} from '@/components/ui/Primitives';
import { useConfig, useHealth, useModelHistory, useModels } from '@/hooks/useApi';
import { formatDateTime, percent } from '@/lib/utils';
import type { ModelStatus } from '@/types/api';

export function SettingsPage() {
  const config = useConfig();
  const models = useModels();
  const health = useHealth();

  if (config.isError) {
    return <ApiErrorNotice error={config.error} onRetry={() => void config.refetch()} />;
  }

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader
          icon={<Server className="h-4 w-4" />}
          title="Capabilities"
          description="What this deployment can actually do right now. A disabled capability degrades a feature; it never breaks the app."
        />
        {config.isLoading ? (
          <LoadingSkeleton rows={4} />
        ) : (
          <div className="grid gap-3 sm:grid-cols-2">
            <CapabilityRow
              icon={<Brain className="h-4 w-4" />}
              label="URL phishing model"
              enabled={config.data?.capabilities.url_model ?? false}
              whenOff="Falls back to transparent URL heuristics, labelled heuristic-only."
            />
            <CapabilityRow
              icon={<Brain className="h-4 w-4" />}
              label="Text scam model"
              enabled={config.data?.capabilities.text_model ?? false}
              whenOff="Falls back to the rule engine alone, labelled heuristic-only."
            />
            <CapabilityRow
              icon={<ScanText className="h-4 w-4" />}
              label="Screenshot OCR"
              enabled={config.data?.capabilities.ocr ?? false}
              whenOff={
                config.data?.ocr_unavailable_reason ??
                'Screenshot scanning reports OCR as unavailable; paste the text instead.'
              }
            />
            <CapabilityRow
              icon={<FileText className="h-4 w-4" />}
              label="LLM-written explanations"
              enabled={config.data?.capabilities.llm_explanations ?? false}
              whenOff="Explanations are generated deterministically from the evidence. This is the default and is fully featured - not a degraded mode."
            />
          </div>
        )}

        {health.data && (
          <>
            <Divider className="my-5" />
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Health checks
            </h4>
            <dl>
              {Object.entries(health.data.checks).map(([key, value]) => (
                <DetailRow key={key} label={key.replace(/_/g, ' ')} value={value} />
              ))}
            </dl>
          </>
        )}
      </Card>

      <Card>
        <CardHeader
          icon={<Lock className="h-4 w-4" />}
          title="Privacy"
          description="How this deployment handles what you submit."
        />
        {config.data && (
          <>
            <p className="mb-4 text-xs leading-relaxed text-slate-300 text-pretty">
              {config.data.privacy.notice}
            </p>
            <dl>
              <DetailRow
                label="Stores raw message bodies"
                value={config.data.privacy.stores_raw_content}
              />
              <DetailRow
                label="Stores uploaded screenshots"
                value={config.data.privacy.stores_screenshots}
              />
              <DetailRow
                label="Retention window"
                value={
                  config.data.privacy.retention_days === 0
                    ? 'indefinite'
                    : `${config.data.privacy.retention_days} days`
                }
              />
              {config.data.privacy.retention_days > 0 && (
                <DetailRow
                  label="Automatic purge"
                  value={
                    config.data.privacy.retention_sweep_interval_hours > 0
                      ? `every ${config.data.privacy.retention_sweep_interval_hours}h`
                      : 'off - run scripts/purge_expired.py on a schedule'
                  }
                />
              )}
              <DetailRow
                label="URL analysis is passive only"
                value={config.data.privacy.passive_url_analysis_only}
              />
              <DetailRow
                label="Sends content to a third party"
                value={config.data.llm_explanations_enabled ? 'yes - LLM provider configured' : 'no'}
              />
            </dl>
            {config.data.llm_explanations_enabled && (
              <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-verdict-suspicious/25 bg-verdict-suspicious/5 p-3">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-verdict-suspicious" />
                <p className="text-2xs leading-relaxed text-slate-300">
                  An external LLM provider is configured, so evidence summaries and a short excerpt
                  of scanned content are sent to it when generating explanations. Unset{' '}
                  <code className="font-mono">LLM_API_KEY</code> to keep every scan fully local.
                </p>
              </div>
            )}
            <p className="mt-4 text-2xs leading-relaxed text-slate-500">
              Individual scans can be deleted from their investigation page, which removes the scan,
              its evidence and its indicator links, and recounts any indicator other scans share.
            </p>
          </>
        )}
      </Card>

      <Card>
        <CardHeader
          icon={<Brain className="h-4 w-4" />}
          title="Trained models"
          description="Every figure below was measured on held-out test data by the training scripts. None is estimated."
        />
        {models.isError ? (
          <ApiErrorNotice error={models.error} onRetry={() => void models.refetch()} />
        ) : models.isLoading ? (
          <LoadingSkeleton rows={8} />
        ) : (
          <div className="space-y-5">
            {models.data?.models.map((model) => <ModelCard key={model.kind} model={model} />)}
            {models.data && (
              <div className="flex items-start gap-2.5 rounded-lg border border-hairline bg-canvas/60 p-3">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
                <p className="text-2xs leading-relaxed text-slate-400">{models.data.note}</p>
              </div>
            )}
            <ModelHistoryTable />
          </div>
        )}
      </Card>

      {config.data && (
        <Card>
          <CardHeader
            icon={<Database className="h-4 w-4" />}
            title="Risk bands and detection coverage"
            description="How the composite score maps to a verdict, and which patterns are recognised."
          />
          <div className="grid gap-5 md:grid-cols-2">
            <div>
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Score bands
              </h4>
              <dl>
                {Object.entries(config.data.risk_bands).map(([band, range]) => (
                  <DetailRow key={band} label={band.replace(/_/g, ' ')} value={range} mono />
                ))}
              </dl>
              <p className="mt-3 text-2xs leading-relaxed text-slate-500">
                A DANGEROUS verdict additionally requires corroboration from at least two
                independent evidence sources. Contradictory evidence caps the verdict at SUSPICIOUS
                from either direction. Risk engine v{config.data.engine_version}.
              </p>
            </div>

            <div>
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Recognised patterns ({config.data.scam_categories.length})
              </h4>
              <ul className="flex flex-wrap gap-1.5">
                {config.data.scam_categories.map((category) => (
                  <li key={category.code}>
                    <Tooltip label={category.description}>
                      <Badge tone={category.is_fraud ? 'neutral' : 'brand'}>{category.label}</Badge>
                    </Tooltip>
                  </li>
                ))}
              </ul>
              <p className="mt-3 text-2xs leading-relaxed text-slate-500">
                Patterns in teal are nuisance categories, not fraud. SCAMX separates unsolicited
                marketing from an attempt to defraud you, and does not escalate the former.
              </p>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}

function CapabilityRow({
  icon,
  label,
  enabled,
  whenOff,
}: {
  icon: React.ReactNode;
  label: string;
  enabled: boolean;
  whenOff: string;
}) {
  return (
    <div className="rounded-lg border border-hairline bg-surface p-3.5">
      <div className="flex items-center gap-2.5">
        <span className={enabled ? 'text-brand-400' : 'text-slate-600'}>{icon}</span>
        <span className="flex-1 text-sm text-slate-200">{label}</span>
        {enabled ? (
          <CheckCircle2 className="h-4 w-4 text-verdict-safe" />
        ) : (
          <XCircle className="h-4 w-4 text-slate-600" />
        )}
      </div>
      {!enabled && <p className="mt-2 text-2xs leading-relaxed text-slate-500">{whenOff}</p>}
    </div>
  );
}

function ModelCard({ model }: { model: ModelStatus }) {
  if (!model.available) {
    return (
      <div className="rounded-lg border border-hairline bg-surface p-4">
        <div className="flex items-center gap-2">
          <XCircle className="h-4 w-4 text-slate-600" />
          <h4 className="text-sm font-medium text-slate-200">
            {model.kind.replace(/_/g, ' ')} &mdash; not trained
          </h4>
        </div>
        <p className="mt-2 text-2xs leading-relaxed text-slate-400">{model.unavailable_reason}</p>
        <p className="mt-2 text-2xs leading-relaxed text-slate-600">
          No metrics are shown because none have been measured. SCAMX does not display a placeholder
          accuracy figure.
        </p>
      </div>
    );
  }

  const metrics = model.metrics;

  return (
    <div className="rounded-lg border border-hairline bg-surface p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h4 className="text-sm font-medium text-slate-100">
            {model.name} <span className="font-mono text-2xs text-slate-500">v{model.version}</span>
          </h4>
          <p className="mt-0.5 text-2xs text-slate-500">{model.algorithm}</p>
        </div>
        <Badge tone="brand">{model.kind.replace(/_/g, ' ')}</Badge>
      </div>

      {model.predicts && (
        <div className="mt-3 rounded-lg border border-brand-500/20 bg-brand-500/[0.035] p-3">
          <p className="flex items-center gap-1.5 text-2xs font-semibold uppercase tracking-wider text-brand-300">
            <Eye className="h-3.5 w-3.5" />
            What it actually predicts
          </p>
          <p className="mt-1 text-xs leading-relaxed text-slate-300">{model.predicts}</p>
        </div>
      )}

      {metrics && (
        <>
          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Metric
              label="Precision"
              value={percent(metrics.precision)}
              tip="Of the items it flagged, the share that really were positive."
            />
            <Metric
              label="Recall"
              value={percent(metrics.recall)}
              tip="Of the real positives, the share it caught."
            />
            <Metric label="F1" value={percent(metrics.f1)} tip="Harmonic mean of precision and recall." />
            <Metric
              label="False positives"
              value={percent(metrics.false_positive_rate)}
              tip="Share of safe items wrongly flagged. The number users feel most."
            />
          </div>

          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <dl>
              <DetailRow label="Test rows" value={model.test_rows?.toLocaleString()} />
              <DetailRow label="Training rows" value={model.training_rows?.toLocaleString()} />
              <DetailRow
                label="Decision threshold"
                value={model.decision_threshold?.toFixed(4)}
                mono
              />
              {metrics.roc_auc !== undefined && (
                <DetailRow label="ROC-AUC" value={metrics.roc_auc.toFixed(4)} mono />
              )}
              <DetailRow label="Trained at" value={model.trained_at?.slice(0, 19).replace('T', ' ')} />
            </dl>

            <div>
              <h5 className="mb-2 text-2xs font-semibold uppercase tracking-wider text-slate-400">
                Confusion matrix (held-out test set)
              </h5>
              <div className="grid grid-cols-2 gap-1.5 text-center">
                <MatrixCell label="True negative" value={metrics.confusion_matrix.true_negative} good />
                <MatrixCell label="False positive" value={metrics.confusion_matrix.false_positive} />
                <MatrixCell label="False negative" value={metrics.confusion_matrix.false_negative} />
                <MatrixCell label="True positive" value={metrics.confusion_matrix.true_positive} good />
              </div>
            </div>
          </div>

          {model.split_strategy && (
            <p className="mt-3 text-2xs leading-relaxed text-slate-500">
              <span className="text-slate-400">Split strategy:</span> {model.split_strategy}
            </p>
          )}
          {model.dataset_description && (
            <p className="mt-2 text-2xs leading-relaxed text-slate-500">
              <span className="text-slate-400">Training data:</span> {model.dataset_description}
            </p>
          )}
        </>
      )}

      {model.feature_importance && model.feature_importance.length > 0 && (
        <div className="mt-4">
          <h5 className="mb-2 text-2xs font-semibold uppercase tracking-wider text-slate-400">
            Most relied-upon features
          </h5>
          <FeatureImportance features={model.feature_importance.slice(0, 8)} />
        </div>
      )}

      {model.top_terms && (
        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <TermList title="Most spam-indicative terms" terms={model.top_terms.spam.slice(0, 10)} />
          <TermList title="Most legitimate-indicative terms" terms={model.top_terms.ham.slice(0, 10)} />
        </div>
      )}

      {model.limitations.length > 0 && (
        <div className="mt-4 rounded-lg border border-verdict-suspicious/20 bg-verdict-suspicious/[0.04] p-3">
          <h5 className="flex items-center gap-1.5 text-2xs font-semibold uppercase tracking-wider text-verdict-suspicious">
            <AlertTriangle className="h-3.5 w-3.5" />
            Known limitations
          </h5>
          <ul className="mt-2 space-y-1.5">
            {model.limitations.map((limitation) => (
              <li key={limitation} className="text-2xs leading-relaxed text-slate-400">
                {limitation}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

/** Every recorded version from `model_versions`, so a retrain never erases history. */
function ModelHistoryTable() {
  const history = useModelHistory();
  if (history.isError) return <ApiErrorNotice error={history.error} compact />;
  if (history.isLoading) return <LoadingSkeleton rows={3} />;
  const versions = history.data?.versions ?? [];
  if (versions.length === 0) return null;

  const fmt = (value: unknown) => (typeof value === 'number' ? percent(value) : '-');

  return (
    <div>
      <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
        Version history
      </h4>
      <div className="overflow-x-auto rounded-lg border border-hairline">
        <table className="w-full text-left text-2xs">
          <caption className="sr-only">Recorded model versions and their test-split metrics</caption>
          <thead className="bg-surface text-slate-500">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">Model</th>
              <th scope="col" className="px-3 py-2 font-medium">Version</th>
              <th scope="col" className="px-3 py-2 font-medium">Trained</th>
              <th scope="col" className="px-3 py-2 text-right font-medium">Precision</th>
              <th scope="col" className="px-3 py-2 text-right font-medium">Recall</th>
              <th scope="col" className="px-3 py-2 text-right font-medium">Test rows</th>
              <th scope="col" className="px-3 py-2 font-medium">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-hairline">
            {versions.map((v) => (
              <tr key={`${v.kind}-${v.version}`} className="text-slate-300">
                <td className="px-3 py-2 font-mono">{v.name}</td>
                <td className="px-3 py-2 font-mono">{v.version}</td>
                <td className="px-3 py-2">{formatDateTime(v.trained_at)}</td>
                <td className="px-3 py-2 text-right font-mono">{fmt(v.metrics?.precision)}</td>
                <td className="px-3 py-2 text-right font-mono">{fmt(v.metrics?.recall)}</td>
                <td className="px-3 py-2 text-right font-mono">
                  {v.test_rows?.toLocaleString() ?? '-'}
                </td>
                <td className="px-3 py-2">
                  {v.is_active ? (
                    <Badge tone="safe">serving</Badge>
                  ) : v.artifact_present ? (
                    <Badge tone="neutral">available</Badge>
                  ) : (
                    <Badge tone="unknown">file removed</Badge>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-2xs leading-relaxed text-slate-500">{history.data?.note}</p>
    </div>
  );
}

function Metric({ label, value, tip }: { label: string; value: string; tip: string }) {
  return (
    <div className="rounded-lg border border-hairline bg-canvas/60 p-2.5">
      <Tooltip label={tip}>
        <span className="cursor-help border-b border-dotted border-slate-700 text-2xs uppercase tracking-wider text-slate-500">
          {label}
        </span>
      </Tooltip>
      <p className="mt-1 font-mono text-sm tabular-nums text-slate-100">{value}</p>
    </div>
  );
}

function MatrixCell({
  label,
  value,
  good = false,
}: {
  label: string;
  value: number;
  good?: boolean;
}) {
  return (
    <div
      className={[
        'rounded-lg border p-2',
        good
          ? 'border-verdict-safe/25 bg-verdict-safe/[0.06]'
          : 'border-verdict-dangerous/25 bg-verdict-dangerous/[0.06]',
      ].join(' ')}
    >
      <p className="font-mono text-sm tabular-nums text-slate-100">{value.toLocaleString()}</p>
      <p className="text-[9px] uppercase tracking-wider text-slate-500">{label}</p>
    </div>
  );
}

function TermList({
  title,
  terms,
}: {
  title: string;
  terms: Array<{ term: string; weight: number }>;
}) {
  return (
    <div>
      <h5 className="mb-2 text-2xs font-semibold uppercase tracking-wider text-slate-400">
        {title}
      </h5>
      <ul className="flex flex-wrap gap-1">
        {terms.map((item) => (
          <li
            key={item.term}
            className="rounded border border-hairline bg-canvas px-1.5 py-0.5 font-mono text-2xs text-slate-400"
          >
            {item.term}
          </li>
        ))}
      </ul>
    </div>
  );
}
