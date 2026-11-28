/**
 * AI analyst panel.
 *
 * A model's written read of the scan, shown next to - never instead of - the
 * engine's verdict. Three rules:
 *
 * 1. It is labelled as AI-generated, with the provider and model named.
 * 2. It cannot change the verdict or score, and says so. When the model
 *    disagrees, that is shown as a second opinion, not a correction.
 * 3. Its text is model output about attacker-controlled content, so it is
 *    rendered as plain text only.
 */
import { Languages, RotateCcw, Sparkle, TriangleAlert } from 'lucide-react';
import { Badge, Button, Card, Skeleton } from '@/components/ui/Primitives';
import { useAiAnalysis, useConfig } from '@/hooks/useApi';
import { cn } from '@/lib/utils';
import type { AiAnalysis, ScanDetail } from '@/types/api';

const PROVIDER_NAME: Record<string, string> = {
  gemini: 'Gemini',
  anthropic: 'Claude',
  openai: 'OpenAI',
};

const LOCAL_LABEL: Record<string, string> = {
  hi: 'हिन्दी में सारांश',
  kn: 'ಕನ್ನಡದಲ್ಲಿ ಸಾರಾಂಶ',
};

export function AiAnalystPanel({ scan }: { scan: ScanDetail }) {
  const { data: config } = useConfig();
  const cached = scan.explanation?.ai_analysis ?? null;
  const enabled = Boolean(config?.llm_explanations_enabled);
  const { query, regenerate } = useAiAnalysis(scan.id, enabled, cached);

  const providerName = PROVIDER_NAME[config?.ai_provider ?? cached?.provider ?? ''] ?? 'AI';
  const model = cached?.model ?? config?.ai_model ?? null;

  // Not configured and nothing cached: explain how to turn it on, briefly.
  if (!enabled && !cached) {
    if (!config) return null;
    return (
      <Card className="border-dashed bg-transparent shadow-none">
        <div className="flex flex-wrap items-start gap-4">
          <Sparkle className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" strokeWidth={1.6} />
          <div className="min-w-0 flex-1">
            <p className="text-[0.9375rem] font-semibold text-slate-100">AI analyst is off</p>
            <p className="mt-1 text-[0.8125rem] leading-relaxed text-slate-500 text-pretty">
              Add a key to <code className="font-mono text-slate-300">.env</code> (
              <code className="font-mono text-slate-300">LLM_PROVIDER=gemini</code>,{' '}
              <code className="font-mono text-slate-300">LLM_API_KEY=…</code>) and restart the
              backend to get a written analysis of each scan. The verdict above never depends on it.
            </p>
          </div>
        </div>
      </Card>
    );
  }

  const response = regenerate.data ?? query.data;
  const loading = query.isFetching || regenerate.isPending;

  return (
    <Card className="relative overflow-hidden p-0">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-6 py-4">
        <div className="flex items-center gap-2.5">
          <span className="grid h-6 w-6 place-items-center rounded-md bg-slate-50 text-slate-950">
            <Sparkle className="h-3.5 w-3.5" strokeWidth={2} />
          </span>
          <span className="text-[0.9375rem] font-semibold text-slate-50">AI analyst</span>
          <span className="eyebrow ml-1 hidden sm:inline">
            {providerName}
            {model ? ` · ${model}` : ''}
          </span>
        </div>
        <div className="flex items-center gap-2">
          <Badge tone="neutral">Advisory</Badge>
          {response?.available && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => regenerate.mutate()}
              disabled={loading}
              aria-label="Regenerate the AI analysis"
            >
              <RotateCcw className={cn('h-3.5 w-3.5', loading && 'animate-spin')} />
              <span className="hidden sm:inline">Regenerate</span>
            </Button>
          )}
        </div>
      </header>

      <div className="px-6 py-6">
        {loading && !response?.analysis ? (
          <Pending providerName={providerName} />
        ) : query.isError || regenerate.isError ? (
          <Failure
            reason="The request to the SCAMX API failed. Check that the backend is running."
            onRetry={() => regenerate.mutate()}
          />
        ) : response && !response.available ? (
          <Failure reason={response.reason ?? 'The AI analysis is unavailable.'} onRetry={() => regenerate.mutate()} />
        ) : response?.analysis ? (
          <AnalysisBody analysis={response.analysis} verdict={scan.verdict} />
        ) : null}
      </div>

      <footer className="border-t border-hairline bg-surface px-6 py-3 text-xs leading-relaxed text-slate-500">
        Written by {providerName} from SCAMX&apos;s recorded evidence. It cannot look anything up and does
        not change the verdict or the risk score.
      </footer>
    </Card>
  );
}

function AnalysisBody({ analysis, verdict }: { analysis: AiAnalysis; verdict: string }) {
  return (
    <div className="animate-fade-up">
      <h3 className="display text-[1.625rem] leading-snug text-balance">{analysis.headline}</h3>
      <p className="mt-3 max-w-3xl text-[0.9375rem] leading-relaxed text-slate-300 text-pretty">
        {analysis.assessment}
      </p>

      {analysis.tactics.length > 0 && (
        <div className="mt-5 flex flex-wrap items-center gap-2">
          <span className="eyebrow mr-1">Tactics</span>
          {analysis.tactics.map((tactic) => (
            <span
              key={tactic}
              className="rounded-md border border-rule/70 bg-surface px-2 py-1 text-xs text-slate-200"
            >
              {tactic}
            </span>
          ))}
        </div>
      )}

      {!analysis.agrees_with_verdict && analysis.disagreement_note && (
        <div className="mt-6 flex gap-3 rounded-lg border border-verdict-suspicious/30 bg-verdict-suspicious/[0.06] p-4">
          <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-verdict-suspicious" />
          <div>
            <p className="text-sm font-semibold text-slate-100">Second opinion differs from the engine</p>
            <p className="mt-1 text-[0.8125rem] leading-relaxed text-slate-300 text-pretty">
              {analysis.disagreement_note}
            </p>
            <p className="mt-2 text-xs text-slate-500">
              The engine&apos;s verdict ({verdict.replace('_', ' ').toLowerCase()}) stands; this is shown so a
              reviewer can check it.
            </p>
          </div>
        </div>
      )}

      <div className="mt-7 grid gap-x-10 gap-y-6 md:grid-cols-2">
        <Column title="Red flags" items={analysis.red_flags} tone="dangerous" />
        <Column title="Reassuring signs" items={analysis.reassuring_signs} tone="safe" />
      </div>

      {analysis.what_to_do.length > 0 && (
        <div className="mt-7">
          <p className="eyebrow">What to do</p>
          <ol className="mt-3 space-y-2">
            {analysis.what_to_do.map((step, index) => (
              <li key={step} className="flex gap-3 text-[0.875rem] leading-relaxed text-slate-200">
                <span className="mt-px font-mono text-xs text-slate-500">{String(index + 1).padStart(2, '0')}</span>
                {step}
              </li>
            ))}
          </ol>
        </div>
      )}

      {analysis.local_language && analysis.local_language_summary && (
        <div className="mt-7 rounded-lg border border-hairline bg-surface p-4">
          <p className="eyebrow flex items-center gap-1.5">
            <Languages className="h-3 w-3" />
            {LOCAL_LABEL[analysis.local_language] ?? 'Summary'}
          </p>
          <p
            lang={analysis.local_language}
            className="mt-2 text-[0.9375rem] leading-relaxed text-slate-200 text-pretty"
          >
            {analysis.local_language_summary}
          </p>
        </div>
      )}

      {analysis.could_not_check.length > 0 && (
        <div className="mt-7 border-t border-hairline pt-4">
          <p className="eyebrow">What this analysis cannot know</p>
          <ul className="mt-2 space-y-1">
            {analysis.could_not_check.map((item) => (
              <li key={item} className="text-xs leading-relaxed text-slate-500">
                {item}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function Column({ title, items, tone }: { title: string; items: string[]; tone: 'safe' | 'dangerous' }) {
  return (
    <div>
      <p className="eyebrow">{title}</p>
      {items.length === 0 ? (
        <p className="mt-2 text-[0.8125rem] text-slate-600">None noted.</p>
      ) : (
        <ul className="mt-3 space-y-2">
          {items.map((item) => (
            <li key={item} className="flex gap-2.5 text-[0.875rem] leading-relaxed text-slate-200">
              <span
                aria-hidden="true"
                className={cn(
                  'mt-[0.55rem] h-1.5 w-1.5 shrink-0 rounded-full',
                  tone === 'dangerous' ? 'bg-verdict-dangerous' : 'bg-verdict-safe',
                )}
              />
              {item}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Pending({ providerName }: { providerName: string }) {
  return (
    <div role="status" aria-live="polite">
      <p className="text-sm text-slate-400">{providerName} is reading the evidence…</p>
      <div className="mt-4 space-y-3">
        <Skeleton className="h-6 w-3/4" />
        <Skeleton className="h-4 w-full" />
        <Skeleton className="h-4 w-11/12" />
        <Skeleton className="h-4 w-2/3" />
      </div>
    </div>
  );
}

function Failure({ reason, onRetry }: { reason: string; onRetry: () => void }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div className="flex min-w-0 flex-1 gap-3">
        <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-verdict-suspicious" />
        <p className="text-[0.8125rem] leading-relaxed text-slate-300 text-pretty">{reason}</p>
      </div>
      <Button size="sm" variant="secondary" onClick={onRetry}>
        <RotateCcw className="h-3.5 w-3.5" />
        Try again
      </Button>
    </div>
  );
}
