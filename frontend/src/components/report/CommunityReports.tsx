/**
 * Community reporting: submission from an investigation, the report queue, and
 * operator moderation.
 *
 * Trust boundary, mirrored from the backend: a report is an anonymous claim.
 * It only reaches the risk engine once an operator holding the deployment's
 * MODERATION_TOKEN verifies it, and even then as one evidence item capped at
 * 10 points on *future* scans. Every report shows the backend's own
 * status-specific disclaimer so the UI cannot drift from that rule.
 *
 * The moderation token is typed in by the operator, kept in sessionStorage
 * (scoped to this tab, cleared when it closes) and sent only as a request
 * header. It is never part of the bundle, a URL or a query key.
 */
import {
  Check,
  CircleSlash,
  Flag,
  KeyRound,
  LockKeyhole,
  RotateCcw,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { useId, useState, type ReactNode } from 'react';
import { ApiErrorNotice } from '@/components/ui/ApiErrorNotice';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  Input,
  Label,
  LoadingSkeleton,
  Textarea,
} from '@/components/ui/Primitives';
import { UntrustedText } from '@/components/ui/UntrustedText';
import { useConfig, useCreateReport, useModerateReport, useReports } from '@/hooks/useApi';
import { ApiError } from '@/lib/api';
import { formatDateTime, formatRelative, humanise } from '@/lib/utils';
import type {
  CommunityReport,
  ModerationStatus,
  ReportableKind,
  ReportStatus,
} from '@/types/api';

export const REPORTABLE_KINDS: readonly ReportableKind[] = [
  'domain',
  'url',
  'email_address',
  'phone_number',
];

export function isReportable(kind: string): kind is ReportableKind {
  return (REPORTABLE_KINDS as readonly string[]).includes(kind);
}

const STATUS_TONE: Record<ReportStatus, 'neutral' | 'safe' | 'dangerous' | 'unknown'> = {
  pending: 'neutral',
  verified: 'dangerous',
  rejected: 'safe',
  duplicate: 'unknown',
};

const TOKEN_KEY = 'scamx.moderationToken';

function readToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_KEY) ?? '';
  } catch {
    return '';
  }
}

function writeToken(token: string): void {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // Storage unavailable (private mode): the token simply is not remembered.
  }
}

// --------------------------------------------------------------------------
// Submission
// --------------------------------------------------------------------------
export function ReportIndicatorForm({
  kind,
  value,
  suggestedCategory,
  onDone,
}: {
  kind: ReportableKind;
  /** UNTRUSTED: an indicator extracted from submitted content. */
  value: string;
  suggestedCategory?: string | null;
  onDone?: () => void;
}) {
  const config = useConfig();
  const create = useCreateReport();
  const [category, setCategory] = useState(suggestedCategory ?? '');
  const [context, setContext] = useState('');
  const categoryId = useId();
  const contextId = useId();

  const fraudCategories = (config.data?.scam_categories ?? []).filter((c) => c.is_fraud);

  if (create.isSuccess) {
    const report = create.data;
    return (
      <div className="mt-3 space-y-2 rounded-lg border border-hairline bg-canvas/60 p-3" role="status">
        <p className="flex items-center gap-2 text-xs text-slate-200">
          <Check className="h-3.5 w-3.5 text-verdict-safe" />
          {report.report_count > 1
            ? `Added to an existing report (${report.report_count} submissions).`
            : 'Report filed for review.'}
        </p>
        <p className="text-2xs leading-relaxed text-slate-400">{report.disclaimer}</p>
        {onDone && (
          <Button size="sm" variant="ghost" onClick={onDone}>
            Close
          </Button>
        )}
      </div>
    );
  }

  return (
    <form
      className="mt-3 space-y-3 rounded-lg border border-hairline bg-canvas/60 p-3"
      onSubmit={(event) => {
        event.preventDefault();
        create.mutate({
          indicator_kind: kind,
          indicator_value: value,
          category: category || null,
          context: context.trim() || null,
        });
      }}
    >
      <p className="text-2xs leading-relaxed text-slate-400">
        Reports are reviewed by this deployment&apos;s operator. Until one is verified it has no
        effect on any scan. Only the indicator, category and your note are stored - never the
        message it came from.
      </p>
      <div>
        <Label htmlFor={categoryId}>Category (optional)</Label>
        <select
          id={categoryId}
          value={category}
          onChange={(event) => setCategory(event.target.value)}
          className="w-full rounded-lg border border-hairline bg-canvas/70 px-3 py-2 text-xs text-slate-100"
        >
          <option value="">Not sure</option>
          {fraudCategories.map((c) => (
            <option key={c.code} value={c.code}>
              {c.label}
            </option>
          ))}
        </select>
      </div>
      <div>
        <Label htmlFor={contextId} hint={`${context.length}/2000`}>
          Note for the reviewer (optional)
        </Label>
        <Textarea
          id={contextId}
          rows={2}
          maxLength={2000}
          value={context}
          onChange={(event) => setContext(event.target.value)}
          placeholder="e.g. Received by SMS claiming to be my bank. Do not include personal details."
        />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" type="submit" loading={create.isPending}>
          <Flag className="h-3.5 w-3.5" />
          Submit report
        </Button>
        {onDone && (
          <Button size="sm" variant="ghost" type="button" onClick={onDone}>
            Cancel
          </Button>
        )}
      </div>
      {create.isError && <ApiErrorNotice error={create.error} compact />}
    </form>
  );
}

// --------------------------------------------------------------------------
// Queue + moderation
// --------------------------------------------------------------------------
const PAGE_SIZE = 20;
const STATUSES: readonly ReportStatus[] = ['pending', 'verified', 'rejected'];

export function CommunityReportsPanel() {
  const config = useConfig();
  const [status, setStatus] = useState<ReportStatus | ''>('pending');
  const [offset, setOffset] = useState(0);
  const [token, setToken] = useState<string>(readToken);

  const reports = useReports({ limit: PAGE_SIZE, offset, status: status || undefined });
  const moderationEnabled = config.data?.capabilities.moderation ?? false;

  const updateToken = (next: string) => {
    setToken(next);
    writeToken(next);
  };

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader
          icon={<Users className="h-4 w-4" />}
          title="Community reports"
          description="Indicators users flagged from their investigations. A report is a claim, not a finding."
        />
        <div className="grid gap-3 text-xs leading-relaxed text-slate-400 md:grid-cols-3">
          <TrustStep
            icon={<Flag className="h-3.5 w-3.5" />}
            title="Pending"
            body="Filed anonymously. Grouped with identical reports. No effect on any scan."
          />
          <TrustStep
            icon={<ShieldCheck className="h-3.5 w-3.5" />}
            title="Verified by an operator"
            body="New scans naming the indicator get one community evidence item, capped at 10 of 100 points - enough to corroborate, never enough to flag on its own."
          />
          <TrustStep
            icon={<CircleSlash className="h-3.5 w-3.5" />}
            title="Rejected"
            body="Kept for the record so repeat submissions are visible. No effect on any scan."
          />
        </div>
      </Card>

      {moderationEnabled ? (
        <ModerationTokenCard token={token} onChange={updateToken} />
      ) : (
        config.data && (
          <Card className="flex items-start gap-3">
            <LockKeyhole className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
            <p className="text-xs leading-relaxed text-slate-400">
              Moderation is disabled on this deployment, so every report stays pending. To enable
              it, set <code className="font-mono text-slate-300">MODERATION_TOKEN</code> in the
              backend environment and restart. SCAMX has no user accounts, so moderation is off
              unless an operator opts in.
            </p>
          </Card>
        )
      )}

      <Card>
        <div className="mb-4 flex flex-wrap items-center gap-1.5">
          <span className="text-2xs uppercase tracking-wider text-slate-600">Status</span>
          {(['', ...STATUSES] as const).map((value) => (
            <button
              key={value || 'all'}
              onClick={() => {
                setStatus(value);
                setOffset(0);
              }}
              aria-pressed={status === value}
              className={[
                'rounded-md border px-2 py-0.5 text-2xs capitalize transition-colors',
                status === value
                  ? 'border-brand-500/40 bg-brand-500/[0.06] text-brand-300'
                  : 'border-hairline bg-surface text-slate-400 hover:border-slate-600 hover:text-slate-200',
              ].join(' ')}
            >
              {value || 'all'}
            </button>
          ))}
          {reports.data && (
            <span className="ml-auto text-2xs text-slate-500">
              {reports.data.total} report{reports.data.total === 1 ? '' : 's'}
            </span>
          )}
        </div>

        {reports.isError ? (
          <ApiErrorNotice error={reports.error} onRetry={() => void reports.refetch()} />
        ) : reports.isLoading ? (
          <LoadingSkeleton rows={5} />
        ) : !reports.data || reports.data.items.length === 0 ? (
          <EmptyState
            icon={<Flag className="h-5 w-5" />}
            title={status ? `No ${status} reports` : 'No reports yet'}
            description="Reports are filed from the Extracted indicators panel of any investigation."
          />
        ) : (
          <>
            <ul className="space-y-3">
              {reports.data.items.map((report) => (
                <ReportRow
                  key={report.id}
                  report={report}
                  canModerate={moderationEnabled && token.length > 0}
                  token={token}
                />
              ))}
            </ul>
            {reports.data.total > PAGE_SIZE && (
              <div className="mt-4 flex items-center justify-between gap-3">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                >
                  Previous
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={!reports.data.has_more}
                  onClick={() => setOffset(offset + PAGE_SIZE)}
                >
                  Next
                </Button>
              </div>
            )}
          </>
        )}
      </Card>
    </div>
  );
}

function TrustStep({ icon, title, body }: { icon: ReactNode; title: string; body: string }) {
  return (
    <div className="rounded-lg border border-hairline bg-surface p-3">
      <p className="mb-1 flex items-center gap-1.5 text-xs font-medium text-slate-200">
        {icon}
        {title}
      </p>
      <p>{body}</p>
    </div>
  );
}

function ModerationTokenCard({ token, onChange }: { token: string; onChange: (t: string) => void }) {
  const [draft, setDraft] = useState('');
  const inputId = useId();

  return (
    <Card>
      <CardHeader
        icon={<KeyRound className="h-4 w-4" />}
        title="Operator moderation"
        description="Enter this deployment's moderation token to verify or reject reports. It is kept only in this browser tab and sent as a request header."
        action={token ? <Badge tone="brand">token set</Badge> : undefined}
      />
      {token ? (
        <Button size="sm" variant="secondary" onClick={() => onChange('')}>
          Forget token
        </Button>
      ) : (
        <form
          className="flex flex-col gap-2 sm:flex-row sm:items-end"
          onSubmit={(event) => {
            event.preventDefault();
            if (draft.trim()) onChange(draft.trim());
            setDraft('');
          }}
        >
          <div className="flex-1">
            <Label htmlFor={inputId}>Moderation token</Label>
            <Input
              id={inputId}
              type="password"
              autoComplete="off"
              value={draft}
              onChange={(event) => setDraft(event.target.value)}
            />
          </div>
          <Button size="md" type="submit" disabled={!draft.trim()}>
            Use token
          </Button>
        </form>
      )}
    </Card>
  );
}

function ReportRow({
  report,
  canModerate,
  token,
}: {
  report: CommunityReport;
  canModerate: boolean;
  token: string;
}) {
  const moderate = useModerateReport();
  const [note, setNote] = useState('');
  const noteId = useId();
  const authFailed = moderate.error instanceof ApiError && moderate.error.code === 'unauthorized';

  const act = (status: ModerationStatus) =>
    moderate.mutate({ id: report.id, status, token, note });

  return (
    <li className="rounded-lg border border-hairline bg-surface p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <span className="text-2xs uppercase tracking-wider text-slate-500">
            {report.indicator_kind.replace(/_/g, ' ')}
          </span>
          <UntrustedText as="p" mono className="mt-1 break-all text-slate-100">
            {report.indicator_value}
          </UntrustedText>
        </div>
        <div className="flex items-center gap-2">
          {report.report_count > 1 && <Badge tone="neutral">{report.report_count} submissions</Badge>}
          <Badge tone={STATUS_TONE[report.status]}>{report.status}</Badge>
        </div>
      </div>

      <dl className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-2xs text-slate-500">
        <div>
          <dt className="inline">Filed </dt>
          <dd className="inline" title={formatDateTime(report.created_at)}>
            {formatRelative(report.created_at)}
          </dd>
        </div>
        {report.category && (
          <div>
            <dt className="inline">Category </dt>
            <dd className="inline text-slate-300">{humanise(report.category)}</dd>
          </div>
        )}
        {report.moderated_at && (
          <div>
            <dt className="inline">Moderated </dt>
            <dd className="inline" title={formatDateTime(report.moderated_at)}>
              {formatRelative(report.moderated_at)}
            </dd>
          </div>
        )}
      </dl>

      {report.context && (
        <div className="mt-2">
          <p className="text-2xs text-slate-600">Reporter&apos;s note (unverified)</p>
          <UntrustedText as="p" clamp={3} className="text-xs text-slate-300">
            {report.context}
          </UntrustedText>
        </div>
      )}
      {report.moderation_note && (
        <p className="mt-2 text-xs text-slate-400">
          <span className="text-slate-600">Operator note: </span>
          <UntrustedText>{report.moderation_note}</UntrustedText>
        </p>
      )}

      <p className="mt-2 text-2xs leading-relaxed text-slate-500">{report.disclaimer}</p>

      {canModerate && report.status !== 'duplicate' && (
        <div className="mt-3 space-y-2 border-t border-hairline pt-3">
          <Label htmlFor={noteId}>Operator note (optional)</Label>
          <Input
            id={noteId}
            value={note}
            maxLength={1000}
            onChange={(event) => setNote(event.target.value)}
            placeholder="Why you verified or rejected this"
          />
          <div className="flex flex-wrap gap-2">
            {report.status !== 'verified' && (
              <Button size="sm" variant="danger" onClick={() => act('verified')} loading={moderate.isPending}>
                <ShieldCheck className="h-3.5 w-3.5" />
                Verify
              </Button>
            )}
            {report.status !== 'rejected' && (
              <Button size="sm" variant="secondary" onClick={() => act('rejected')} loading={moderate.isPending}>
                <CircleSlash className="h-3.5 w-3.5" />
                Reject
              </Button>
            )}
            {report.status !== 'pending' && (
              <Button size="sm" variant="ghost" onClick={() => act('pending')} loading={moderate.isPending}>
                <RotateCcw className="h-3.5 w-3.5" />
                Return to pending
              </Button>
            )}
          </div>
          {authFailed ? (
            <p className="text-xs text-verdict-dangerous" role="alert">
              The moderation token was refused. Forget it and enter the current one.
            </p>
          ) : (
            moderate.isError && <ApiErrorNotice error={moderate.error} compact />
          )}
        </div>
      )}
    </li>
  );
}
