/**
 * Reports: scan history (filters, search, export) and the community report
 * queue with operator moderation.
 *
 * Export builds the file client-side from data already fetched, so no extra
 * endpoint is needed and nothing leaves the browser.
 */
import { Download, Filter, History, Search, Users, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { CommunityReportsPanel } from '@/components/report/CommunityReports';
import { ScanHistoryTable } from '@/components/report/ScanHistoryTable';
import { ApiErrorNotice } from '@/components/ui/ApiErrorNotice';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Input,
  LoadingSkeleton,
} from '@/components/ui/Primitives';
import { useScans } from '@/hooks/useApi';
import type { ScanSummary } from '@/types/api';

const PAGE_SIZE = 25;

const VERDICTS = ['DANGEROUS', 'SUSPICIOUS', 'SAFE', 'INSUFFICIENT_EVIDENCE'] as const;
const TYPES = ['url', 'sms', 'email', 'screenshot', 'website'] as const;

const TABS = [
  { id: 'scans', label: 'Scan history', icon: History },
  { id: 'community', label: 'Community reports', icon: Users },
] as const;
type TabId = (typeof TABS)[number]['id'];

export function ReportsPage() {
  const [params, setParams] = useSearchParams();
  const tab: TabId = params.get('tab') === 'community' ? 'community' : 'scans';

  return (
    <div className="space-y-5">
      <div role="tablist" aria-label="Report views" className="flex gap-1 border-b border-hairline">
        {TABS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            role="tab"
            id={`tab-${id}`}
            aria-selected={tab === id}
            aria-controls={`panel-${id}`}
            onClick={() => setParams(id === 'scans' ? {} : { tab: id }, { replace: true })}
            className={[
              '-mb-px inline-flex items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors',
              tab === id
                ? 'border-brand-400 text-slate-100'
                : 'border-transparent text-slate-400 hover:text-slate-200',
            ].join(' ')}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
        {tab === 'community' ? <CommunityReportsPanel /> : <ScanHistoryView />}
      </div>
    </div>
  );
}

function ScanHistoryView() {
  const [search, setSearch] = useState('');
  const [verdict, setVerdict] = useState<string>('');
  const [scanType, setScanType] = useState<string>('');
  const [includeDemo, setIncludeDemo] = useState(true);
  const [offset, setOffset] = useState(0);

  const params = useMemo(
    () => ({
      limit: PAGE_SIZE,
      offset,
      search: search.trim() || undefined,
      verdict: verdict || undefined,
      scan_type: scanType || undefined,
      include_demo: includeDemo,
    }),
    [offset, search, verdict, scanType, includeDemo],
  );

  const { data, isLoading, isError, error, refetch } = useScans(params);

  const activeFilters = [verdict, scanType, search.trim(), includeDemo ? '' : 'no-demo'].filter(
    Boolean,
  ).length;

  const resetFilters = () => {
    setSearch('');
    setVerdict('');
    setScanType('');
    setIncludeDemo(true);
    setOffset(0);
  };

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader
          icon={<Filter className="h-4 w-4" />}
          title="Scan history"
          description="Filter and search every scan this deployment has performed."
          action={
            <ExportButton scans={data?.items ?? []} disabled={!data || data.items.length === 0} />
          }
        />

        <div className="flex flex-col gap-3">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <Input
              value={search}
              onChange={(event) => {
                setSearch(event.target.value);
                setOffset(0);
              }}
              placeholder="Search submitted content..."
              className="pl-9"
              aria-label="Search scans"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <FilterGroup
              label="Verdict"
              options={VERDICTS.map((v) => ({ value: v, label: v.replace(/_/g, ' ').toLowerCase() }))}
              value={verdict}
              onChange={(value) => {
                setVerdict(value);
                setOffset(0);
              }}
            />
            <FilterGroup
              label="Type"
              options={TYPES.map((t) => ({ value: t, label: t }))}
              value={scanType}
              onChange={(value) => {
                setScanType(value);
                setOffset(0);
              }}
            />
            <label className="ml-auto flex cursor-pointer items-center gap-2 text-2xs text-slate-400">
              <input
                type="checkbox"
                checked={includeDemo}
                onChange={(event) => {
                  setIncludeDemo(event.target.checked);
                  setOffset(0);
                }}
                className="h-3.5 w-3.5 rounded border-hairline bg-canvas accent-brand-500"
              />
              Include demo scans
            </label>
            {activeFilters > 0 && (
              <Button size="sm" variant="ghost" onClick={resetFilters}>
                <X className="h-3.5 w-3.5" />
                Clear
              </Button>
            )}
          </div>
        </div>
      </Card>

      <Card>
        {isError ? (
          <ApiErrorNotice error={error} onRetry={() => void refetch()} />
        ) : isLoading ? (
          <LoadingSkeleton rows={8} />
        ) : (
          <>
            <div className="mb-4 flex items-center justify-between gap-3">
              <p className="text-xs text-slate-400">
                {data?.total ?? 0} scan{(data?.total ?? 0) === 1 ? '' : 's'} match
                {activeFilters > 0 && <span className="text-slate-600"> (filtered)</span>}
              </p>
              {data && data.total > PAGE_SIZE && (
                <p className="font-mono text-2xs text-slate-500">
                  {offset + 1}-{Math.min(offset + PAGE_SIZE, data.total)} of {data.total}
                </p>
              )}
            </div>

            <ScanHistoryTable scans={data?.items ?? []} />

            {data && data.total > PAGE_SIZE && (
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
                  disabled={!data.has_more}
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

function FilterGroup({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: Array<{ value: string; label: string }>;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <span className="text-2xs uppercase tracking-wider text-slate-600">{label}</span>
      {options.map((option) => (
        <button
          key={option.value}
          onClick={() => onChange(value === option.value ? '' : option.value)}
          aria-pressed={value === option.value}
          className={[
            'rounded-md border px-2 py-0.5 text-2xs capitalize transition-colors',
            value === option.value
              ? 'border-brand-500/40 bg-brand-500/[0.06] text-brand-300'
              : 'border-hairline bg-surface text-slate-400 hover:border-slate-600 hover:text-slate-200',
          ].join(' ')}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

/**
 * Builds a CSV from the rows already loaded.
 *
 * Values are quoted and internal quotes doubled. A leading `=`, `+`, `-` or `@`
 * is prefixed with an apostrophe so a spreadsheet does not evaluate submitted
 * content as a formula - CSV injection is a real risk when the data came from
 * an attacker.
 */
function ExportButton({ scans, disabled }: { scans: ScanSummary[]; disabled: boolean }) {
  const download = () => {
    const header = [
      'id',
      'created_at',
      'scan_type',
      'verdict',
      'risk_score',
      'model_confidence',
      'heuristic_only',
      'scam_category',
      'is_demo',
      'duration_ms',
      'input_preview',
    ];

    const escape = (value: unknown): string => {
      let text = value === null || value === undefined ? '' : String(value);
      if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
      return `"${text.replace(/"/g, '""')}"`;
    };

    const rows = scans.map((scan) =>
      [
        scan.id,
        scan.created_at,
        scan.scan_type,
        scan.verdict,
        scan.risk_score,
        scan.model_confidence ?? '',
        scan.heuristic_only,
        scan.scam_category ?? '',
        scan.is_demo,
        scan.duration_ms,
        scan.input_preview ?? '',
      ]
        .map(escape)
        .join(','),
    );

    const csv = [header.join(','), ...rows].join('\r\n');
    const blob = new Blob([`﻿${csv}`], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `scamx-scans-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Button size="sm" variant="secondary" onClick={download} disabled={disabled}>
      <Download className="h-3.5 w-3.5" />
      Export CSV
      {scans.length > 0 && <Badge tone="neutral">{scans.length}</Badge>}
    </Button>
  );
}
