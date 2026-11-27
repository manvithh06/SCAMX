/**
 * Scan history table.
 *
 * `input_preview` is attacker-controlled, so it goes through `UntrustedText`
 * and is clamped to one line. The table is a real `<table>` so screen readers
 * and keyboard users get row/column semantics for free.
 */
import { ChevronRight, Globe, ImageIcon, Link2, Mail, MessageSquare } from 'lucide-react';
import { Link } from 'react-router-dom';
import { VerdictBadge } from '@/components/report/Verdict';
import { Badge, EmptyState, Tooltip } from '@/components/ui/Primitives';
import { UntrustedText } from '@/components/ui/UntrustedText';
import { formatRelative } from '@/lib/utils';
import { FileSearch } from 'lucide-react';
import type { ScanSummary, ScanType } from '@/types/api';

const TYPE_ICON: Record<ScanType, typeof Link2> = {
  url: Link2,
  sms: MessageSquare,
  email: Mail,
  screenshot: ImageIcon,
  website: Globe,
};

export function ScanHistoryTable({
  scans,
  compact = false,
}: {
  scans: ScanSummary[];
  compact?: boolean;
}) {
  if (scans.length === 0) {
    return (
      <EmptyState
        icon={<FileSearch className="h-5 w-5" />}
        title="No scans match"
        description="Adjust the filters, or run a new scan."
      />
    );
  }

  return (
    <div className="-mx-5 overflow-x-auto px-5">
      <table className="w-full min-w-[640px] border-collapse">
        <thead>
          <tr className="border-b border-hairline text-left">
            <th scope="col" className="pb-2 pr-3 text-2xs font-medium uppercase tracking-wider text-slate-500">
              Type
            </th>
            <th scope="col" className="pb-2 pr-3 text-2xs font-medium uppercase tracking-wider text-slate-500">
              Submitted content
            </th>
            <th scope="col" className="pb-2 pr-3 text-2xs font-medium uppercase tracking-wider text-slate-500">
              Verdict
            </th>
            <th scope="col" className="pb-2 pr-3 text-right text-2xs font-medium uppercase tracking-wider text-slate-500">
              <Tooltip label="0-100 composite from the documented evidence weighting. Not a probability.">
                <span className="cursor-help border-b border-dotted border-slate-700">Risk</span>
              </Tooltip>
            </th>
            {!compact && (
              <th scope="col" className="pb-2 pr-3 text-right text-2xs font-medium uppercase tracking-wider text-slate-500">
                <Tooltip label="The classifier's own probability. A separate quantity from the risk score.">
                  <span className="cursor-help border-b border-dotted border-slate-700">Confidence</span>
                </Tooltip>
              </th>
            )}
            <th scope="col" className="pb-2 pr-3 text-right text-2xs font-medium uppercase tracking-wider text-slate-500">
              When
            </th>
            <th scope="col" className="pb-2" />
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => {
            const Icon = TYPE_ICON[scan.scan_type];
            return (
              <tr
                key={scan.id}
                className="group border-b border-hairline/50 transition-colors last:border-0 hover:bg-white/[0.02]"
              >
                <td className="py-3 pr-3 align-middle">
                  <span className="inline-flex items-center gap-2">
                    <Icon className="h-3.5 w-3.5 shrink-0 text-slate-500" strokeWidth={1.8} />
                    <span className="text-2xs uppercase tracking-wide text-slate-400">
                      {scan.scan_type}
                    </span>
                  </span>
                </td>

                <td className="max-w-[22rem] py-3 pr-3 align-middle">
                  <UntrustedText mono clamp={1} className="text-slate-300">
                    {scan.input_preview ?? '(no preview stored)'}
                  </UntrustedText>
                  <span className="mt-1 flex flex-wrap items-center gap-1.5">
                    {scan.is_demo && <Badge tone="brand">Demo</Badge>}
                    {scan.heuristic_only && <Badge tone="neutral">Heuristic</Badge>}
                    {scan.scam_category && (
                      <span className="text-2xs text-slate-500">
                        {scan.scam_category.replace(/_/g, ' ')}
                      </span>
                    )}
                  </span>
                </td>

                <td className="py-3 pr-3 align-middle">
                  <VerdictBadge verdict={scan.verdict} />
                </td>

                <td className="py-3 pr-3 text-right align-middle font-mono text-xs tabular-nums text-slate-300">
                  {scan.verdict === 'INSUFFICIENT_EVIDENCE' ? (
                    <span className="text-slate-600">n/a</span>
                  ) : (
                    scan.risk_score
                  )}
                </td>

                {!compact && (
                  <td className="py-3 pr-3 text-right align-middle font-mono text-xs tabular-nums text-slate-400">
                    {scan.model_confidence === null ? (
                      <span className="text-slate-600">n/a</span>
                    ) : (
                      `${(scan.model_confidence * 100).toFixed(1)}%`
                    )}
                  </td>
                )}

                <td className="py-3 pr-3 text-right align-middle text-2xs text-slate-500">
                  <time dateTime={scan.created_at} title={new Date(scan.created_at).toLocaleString()}>
                    {formatRelative(scan.created_at)}
                  </time>
                </td>

                <td className="py-3 align-middle text-right">
                  <Link
                    to={`/investigations/${scan.id}`}
                    className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-2xs text-slate-400 transition-colors hover:bg-white/5 hover:text-brand-300"
                    aria-label={`Open investigation for this ${scan.scan_type} scan`}
                  >
                    Open
                    <ChevronRight className="h-3 w-3" />
                  </Link>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
