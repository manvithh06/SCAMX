/**
 * InvestigationTimeline: the chronological record around one scan.
 *
 * Every entry is a stored row from this deployment - an earlier or later scan
 * sharing an indicator, a community report and its moderation, this scan, and
 * feedback on it. "First seen" means first seen *here*; the component says so,
 * because an empty history is easy to misread as "brand new on the internet".
 *
 * Indicator values are attacker-controlled and go through UntrustedText; the
 * backend never interpolates them into titles.
 */
import {
  CircleDot,
  Flag,
  History,
  MessageSquareText,
  Repeat2,
  ScanSearch,
  ShieldCheck,
} from 'lucide-react';
import type { ComponentType } from 'react';
import { Link } from 'react-router-dom';
import { VerdictBadge } from '@/components/report/Verdict';
import { ApiErrorNotice } from '@/components/ui/ApiErrorNotice';
import { Badge, Card, CardHeader, LoadingSkeleton } from '@/components/ui/Primitives';
import { UntrustedText } from '@/components/ui/UntrustedText';
import { useScanTimeline } from '@/hooks/useApi';
import { cn, formatDateTime, formatRelative } from '@/lib/utils';
import type { TimelineEvent, TimelineEventType } from '@/types/api';

const ICONS: Record<TimelineEventType, ComponentType<{ className?: string }>> = {
  indicator_seen_before: History,
  report_filed: Flag,
  report_moderated: ShieldCheck,
  scan_analysed: ScanSearch,
  feedback: MessageSquareText,
  indicator_seen_after: Repeat2,
};

export function InvestigationTimeline({ scanId }: { scanId: string }) {
  const timeline = useScanTimeline(scanId);

  return (
    <Card>
      <CardHeader
        icon={<CircleDot className="h-4 w-4" />}
        title="Investigation timeline"
        description="What this deployment's records show, in order: earlier and later scans sharing an indicator with this one, community reports on those indicators, and feedback."
      />
      {timeline.isError ? (
        <ApiErrorNotice error={timeline.error} onRetry={() => void timeline.refetch()} />
      ) : timeline.isLoading || !timeline.data ? (
        <LoadingSkeleton rows={4} />
      ) : (
        <>
          <ol className="relative space-y-0" aria-label="Timeline events, oldest first">
            {timeline.data.events.map((event, index) => (
              <TimelineItem
                key={`${event.type}-${event.at}-${index}`}
                event={event}
                last={index === timeline.data.events.length - 1}
              />
            ))}
          </ol>
          {timeline.data.events.length === 1 && (
            <p className="mt-2 rounded-lg border border-hairline bg-surface p-3 text-xs leading-relaxed text-slate-400">
              No other scan or community report in this deployment shares an indicator with this
              one. That says nothing about whether these indicators are new elsewhere.
            </p>
          )}
          <p className="mt-4 text-2xs leading-relaxed text-slate-500">{timeline.data.note}</p>
        </>
      )}
    </Card>
  );
}

function TimelineItem({ event, last }: { event: TimelineEvent; last: boolean }) {
  const Icon = ICONS[event.type];
  const current = event.is_current_scan;

  return (
    <li className="relative flex gap-4 pb-5">
      {!last && (
        <span aria-hidden="true" className="absolute left-[15px] top-8 h-[calc(100%-1.5rem)] w-px bg-hairline" />
      )}
      <span
        className={cn(
          'relative z-10 grid h-8 w-8 shrink-0 place-items-center rounded-full border',
          current
            ? 'border-brand-500/50 bg-brand-500/15 text-brand-300'
            : 'border-hairline bg-elevated text-slate-400',
        )}
      >
        <Icon className="h-3.5 w-3.5" />
      </span>

      <div
        className={cn(
          'min-w-0 flex-1 rounded-lg border p-3',
          current ? 'border-brand-500/30 bg-brand-500/[0.035]' : 'border-transparent',
        )}
      >
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <p className="text-xs font-medium text-slate-100">{event.title}</p>
          {event.verdict && <VerdictBadge verdict={event.verdict} />}
          {event.related_is_demo && !current && <Badge tone="neutral">demo</Badge>}
          <time
            dateTime={event.at}
            title={formatDateTime(event.at)}
            className="ml-auto text-2xs text-slate-500"
          >
            {formatRelative(event.at)}
          </time>
        </div>

        {event.indicator_value && (
          <p className="mt-1.5 flex flex-wrap items-baseline gap-2">
            {event.indicator_kind && (
              <span className="text-2xs uppercase tracking-wider text-slate-600">
                {event.indicator_kind === 'fingerprint'
                  ? 'template'
                  : event.indicator_kind.replace(/_/g, ' ')}
              </span>
            )}
            <UntrustedText mono clamp={1} className="break-all text-xs text-slate-300">
              {event.indicator_value}
            </UntrustedText>
          </p>
        )}

        {event.detail && <p className="mt-1 text-xs leading-relaxed text-slate-400">{event.detail}</p>}

        {event.related_scan_id && !current && (
          <Link
            to={`/investigations/${event.related_scan_id}`}
            className="mt-1.5 inline-block text-2xs text-brand-300 hover:text-brand-200"
          >
            Open that investigation
          </Link>
        )}
      </div>
    </li>
  );
}
