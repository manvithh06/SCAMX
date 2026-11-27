/**
 * Dashboard charts.
 *
 * Form choices, per the data-viz method:
 *
 *  - **Activity over time** is change-over-time across four states, so it is a
 *    stacked bar with a legend. A 2px surface gap separates stacked segments.
 *  - **Distributions** are magnitude-by-named-category, so they are labelled
 *    horizontal rows rather than a pie. Identity comes from the row label,
 *    which means the single-hue fill carries no meaning it cannot support.
 *
 * There is no dual-axis chart anywhere. Every tooltip reports real counts from
 * this deployment's own scans.
 */
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { EmptyState } from '@/components/ui/Primitives';
import { CalendarRange, ChartNoAxesColumn } from 'lucide-react';
import {
  AXIS_PROPS,
  CHART_SURFACE,
  GRID_INK,
  MAGNITUDE_FILL,
  VERDICT_FILL,
  VERDICT_ORDER,
  VERDICT_SHORT,
} from '@/components/charts/tokens';
import type { AnalyticsOverview, Verdict } from '@/types/api';

/** Shared tooltip chrome so every chart's hover layer looks the same. */
function TooltipShell({
  title,
  rows,
}: {
  title: string;
  rows: Array<{ label: string; value: number | string; colour?: string }>;
}) {
  return (
    <div className="rounded-lg border border-hairline bg-elevated px-3 py-2 shadow-panel">
      <p className="mb-1.5 text-2xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
      <ul className="space-y-1">
        {rows.map((row) => (
          <li key={row.label} className="flex items-center gap-2 text-xs">
            {row.colour && (
              <span
                aria-hidden="true"
                className="h-2 w-2 shrink-0 rounded-sm"
                style={{ background: row.colour }}
              />
            )}
            <span className="text-slate-400">{row.label}</span>
            <span className="ml-auto font-mono tabular-nums text-slate-100">{row.value}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

// --- Activity over time ---------------------------------------------------
export function ActivityChart({ daily }: { daily: AnalyticsOverview['daily'] }) {
  if (daily.length === 0) {
    return (
      <EmptyState
        icon={<CalendarRange className="h-5 w-5" />}
        title="No scans in this period"
        description="Run a scan and activity will appear here. These are your own scans only - SCAMX shows no global threat feed."
      />
    );
  }

  const series: Array<{ key: keyof (typeof daily)[number]; verdict: Verdict }> = [
    { key: 'dangerous', verdict: 'DANGEROUS' },
    { key: 'suspicious', verdict: 'SUSPICIOUS' },
    { key: 'safe', verdict: 'SAFE' },
    { key: 'insufficient', verdict: 'INSUFFICIENT_EVIDENCE' },
  ];

  return (
    <div>
      {/* A legend is always present for >= 2 series, so identity is never colour-alone. */}
      <ul className="mb-3 flex flex-wrap gap-x-4 gap-y-1.5">
        {series.map((item) => (
          <li key={item.key} className="flex items-center gap-1.5 text-2xs text-slate-400">
            <span
              aria-hidden="true"
              className="h-2 w-2 rounded-sm"
              style={{ background: VERDICT_FILL[item.verdict] }}
            />
            {VERDICT_SHORT[item.verdict]}
          </li>
        ))}
      </ul>

      <ResponsiveContainer width="100%" height={220}>
        <BarChart data={daily} margin={{ top: 4, right: 8, left: -18, bottom: 0 }} barCategoryGap="22%">
          <CartesianGrid stroke={GRID_INK} vertical={false} />
          <XAxis
            dataKey="date"
            {...AXIS_PROPS}
            tickFormatter={(value: string) =>
              new Date(value).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
            }
          />
          <YAxis {...AXIS_PROPS} allowDecimals={false} width={44} />
          <RechartsTooltip
            cursor={{ fill: 'rgba(255,255,255,0.04)' }}
            content={({ active, payload, label }) => {
              if (!active || !payload?.length) return null;
              return (
                <TooltipShell
                  title={new Date(String(label)).toLocaleDateString(undefined, {
                    dateStyle: 'medium',
                  })}
                  rows={payload
                    .filter((entry) => Number(entry.value) > 0)
                    .map((entry) => ({
                      label: VERDICT_SHORT[
                        series.find((s) => s.key === entry.dataKey)?.verdict ?? 'SAFE'
                      ],
                      value: Number(entry.value),
                      colour: String(entry.fill),
                    }))}
                />
              );
            }}
          />
          {series.map((item, index) => (
            <Bar
              key={item.key}
              dataKey={item.key}
              stackId="verdicts"
              fill={VERDICT_FILL[item.verdict]}
              // 2px surface gap between stacked segments.
              stroke={CHART_SURFACE}
              strokeWidth={2}
              radius={index === 0 ? [4, 4, 0, 0] : undefined}
            />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

// --- Labelled distribution rows -------------------------------------------
interface DistributionRow {
  label: string;
  value: number;
  colour?: string;
}

/**
 * Magnitude by named category, as labelled rows.
 *
 * Chosen over a pie chart deliberately: with four-to-eight categories, exact
 * comparison matters more than part-of-whole feel, and a labelled row is
 * readable without colour.
 */
export function DistributionRows({
  rows,
  total,
  emptyTitle,
  emptyDescription,
}: {
  rows: DistributionRow[];
  total: number;
  emptyTitle: string;
  emptyDescription: string;
}) {
  if (rows.length === 0 || total === 0) {
    return (
      <EmptyState
        icon={<ChartNoAxesColumn className="h-5 w-5" />}
        title={emptyTitle}
        description={emptyDescription}
      />
    );
  }

  const max = Math.max(...rows.map((row) => row.value), 1);

  return (
    <ul className="space-y-2.5">
      {rows.map((row) => {
        const share = total > 0 ? row.value / total : 0;
        return (
          <li key={row.label}>
            <div className="mb-1 flex items-baseline justify-between gap-3">
              <span className="min-w-0 truncate text-xs text-slate-300">{row.label}</span>
              <span className="shrink-0 font-mono text-2xs tabular-nums text-slate-400">
                {row.value}
                <span className="ml-1.5 text-slate-600">{(share * 100).toFixed(0)}%</span>
              </span>
            </div>
            <div className="h-1.5 overflow-hidden rounded-full bg-white/5">
              <div
                className="h-full rounded-full transition-[width] duration-700"
                style={{
                  width: `${(row.value / max) * 100}%`,
                  background: row.colour ?? MAGNITUDE_FILL,
                }}
              />
            </div>
          </li>
        );
      })}
    </ul>
  );
}

export function VerdictDistribution({
  distribution,
}: {
  distribution: AnalyticsOverview['verdict_distribution'];
}) {
  const lookup = new Map(distribution.map((item) => [item.verdict, item.count]));
  const total = distribution.reduce((sum, item) => sum + item.count, 0);

  const rows: DistributionRow[] = VERDICT_ORDER.filter((verdict) => lookup.has(verdict)).map(
    (verdict) => ({
      label: VERDICT_SHORT[verdict],
      value: lookup.get(verdict) ?? 0,
      colour: VERDICT_FILL[verdict],
    }),
  );

  return (
    <DistributionRows
      rows={rows}
      total={total}
      emptyTitle="No verdicts yet"
      emptyDescription="Verdict counts appear once you have run a scan."
    />
  );
}

/** Feature-importance bars for the model panel. */
export function FeatureImportance({
  features,
}: {
  features: Array<{ feature: string; value: number; std?: number }>;
}) {
  if (features.length === 0) return null;
  const max = Math.max(...features.map((f) => f.value), 1e-9);

  return (
    <ResponsiveContainer width="100%" height={Math.max(160, features.length * 26)}>
      <BarChart
        data={features}
        layout="vertical"
        margin={{ top: 0, right: 12, left: 8, bottom: 0 }}
        barCategoryGap="28%"
      >
        <CartesianGrid stroke={GRID_INK} horizontal={false} />
        <XAxis type="number" {...AXIS_PROPS} domain={[0, max]} hide />
        <YAxis
          type="category"
          dataKey="feature"
          {...AXIS_PROPS}
          width={150}
          tickFormatter={(value: string) => value.replace(/_/g, ' ')}
        />
        <RechartsTooltip
          cursor={{ fill: 'rgba(255,255,255,0.04)' }}
          content={({ active, payload }) => {
            if (!active || !payload?.length) return null;
            const point = payload[0]?.payload as { feature: string; value: number; std?: number };
            return (
              <TooltipShell
                title={point.feature.replace(/_/g, ' ')}
                rows={[
                  { label: 'ROC-AUC drop when shuffled', value: point.value.toFixed(4) },
                  ...(point.std !== undefined
                    ? [{ label: 'std. deviation', value: point.std.toFixed(4) }]
                    : []),
                ]}
              />
            );
          }}
        />
        <Bar dataKey="value" radius={[0, 4, 4, 0]}>
          {features.map((feature) => (
            <Cell key={feature.feature} fill={MAGNITUDE_FILL} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}
