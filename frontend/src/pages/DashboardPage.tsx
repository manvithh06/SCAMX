/**
 * Dashboard.
 *
 * Every figure here is an aggregate of scans performed in this deployment. The
 * page says so explicitly, because a security dashboard showing invented
 * "threats blocked worldwide" numbers is the single most common dishonesty in
 * this product category.
 */
import {
  Activity,
  ArrowRight,
  Clock,
  Database,
  Gauge,
  ScanLine,
  ShieldAlert,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import {
  ActivityChart,
  DistributionRows,
  VerdictDistribution,
} from '@/components/charts/AnalyticsCharts';
import { ScanHistoryTable } from '@/components/report/ScanHistoryTable';
import { ApiErrorNotice } from '@/components/ui/ApiErrorNotice';
import {
  Button,
  Card,
  CardHeader,
  EmptyState,
  LoadingSkeleton,
  StatTile,
} from '@/components/ui/Primitives';
import { useAnalytics, useScans } from '@/hooks/useApi';

export function DashboardPage() {
  const analytics = useAnalytics(14);
  const recent = useScans({ limit: 8 });

  if (analytics.isError) {
    return <ApiErrorNotice error={analytics.error} onRetry={() => void analytics.refetch()} />;
  }

  const data = analytics.data;
  const hasScans = (data?.total_scans ?? 0) + (data?.demo_scans_excluded ?? 0) > 0;

  if (analytics.isLoading) {
    return (
      <div className="space-y-6">
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <Card key={i}>
              <LoadingSkeleton rows={2} />
            </Card>
          ))}
        </div>
        <Card>
          <LoadingSkeleton rows={6} />
        </Card>
      </div>
    );
  }

  if (!hasScans) {
    return (
      <Card>
        <EmptyState
          icon={<ScanLine className="h-6 w-6" />}
          title="No scans yet"
          description="Run your first scan and this dashboard will fill with your own activity. SCAMX never displays global or third-party threat statistics, so it starts empty by design."
          action={
            <Link to="/scan">
              <Button>
                <ScanLine className="h-4 w-4" />
                Run a scan
              </Button>
            </Link>
          }
        />
      </Card>
    );
  }

  const dangerous =
    data?.verdict_distribution.find((item) => item.verdict === 'DANGEROUS')?.count ?? 0;

  return (
    <div className="space-y-6">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatTile
          label="Scans performed"
          value={data?.total_scans ?? 0}
          sublabel={
            data && data.demo_scans_excluded > 0
              ? `${data.demo_scans_excluded} demo scan(s) excluded`
              : 'In this deployment'
          }
          icon={<Activity className="h-4 w-4" />}
        />
        <StatTile
          label="Rated dangerous"
          value={dangerous}
          sublabel="Reached the DANGEROUS band"
          tone={dangerous > 0 ? 'dangerous' : undefined}
          icon={<ShieldAlert className="h-4 w-4" />}
        />
        <StatTile
          label="Mean risk score"
          value={data?.mean_risk_score?.toFixed(1) ?? '-'}
          sublabel="Composite score, not a probability"
          tone="brand"
          icon={<Gauge className="h-4 w-4" />}
        />
        <StatTile
          label="Indicators tracked"
          value={data?.distinct_indicators ?? 0}
          sublabel="Nodes in the intelligence graph"
          icon={<Database className="h-4 w-4" />}
        />
      </div>

      <div className="grid gap-5 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Scan activity"
            description="Your own scans over the last 14 days, split by verdict."
            icon={<Activity className="h-4 w-4" />}
          />
          <ActivityChart daily={data?.daily ?? []} />
        </Card>

        <Card>
          <CardHeader
            title="Risk distribution"
            description="How your scans were classified."
            icon={<Gauge className="h-4 w-4" />}
          />
          <VerdictDistribution distribution={data?.verdict_distribution ?? []} />
        </Card>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title="By scan type" description="Which inputs you check most." />
          <DistributionRows
            rows={(data?.type_distribution ?? []).map((item) => ({
              label: item.scan_type.toUpperCase(),
              value: item.count,
            }))}
            total={(data?.type_distribution ?? []).reduce((sum, item) => sum + item.count, 0)}
            emptyTitle="No scans yet"
            emptyDescription="Scan-type counts appear after your first scan."
          />
        </Card>

        <Card>
          <CardHeader
            title="Scam categories detected"
            description="Based on pattern cues matched in your own scans."
          />
          <DistributionRows
            rows={(data?.top_categories ?? []).map((item) => ({
              label: item.label ?? item.category,
              value: item.count,
            }))}
            total={(data?.top_categories ?? []).reduce((sum, item) => sum + item.count, 0)}
            emptyTitle="No categories matched"
            emptyDescription="A category is recorded when a scan matches a known scam pattern."
          />
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Recent investigations"
          description="The latest scans and their verdicts."
          icon={<Clock className="h-4 w-4" />}
          action={
            <Link to="/reports">
              <Button size="sm" variant="secondary">
                All reports
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </Link>
          }
        />
        {recent.isError ? (
          <ApiErrorNotice error={recent.error} compact />
        ) : recent.isLoading ? (
          <LoadingSkeleton rows={5} />
        ) : (
          <ScanHistoryTable scans={recent.data?.items ?? []} compact />
        )}
      </Card>

      {data && (
        <p className="text-2xs leading-relaxed text-slate-600">{data.data_scope}</p>
      )}
    </div>
  );
}
