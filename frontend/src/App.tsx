import { lazy, Suspense } from 'react';
import { Route, Routes } from 'react-router-dom';
import { Shell } from '@/components/layout/Shell';
import { ErrorBoundary } from '@/components/ui/ErrorBoundary';
import { LoadingSkeleton } from '@/components/ui/Primitives';
import { LandingPage } from '@/pages/LandingPage';
import { NotFoundPage } from '@/pages/NotFoundPage';
import { ScanPage } from '@/pages/ScanPage';

// Code-split the routes that pull in the heavy visualisation libraries:
// React Flow (intelligence graph) and Recharts (dashboard, settings). Neither
// is needed to render the landing page or run a scan, which are the two things
// a first-time visitor does.
const DashboardPage = lazy(() =>
  import('@/pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
);
const IntelligencePage = lazy(() =>
  import('@/pages/IntelligencePage').then((m) => ({ default: m.IntelligencePage })),
);
const InvestigationPage = lazy(() =>
  import('@/pages/InvestigationPage').then((m) => ({ default: m.InvestigationPage })),
);
const ReportsPage = lazy(() =>
  import('@/pages/ReportsPage').then((m) => ({ default: m.ReportsPage })),
);
const LearnPage = lazy(() => import('@/pages/LearnPage').then((m) => ({ default: m.LearnPage })));
const SettingsPage = lazy(() =>
  import('@/pages/SettingsPage').then((m) => ({ default: m.SettingsPage })),
);

/** Wraps each route so one page's crash cannot take down the shell. */
function Page({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <Shell>
      <ErrorBoundary label={label}>
        <Suspense fallback={<LoadingSkeleton rows={8} className="panel-flat p-5" />}>
          {children}
        </Suspense>
      </ErrorBoundary>
    </Shell>
  );
}

export function App() {
  return (
    <Routes>
      {/* The landing page is full-bleed and intentionally outside the shell. */}
      <Route path="/" element={<LandingPage />} />
      <Route path="/dashboard" element={<Page label="Dashboard"><DashboardPage /></Page>} />
      <Route path="/scan" element={<Page label="Scanner"><ScanPage /></Page>} />
      <Route
        path="/investigations/:id"
        element={<Page label="Investigation"><InvestigationPage /></Page>}
      />
      <Route
        path="/intelligence"
        element={<Page label="Intelligence graph"><IntelligencePage /></Page>}
      />
      <Route path="/reports" element={<Page label="Reports"><ReportsPage /></Page>} />
      <Route path="/learn" element={<Page label="Learn"><LearnPage /></Page>} />
      <Route path="/settings" element={<Page label="Settings"><SettingsPage /></Page>} />
      <Route path="*" element={<Page label="Not found"><NotFoundPage /></Page>} />
    </Routes>
  );
}
