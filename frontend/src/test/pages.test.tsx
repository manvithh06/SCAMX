/**
 * Page-level render tests.
 *
 * These exist to catch two classes of problem that unit tests miss: a page that
 * throws on render, and a page that silently stops stating a limitation the
 * product promises to state.
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DashboardPage } from '@/pages/DashboardPage';
import { InvestigationPage } from '@/pages/InvestigationPage';
import { LearnPage } from '@/pages/LearnPage';
import { ReportsPage } from '@/pages/ReportsPage';
import { SettingsPage } from '@/pages/SettingsPage';
import { ScanPage } from '@/pages/ScanPage';
import * as fixtures from '@/test/fixtures';
import { mockApi, renderWithProviders } from '@/test/render';

describe('DashboardPage', () => {
  it('renders aggregates from the API', async () => {
    mockApi({
      '/analytics/overview': fixtures.analytics,
      '/scans': fixtures.scanPage,
      '/health': fixtures.health,
    });
    renderWithProviders(<DashboardPage />);

    await waitFor(() => expect(screen.getByText('12')).toBeInTheDocument());
    expect(screen.getAllByText(/scans performed/i).length).toBeGreaterThan(0);
    expect(screen.getByText('47.9')).toBeInTheDocument();
    expect(screen.getByText('24')).toBeInTheDocument();
  });

  it('states that the figures are local, not a global threat feed', async () => {
    mockApi({
      '/analytics/overview': fixtures.analytics,
      '/scans': fixtures.scanPage,
      '/health': fixtures.health,
    });
    renderWithProviders(<DashboardPage />);
    await waitFor(() =>
      expect(screen.getByText(/does not display global or third-party/i)).toBeInTheDocument(),
    );
  });

  it('shows an honest empty state rather than fabricated numbers', async () => {
    mockApi({
      '/analytics/overview': { ...fixtures.analytics, total_scans: 0, demo_scans_excluded: 0 },
      '/scans': { items: [], total: 0, limit: 25, offset: 0, has_more: false },
      '/health': fixtures.health,
    });
    renderWithProviders(<DashboardPage />);
    await waitFor(() => expect(screen.getByText(/no scans yet/i)).toBeInTheDocument());
    expect(screen.getByText(/starts empty by design/i)).toBeInTheDocument();
  });

  it('surfaces a backend outage instead of rendering blank panels', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('connection refused'); }));
    renderWithProviders(<DashboardPage />);
    await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument());
    expect(screen.getByText(/cannot reach the scamx api/i)).toBeInTheDocument();
  });
});

describe('InvestigationPage', () => {
  it('renders the full report with evidence and limitations', async () => {
    mockApi({ '/scans/': fixtures.dangerousScan,
      '/timeline': fixtures.timeline, '/health': fixtures.health });
    renderWithProviders(<InvestigationPage />, {
      route: `/investigations/${fixtures.dangerousScan.id}`,
      path: '/investigations/:id',
    });

    await waitFor(() =>
      expect(screen.getAllByText(/strong signs of a scam/i).length).toBeGreaterThan(0),
    );
    expect(screen.getByText(/investigation summary/i)).toBeInTheDocument();
    expect(screen.getByText(/limitations of this assessment/i)).toBeInTheDocument();
    expect(screen.getByText(/does not visit links/i)).toBeInTheDocument();
  });

  it('shows the score breakdown so the arithmetic is auditable', async () => {
    mockApi({ '/scans/': fixtures.dangerousScan,
      '/timeline': fixtures.timeline, '/health': fixtures.health });
    renderWithProviders(<InvestigationPage />, {
      route: `/investigations/${fixtures.dangerousScan.id}`,
      path: '/investigations/:id',
    });
    await waitFor(() =>
      expect(screen.getByText(/score breakdown by evidence family/i)).toBeInTheDocument(),
    );
    expect(screen.getByText(/capped below the dangerous threshold/i)).toBeInTheDocument();
  });

  it('states that the page was never loaded in the Website DNA panel', async () => {
    mockApi({ '/scans/': fixtures.dangerousScan,
      '/timeline': fixtures.timeline, '/health': fixtures.health });
    renderWithProviders(<InvestigationPage />, {
      route: `/investigations/${fixtures.dangerousScan.id}`,
      path: '/investigations/:id',
    });
    await waitFor(() => expect(screen.getByText(/website dna/i)).toBeInTheDocument());
    expect(screen.getByText(/no whois, dns or certificate lookup/i)).toBeInTheDocument();
  });

  it('separates observed facts from inferred indicators', async () => {
    mockApi({ '/scans/': fixtures.dangerousScan,
      '/timeline': fixtures.timeline, '/health': fixtures.health });
    renderWithProviders(<InvestigationPage />, {
      route: `/investigations/${fixtures.dangerousScan.id}`,
      path: '/investigations/:id',
    });
    // "Observed facts" appears twice by design: once in the explanation panel
    // and once in the Website DNA panel, which each separate facts from
    // interpretation for their own content.
    await waitFor(() =>
      expect(screen.getAllByText(/observed facts/i).length).toBeGreaterThan(0),
    );
    expect(screen.getByText(/inferred indicators/i)).toBeInTheDocument();
  });

  it('renders an INSUFFICIENT_EVIDENCE report without implying safety', async () => {
    mockApi({
      '/scans/': fixtures.insufficientScan,
      '/timeline': { ...fixtures.timeline, events: [fixtures.timeline.events[1]] },
      '/health': fixtures.health,
    });
    renderWithProviders(<InvestigationPage />, {
      route: `/investigations/${fixtures.insufficientScan.id}`,
      path: '/investigations/:id',
    });
    await waitFor(() =>
      expect(screen.getByText(/cannot reach a conclusion/i)).toBeInTheDocument(),
    );
    expect(screen.queryByText(/no scam indicators found/i)).not.toBeInTheDocument();
  });
});

describe('SettingsPage', () => {
  it('lists recorded model versions, marking which is serving and which file is gone', async () => {
    mockApi({
      '/config/public': fixtures.config,
      '/models/status': fixtures.models,
      '/models/history': fixtures.modelHistory,
      '/health': fixtures.health,
    });
    renderWithProviders(<SettingsPage />);
    await waitFor(() => expect(screen.getByText(/version history/i)).toBeInTheDocument());
    const table = screen.getByRole('table', { name: /recorded model versions/i });
    expect(within(table).getByText('serving')).toBeInTheDocument();
    expect(within(table).getByText('file removed')).toBeInTheDocument();
    expect(within(table).getByText('80.1%')).toBeInTheDocument();
  });

  it('states the retention window and whether purging is automatic', async () => {
    mockApi({
      '/config/public': fixtures.config,
      '/models/status': fixtures.models,
      '/models/history': fixtures.modelHistory,
      '/health': fixtures.health,
    });
    renderWithProviders(<SettingsPage />);
    await waitFor(() => expect(screen.getByText('90 days')).toBeInTheDocument());
    expect(screen.getByText('every 24h')).toBeInTheDocument();
  });

  it('shows measured metrics for a trained model', async () => {
    mockApi({
      '/config/public': fixtures.config,
      '/models/status': fixtures.models,
      '/models/history': fixtures.modelHistory,
      '/health': fixtures.health,
    });
    renderWithProviders(<SettingsPage />);

    // Wait for the history table too, so the assertions below see the settled
    // page rather than racing the second query.
    await waitFor(() => expect(screen.getByText(/version history/i)).toBeInTheDocument());
    expect(screen.getAllByText('url-hgb').length).toBeGreaterThan(0);
    expect(screen.getAllByText('84.2%').length).toBeGreaterThan(0);   // precision
    expect(screen.getByText('9.7%')).toBeInTheDocument();    // false-positive rate
    expect(screen.getByText(/no shared domains/i)).toBeInTheDocument();
  });

  it('says "not trained" instead of showing a placeholder metric', async () => {
    mockApi({
      '/config/public': fixtures.config,
      '/models/status': fixtures.models,
      '/models/history': fixtures.modelHistory,
      '/health': fixtures.health,
    });
    renderWithProviders(<SettingsPage />);
    await waitFor(() => expect(screen.getByText(/not trained/i)).toBeInTheDocument());
    expect(screen.getByText(/does not display a placeholder accuracy/i)).toBeInTheDocument();
  });

  it('states what the model actually predicts', async () => {
    mockApi({
      '/config/public': fixtures.config,
      '/models/status': fixtures.models,
      '/models/history': fixtures.modelHistory,
      '/health': fixtures.health,
    });
    renderWithProviders(<SettingsPage />);
    await waitFor(() =>
      expect(screen.getByText(/what it actually predicts/i)).toBeInTheDocument(),
    );
    expect(screen.getByText(/the page was never fetched/i)).toBeInTheDocument();
  });

  it('discloses the privacy posture', async () => {
    mockApi({
      '/config/public': fixtures.config,
      '/models/status': fixtures.models,
      '/models/history': fixtures.modelHistory,
      '/health': fixtures.health,
    });
    renderWithProviders(<SettingsPage />);
    await waitFor(() => expect(screen.getByText(/stores raw message bodies/i)).toBeInTheDocument());
    expect(screen.getByText(/sends content to a third party/i)).toBeInTheDocument();
  });
});

describe('ReportsPage', () => {
  it('lists scans and renders untrusted previews as text', async () => {
    mockApi({ '/scans': fixtures.scanPage, '/health': fixtures.health });
    renderWithProviders(<ReportsPage />);

    await waitFor(() =>
      expect(screen.getByText('http://sbi-kyc-verify.tk/account/update')).toBeInTheDocument(),
    );
    expect(screen.getByText(/2 scans match/i)).toBeInTheDocument();
  });

  it('filters by verdict', async () => {
    mockApi({ '/scans': fixtures.scanPage, '/health': fixtures.health });
    renderWithProviders(<ReportsPage />);
    await waitFor(() => expect(screen.getByText(/2 scans match/i)).toBeInTheDocument());

    const button = screen.getByRole('button', { name: /dangerous/i });
    await userEvent.click(button);
    expect(button).toHaveAttribute('aria-pressed', 'true');
  });
});

describe('ScanPage', () => {
  it('offers every scan mode', async () => {
    mockApi({ '/config/public': fixtures.config, '/health': fixtures.health });
    renderWithProviders(<ScanPage />);

    const tabs = await screen.findAllByRole('tab');
    expect(tabs).toHaveLength(5);
    expect(screen.getByRole('tab', { name: /url/i })).toHaveAttribute('aria-selected', 'true');
  });

  it('states that the link is never opened', async () => {
    mockApi({ '/config/public': fixtures.config, '/health': fixtures.health });
    renderWithProviders(<ScanPage />);
    await waitFor(() =>
      expect(screen.getByText(/no request is ever sent to the site/i)).toBeInTheDocument(),
    );
  });

  it('runs a scan and shows the verdict with its evidence', async () => {
    mockApi({
      '/config/public': fixtures.config,
      '/scans/url': fixtures.dangerousScan,
      '/health': fixtures.health,
    });
    renderWithProviders(<ScanPage />);

    await userEvent.type(
      screen.getByLabelText(/link to check/i),
      'http://sbi-kyc-verify.tk/update',
    );
    await userEvent.click(screen.getByRole('button', { name: /^scan$/i }));

    await waitFor(() =>
      expect(screen.getAllByText(/strong signs of a scam/i).length).toBeGreaterThan(0),
    );
    expect(
      screen.getAllByText(/hostname borrows the state bank of india name/i).length,
    ).toBeGreaterThan(0);
    expect(screen.getByText(/what this check cannot tell you/i)).toBeInTheDocument();
  });

  it('labels demo input as demo data', async () => {
    mockApi({ '/config/public': fixtures.config, '/health': fixtures.health });
    renderWithProviders(<ScanPage />);

    await userEvent.click(screen.getByRole('button', { name: /load demo/i }));
    expect(screen.getByText(/fictional sample data/i)).toBeInTheDocument();
  });

  it('warns when OCR is unavailable instead of failing silently', async () => {
    mockApi({
      '/config/public': {
        ...fixtures.config,
        ocr_available: false,
        capabilities: { ...fixtures.config.capabilities, ocr: false },
        ocr_unavailable_reason: 'Tesseract is not installed on this server.',
      },
      '/health': fixtures.health,
    });
    renderWithProviders(<ScanPage />);

    await userEvent.click(screen.getByRole('tab', { name: /screenshot/i }));
    await waitFor(() =>
      expect(screen.getByText(/text extraction is unavailable/i)).toBeInTheDocument(),
    );
    expect(screen.getByText(/tesseract is not installed/i)).toBeInTheDocument();
  });
});

describe('LearnPage', () => {
  it('labels every scenario as illustrative', async () => {
    mockApi({ '/config/public': fixtures.config, '/health': fixtures.health });
    renderWithProviders(<LearnPage />);

    expect(screen.getByText(/illustrative walkthroughs/i)).toBeInTheDocument();
    expect(screen.getByText(/not records of any real event/i)).toBeInTheDocument();
    expect(screen.getByText(/reserved example domain/i)).toBeInTheDocument();
  });

  it('uses only reserved example domains, never a real-looking host', () => {
    mockApi({ '/config/public': fixtures.config, '/health': fixtures.health });
    const { container } = renderWithProviders(<LearnPage />);
    const text = container.textContent ?? '';
    const hosts = text.match(/\bhttps?:\/\/[^\s"']+/g) ?? [];
    expect(hosts.length).toBeGreaterThan(0);
    hosts.forEach((host) => expect(host).toMatch(/example\.(com|org|net)/));
  });

  it('steps through a scenario', async () => {
    mockApi({ '/config/public': fixtures.config, '/health': fixtures.health });
    renderWithProviders(<LearnPage />);

    expect(screen.getByText(/step 1 of/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /next/i }));
    expect(screen.getByText(/step 2 of/i)).toBeInTheDocument();
    expect(screen.getByText(/why it works/i)).toBeInTheDocument();
  });

  it('teaches prevention rather than attack mechanics', async () => {
    mockApi({ '/config/public': fixtures.config, '/health': fixtures.health });
    renderWithProviders(<LearnPage />);
    expect(screen.getByText(/how to stop it here/i)).toBeInTheDocument();
  });
});
