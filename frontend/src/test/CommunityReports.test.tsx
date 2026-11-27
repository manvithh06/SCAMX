/**
 * Community reporting and moderation UI.
 *
 * These tests record every request the page makes, because the properties that
 * matter are about what is *sent*: the right indicator, the moderation token
 * only as a header, and nothing at all to the moderation endpoint when the
 * deployment has moderation switched off.
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { InvestigationPage } from '@/pages/InvestigationPage';
import { ReportsPage } from '@/pages/ReportsPage';
import * as fixtures from '@/test/fixtures';
import { renderWithProviders } from '@/test/render';
import type { CommunityReport, Page, PublicConfig } from '@/types/api';

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

const pendingReport: CommunityReport = {
  id: '33333333-3333-3333-3333-333333333333',
  created_at: '2026-11-27T10:00:00Z',
  indicator_kind: 'domain',
  indicator_value: 'sbi-kyc-verify.tk',
  category: 'kyc_update',
  context: 'Got this by SMS',
  status: 'pending',
  report_count: 2,
  duplicate_of_id: null,
  moderated_at: null,
  moderation_note: null,
  disclaimer:
    'Community reports are unverified user submissions. They do not establish that an indicator is malicious and never change a scan verdict.',
};

const reportPage = (items: CommunityReport[]): Page<CommunityReport> => ({
  items,
  total: items.length,
  limit: 20,
  offset: 0,
  has_more: false,
});

/** Routes by longest matching prefix and method; records every call. */
function recordingApi(routes: Record<string, unknown>): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = Object.fromEntries(
        Object.entries((init?.headers as Record<string, string>) ?? {}).map(([k, v]) => [
          k.toLowerCase(),
          v,
        ]),
      );
      const body = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
      calls.push({ url, method, headers, body });

      const key = Object.keys(routes)
        .filter((k) => {
          const [m, path] = k.includes(' ') ? (k.split(' ') as [string, string]) : ['GET', k];
          return m === method && url.includes(path);
        })
        .sort((a, b) => b.length - a.length)[0];

      if (!key) {
        return new Response(
          JSON.stringify({ error: { code: 'not_found', message: `No stub for ${method} ${url}` } }),
          { status: 404, headers: { 'Content-Type': 'application/json' } },
        );
      }
      const value = routes[key];
      const [status, payload] =
        Array.isArray(value) && typeof value[0] === 'number' ? value : [value === undefined ? 204 : 200, value];
      return new Response(JSON.stringify(payload), {
        status: status as number,
        headers: { 'Content-Type': 'application/json' },
      });
    }),
  );
  return calls;
}

const configWith = (moderation: boolean): PublicConfig => ({
  ...fixtures.config,
  capabilities: { ...fixtures.config.capabilities, moderation },
});

afterEach(() => sessionStorage.clear());

describe('Reporting an indicator from an investigation', () => {
  it('files a report for the indicator and shows the backend disclaimer', async () => {
    const calls = recordingApi({
      '/scans/': fixtures.dangerousScan,
      '/timeline': fixtures.timeline,
      '/config/public': fixtures.config,
      '/health': fixtures.health,
      'POST /reports': [201, pendingReport],
    });
    renderWithProviders(<InvestigationPage />, {
      route: `/investigations/${fixtures.dangerousScan.id}`,
      path: '/investigations/:id',
    });

    await userEvent.click(await screen.findByRole('button', { name: /report this domain/i }));
    await userEvent.type(screen.getByLabelText(/note for the reviewer/i), 'Came by SMS');
    await userEvent.click(screen.getByRole('button', { name: /submit report/i }));

    await waitFor(() => expect(screen.getByText(/added to an existing report/i)).toBeInTheDocument());
    expect(screen.getByText(/never change a scan verdict/i)).toBeInTheDocument();

    const post = calls.find((c) => c.method === 'POST' && c.url.endsWith('/reports'));
    expect(post?.body).toMatchObject({
      indicator_kind: 'domain',
      indicator_value: 'sbi-kyc-verify.tk',
      context: 'Came by SMS',
    });
  });
});

describe('Community reports tab', () => {
  it('lists reports with their status disclaimer and states moderation is off', async () => {
    const calls = recordingApi({
      '/reports': reportPage([pendingReport]),
      '/config/public': configWith(false),
      '/health': fixtures.health,
    });
    renderWithProviders(<ReportsPage />, { route: '/reports?tab=community' });

    expect(await screen.findByText('sbi-kyc-verify.tk')).toBeInTheDocument();
    expect(screen.getByText(/2 submissions/i)).toBeInTheDocument();
    expect(screen.getByText(/never change a scan verdict/i)).toBeInTheDocument();
    expect(await screen.findByText(/moderation is disabled on this deployment/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /verify/i })).not.toBeInTheDocument();
    expect(calls.some((c) => c.method === 'PATCH')).toBe(false);
  });

  it('defaults to the pending queue', async () => {
    const calls = recordingApi({
      '/reports': reportPage([]),
      '/config/public': configWith(false),
      '/health': fixtures.health,
    });
    renderWithProviders(<ReportsPage />, { route: '/reports?tab=community' });
    expect(await screen.findByText(/no pending reports/i)).toBeInTheDocument();
    expect(calls.find((c) => c.url.includes('/reports?'))?.url).toContain('status=pending');
  });

  it('sends the moderation token only as a header, never in the URL', async () => {
    const verified: CommunityReport = {
      ...pendingReport,
      status: 'verified',
      moderated_at: '2026-11-27T11:00:00Z',
    };
    const calls = recordingApi({
      'GET /reports': reportPage([pendingReport]),
      'PATCH /reports/': verified,
      '/config/public': configWith(true),
      '/health': fixtures.health,
    });
    renderWithProviders(<ReportsPage />, { route: '/reports?tab=community' });

    await userEvent.type(await screen.findByLabelText(/moderation token/i), 's3cret-token');
    await userEvent.click(screen.getByRole('button', { name: /use token/i }));

    const row = (await screen.findByText('sbi-kyc-verify.tk')).closest('li') as HTMLElement;
    await userEvent.type(within(row).getByLabelText(/operator note/i), 'Known template');
    await userEvent.click(within(row).getByRole('button', { name: /verify/i }));

    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true));
    const patch = calls.find((c) => c.method === 'PATCH') as Call;
    expect(patch.url).toContain(`/reports/${pendingReport.id}`);
    expect(patch.headers['x-moderation-token']).toBe('s3cret-token');
    expect(patch.body).toEqual({ status: 'verified', note: 'Known template' });
    expect(calls.every((c) => !c.url.includes('s3cret-token'))).toBe(true);
  });

  it('explains a refused token instead of failing silently', async () => {
    sessionStorage.setItem('scamx.moderationToken', 'stale-token');
    recordingApi({
      'GET /reports': reportPage([pendingReport]),
      'PATCH /reports/': [401, { error: { code: 'unauthorized', message: 'Missing or invalid moderation token.' } }],
      '/config/public': configWith(true),
      '/health': fixtures.health,
    });
    renderWithProviders(<ReportsPage />, { route: '/reports?tab=community' });

    const row = (await screen.findByText('sbi-kyc-verify.tk')).closest('li') as HTMLElement;
    await userEvent.click(within(row).getByRole('button', { name: /reject/i }));
    expect(await screen.findByText(/moderation token was refused/i)).toBeInTheDocument();
  });
});
