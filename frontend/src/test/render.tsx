/** Test helper: render a component inside the providers the app supplies. */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, type RenderResult } from '@testing-library/react';
import type { ReactElement } from 'react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';

export function renderWithProviders(
  ui: ReactElement,
  { route = '/', path }: { route?: string; path?: string } = {},
): RenderResult {
  const client = new QueryClient({
    defaultOptions: {
      // Tests assert on a single settled state; retries would just slow them.
      queries: { retry: false, gcTime: 0 },
      mutations: { retry: false },
    },
  });

  // When `path` is given, mount behind a real route so `useParams()` resolves.
  // Without it a page that reads an :id param would render with no id and its
  // queries would stay disabled, which looks like a hang rather than a failure.
  const tree = path ? (
    <Routes>
      <Route path={path} element={ui} />
    </Routes>
  ) : (
    ui
  );

  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[route]}>{tree}</MemoryRouter>
    </QueryClientProvider>,
  );
}

/** Stubs `fetch` with a path-prefix router over the given handlers. */
export function mockApi(handlers: Record<string, unknown>): void {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input.toString();
      const match = Object.keys(handlers)
        // Longest prefix wins, so '/scans/x' beats '/scans'.
        .sort((a, b) => b.length - a.length)
        .find((key) => url.includes(key));

      if (!match) {
        return new Response(
          JSON.stringify({ error: { code: 'not_found', message: `No stub for ${url}` } }),
          { status: 404, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify(handlers[match]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }),
  );
}
