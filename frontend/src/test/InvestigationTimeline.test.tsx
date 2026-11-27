import { screen, waitFor } from '@testing-library/react';
import { InvestigationTimeline } from '@/components/report/InvestigationTimeline';
import * as fixtures from '@/test/fixtures';
import { mockApi, renderWithProviders } from '@/test/render';
import type { TimelineEvent, TimelineResponse } from '@/types/api';

describe('InvestigationTimeline', () => {
  it('renders events oldest first, linking to related investigations', async () => {
    mockApi({ '/timeline': fixtures.timeline });
    renderWithProviders(<InvestigationTimeline scanId={fixtures.dangerousScan.id} />);

    const items = await screen.findAllByRole('listitem');
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent(/first seen by this deployment/i);
    expect(items[1]).toHaveTextContent(/this url scan was analysed/i);

    const link = screen.getByRole('link', { name: /open that investigation/i });
    expect(link).toHaveAttribute('href', '/investigations/44444444-4444-4444-4444-444444444444');
    // The current scan does not link to itself.
    expect(screen.getAllByRole('link')).toHaveLength(1);
  });

  it('neutralises bidi control characters in indicator values', async () => {
    const spoofed: TimelineResponse = {
      ...fixtures.timeline,
      events: [{ ...(fixtures.timeline.events[0] as TimelineEvent), indicator_value: 'evil\u202Emoc.knab' }],
    };
    mockApi({ '/timeline': spoofed });
    renderWithProviders(<InvestigationTimeline scanId="x" />);
    await waitFor(() => expect(screen.getByText(/evil/)).toBeInTheDocument());
    expect(screen.getByText(/evil/).textContent).not.toContain('\u202E');
  });

  it('says a lone scan is only new to this deployment, not new everywhere', async () => {
    mockApi({ '/timeline': { ...fixtures.timeline, events: [fixtures.timeline.events[1]] } });
    renderWithProviders(<InvestigationTimeline scanId="x" />);
    expect(
      await screen.findByText(/says nothing about whether these indicators are new elsewhere/i),
    ).toBeInTheDocument();
  });
});
