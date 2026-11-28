import { screen, waitFor } from '@testing-library/react';
import { AiAnalystPanel } from '@/components/report/AiAnalystPanel';
import type { AiAnalysis, AiAnalysisResponse } from '@/types/api';
import { config, dangerousScan } from './fixtures';
import { mockApi, renderWithProviders } from './render';

const analysis: AiAnalysis = {
  headline: 'A fake State Bank of India link on a free .tk domain.',
  assessment: 'The address borrows the SBI name but is registered as sbi-kyc-verify.tk.',
  tactics: ['Authority impersonation', 'Fear of account closure'],
  red_flags: ['Bank name inside an unrelated domain'],
  reassuring_signs: [],
  what_to_do: ['Do not open the link', 'Report it at cybercrime.gov.in or call 1930'],
  could_not_check: ['What the page contains'],
  agrees_with_verdict: true,
  disagreement_note: null,
  local_language: null,
  local_language_summary: null,
  provider: 'gemini',
  model: 'gemini-3.8-flash',
  generated_at: '2026-11-28T10:00:00+00:00',
  version: '1.0.0',
};

const enabledConfig = { ...config, llm_explanations_enabled: true, ai_provider: 'gemini', ai_model: 'gemini-3.8-flash' };
const ok = (a: AiAnalysis): AiAnalysisResponse => ({
  available: true, cached: false, analysis: a, reason: null, provider: 'gemini', model: 'gemini-3.8-flash',
});

describe('AiAnalystPanel', () => {
  it('explains how to turn it on when no provider is configured', async () => {
    mockApi({ '/config/public': { ...config, llm_explanations_enabled: false } });
    renderWithProviders(<AiAnalystPanel scan={dangerousScan} />);
    expect(await screen.findByText(/ai analyst is off/i)).toBeInTheDocument();
    expect(screen.getByText(/LLM_PROVIDER=gemini/)).toBeInTheDocument();
  });

  it('renders the analysis, labelled as advisory and naming the model', async () => {
    mockApi({ '/config/public': enabledConfig, '/ai-analysis': ok(analysis) });
    renderWithProviders(<AiAnalystPanel scan={dangerousScan} />);
    expect(await screen.findByText(analysis.headline)).toBeInTheDocument();
    expect(screen.getByText('Authority impersonation')).toBeInTheDocument();
    expect(screen.getByText(/gemini-3.8-flash/)).toBeInTheDocument();
    expect(screen.getByText(/does not change the verdict or the risk score/i)).toBeInTheDocument();
  });

  it('shows a disagreement as a second opinion, not a new verdict', async () => {
    mockApi({
      '/config/public': enabledConfig,
      '/ai-analysis': ok({ ...analysis, agrees_with_verdict: false, disagreement_note: 'The TLD may be over-weighted.' }),
    });
    renderWithProviders(<AiAnalystPanel scan={dangerousScan} />);
    expect(await screen.findByText(/second opinion differs/i)).toBeInTheDocument();
    expect(screen.getByText(/verdict \(dangerous\) stands/i)).toBeInTheDocument();
  });

  it('shows the Hindi summary for a Hindi scan', async () => {
    mockApi({
      '/config/public': enabledConfig,
      '/ai-analysis': ok({ ...analysis, local_language: 'hi', local_language_summary: 'यह एक नकली बैंक संदेश है।' }),
    });
    renderWithProviders(<AiAnalystPanel scan={dangerousScan} />);
    expect(await screen.findByText('हिन्दी में सारांश')).toBeInTheDocument();
    expect(screen.getByText('यह एक नकली बैंक संदेश है।')).toHaveAttribute('lang', 'hi');
  });

  it('reports the provider error instead of failing silently', async () => {
    mockApi({
      '/config/public': enabledConfig,
      '/ai-analysis': { available: false, cached: false, analysis: null, reason: 'The AI provider rejected the API key.', provider: 'gemini', model: 'gemini-3.8-flash' },
    });
    renderWithProviders(<AiAnalystPanel scan={dangerousScan} />);
    await waitFor(() => expect(screen.getByText(/rejected the api key/i)).toBeInTheDocument());
    expect(screen.getByRole('button', { name: /try again/i })).toBeInTheDocument();
  });

  it('uses a cached analysis without calling the model', async () => {
    const fetchSpy = vi.fn();
    mockApi({ '/config/public': { ...config, llm_explanations_enabled: false } });
    const original = globalThis.fetch;
    globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).includes('/ai-analysis')) fetchSpy();
      return original(input, init);
    }) as typeof fetch;
    const scan = { ...dangerousScan, explanation: { ...dangerousScan.explanation!, ai_analysis: analysis } };
    renderWithProviders(<AiAnalystPanel scan={scan} />);
    expect(await screen.findByText(analysis.headline)).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
