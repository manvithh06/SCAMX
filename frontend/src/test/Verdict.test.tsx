import { render, screen } from '@testing-library/react';
import { RiskGauge, ThreatVerdict, VerdictBadge } from '@/components/report/Verdict';

describe('RiskGauge', () => {
  // Scoped to the gauge's own <svg>: the verdict icons are themselves SVGs and
  // some contain a <circle>, so an unscoped query counts those too.
  const gaugeCircles = (container: HTMLElement) =>
    container.querySelectorAll('svg.-rotate-90 circle');

  it('draws a score arc for a scored verdict', () => {
    const { container } = render(<RiskGauge score={91} verdict="DANGEROUS" />);
    expect(screen.getByText('91')).toBeInTheDocument();
    // Background ring plus the score arc.
    expect(gaugeCircles(container)).toHaveLength(2);
  });

  it('draws NO arc for INSUFFICIENT_EVIDENCE', () => {
    // A zero-length arc on a risk scale reads as "safe", which is exactly the
    // wrong message when the truth is "we could not tell".
    const { container } = render(<RiskGauge score={0} verdict="INSUFFICIENT_EVIDENCE" />);
    expect(gaugeCircles(container)).toHaveLength(1);
    expect(screen.getByText(/not scored/i)).toBeInTheDocument();
    expect(screen.queryByText('0')).not.toBeInTheDocument();
  });

  it('exposes the verdict to assistive technology', () => {
    render(<RiskGauge score={42} verdict="SUSPICIOUS" />);
    expect(screen.getByRole('img')).toHaveAccessibleName(/risk score 42 out of 100/i);
  });
});

describe('VerdictBadge', () => {
  it.each([
    ['SAFE', /safe/i],
    ['SUSPICIOUS', /suspicious/i],
    ['DANGEROUS', /dangerous/i],
    ['INSUFFICIENT_EVIDENCE', /not enough evidence/i],
  ] as const)('labels %s in words, not colour alone', (verdict, expected) => {
    render(<VerdictBadge verdict={verdict} />);
    expect(screen.getByText(expected)).toBeInTheDocument();
  });
});

describe('ThreatVerdict', () => {
  const base = {
    verdict: 'DANGEROUS' as const,
    score: 91,
    modelConfidence: 0.9995,
    modelName: 'url-hgb',
    heuristicOnly: false,
    category: 'Credential phishing',
    engineVersion: '1.0.0',
    durationMs: 43,
    isDemo: false,
  };

  it('shows risk score and model confidence as separate, labelled figures', () => {
    render(<ThreatVerdict {...base} />);
    expect(screen.getByText('91 / 100')).toBeInTheDocument();
    expect(screen.getByText('100.0%')).toBeInTheDocument();

    // Both figures carry their own <dt> label. The strings also appear inside
    // the explanatory tooltips, so assert on the definition terms specifically.
    const terms = screen.getAllByRole('term').map((node) => node.textContent ?? '');
    expect(terms).toEqual(
      expect.arrayContaining([
        expect.stringMatching(/risk score/i),
        expect.stringMatching(/model confidence/i),
      ]),
    );
  });

  it('never presents the confidence percentage as the risk score', () => {
    render(<ThreatVerdict {...base} />);
    expect(screen.queryByText('100 / 100')).not.toBeInTheDocument();
  });

  it('marks a heuristic-only scan and shows no confidence figure', () => {
    render(<ThreatVerdict {...base} heuristicOnly modelName={null} modelConfidence={null} />);
    expect(screen.getByText(/heuristic only/i)).toBeInTheDocument();
    expect(screen.getAllByText('n/a').length).toBeGreaterThan(0);
  });

  it('labels demo data', () => {
    render(<ThreatVerdict {...base} isDemo />);
    expect(screen.getByText(/demo data/i)).toBeInTheDocument();
  });

  it('shows no score for INSUFFICIENT_EVIDENCE', () => {
    render(<ThreatVerdict {...base} verdict="INSUFFICIENT_EVIDENCE" score={0} />);
    expect(screen.getByText('n/a')).toBeInTheDocument();
    expect(screen.getByText(/cannot reach a conclusion/i)).toBeInTheDocument();
  });
});
