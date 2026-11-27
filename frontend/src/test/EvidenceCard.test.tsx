import { render, screen } from '@testing-library/react';
import { EvidenceList } from '@/components/report/EvidenceCard';
import { dangerousScan } from '@/test/fixtures';

describe('EvidenceList', () => {
  it('separates risk, benign and context evidence', () => {
    render(
      <EvidenceList
        evidence={[
          ...dangerousScan.evidence,
          {
            code: 'domain.allowlisted',
            label: 'Official domain',
            detail: 'On the trusted brand list.',
            kind: 'observation',
            source: 'parser',
            severity: 'info',
            weight: -50,
          },
        ]}
      />,
    );
    expect(screen.getByText(/evidence of risk/i)).toBeInTheDocument();
    expect(screen.getByText(/evidence against risk/i)).toBeInTheDocument();
    expect(screen.getByText(/^context$/i)).toBeInTheDocument();
  });

  it('labels each item as an observation or an inference', () => {
    render(<EvidenceList evidence={dangerousScan.evidence} />);
    expect(screen.getAllByText('observation').length).toBeGreaterThan(0);
    expect(screen.getAllByText('inference').length).toBeGreaterThan(0);
  });

  it('shows the signed weight so the score is auditable', () => {
    render(<EvidenceList evidence={dangerousScan.evidence} />);
    expect(screen.getByText('+32')).toBeInTheDocument();
    expect(screen.getByText('+40')).toBeInTheDocument();
    // A zero-weight context item shows 0, not a plus sign.
    expect(screen.getByText('0')).toBeInTheDocument();
  });

  it('shows the evidence source for every item', () => {
    render(<EvidenceList evidence={dangerousScan.evidence} />);
    expect(screen.getAllByText('Parsed').length).toBeGreaterThan(0);
    expect(screen.getByText('Model')).toBeInTheDocument();
  });

  it('does not claim HTTPS makes a site safe', () => {
    render(<EvidenceList evidence={dangerousScan.evidence} />);
    expect(screen.getByText(/would not make it trustworthy/i)).toBeInTheDocument();
  });
});
