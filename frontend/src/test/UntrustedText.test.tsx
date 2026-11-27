import { render, screen } from '@testing-library/react';
import { sanitiseForDisplay, UntrustedText } from '@/components/ui/UntrustedText';

const NUL = String.fromCharCode(0);
const BEL = String.fromCharCode(7);
const RLO = String.fromCharCode(0x202e); // right-to-left override
const REPLACEMENT = String.fromCharCode(0xfffd);

describe('UntrustedText', () => {
  it('renders user content as text, never as markup', () => {
    const payload = '<img src=x onerror="alert(1)">';
    const { container } = render(<UntrustedText>{payload}</UntrustedText>);

    // The string is visible as text...
    expect(screen.getByText(payload)).toBeInTheDocument();
    // ...and no element was created from it.
    expect(container.querySelector('img')).toBeNull();
  });

  it('does not create a script element from script-looking content', () => {
    const { container } = render(
      <UntrustedText>{'<script>window.__pwned = true</script>'}</UntrustedText>,
    );
    expect(container.querySelector('script')).toBeNull();
    expect((window as unknown as { __pwned?: boolean }).__pwned).toBeUndefined();
  });

  it('replaces bidirectional overrides that could disguise a URL', () => {
    // A right-to-left override can make a hostile URL display reversed, so the
    // visible text no longer matches where the link actually goes.
    const spoofed = `http://evil.tk/${RLO}gnp.exe`;
    expect(sanitiseForDisplay(spoofed)).not.toContain(RLO);
    expect(sanitiseForDisplay(spoofed)).toContain(REPLACEMENT);
  });

  it('replaces C0 control characters', () => {
    expect(sanitiseForDisplay(`a${NUL}b${BEL}c`)).toBe(`a${REPLACEMENT}b${REPLACEMENT}c`);
  });

  it('leaves ordinary text, punctuation and non-Latin scripts untouched', () => {
    const text = 'Pay ₹5,000 to fraudster@okaxis — कन्नड';
    expect(sanitiseForDisplay(text)).toBe(text);
  });

  it('forces left-to-right layout so content cannot flip the UI', () => {
    render(<UntrustedText>text</UntrustedText>);
    expect(screen.getByText('text')).toHaveAttribute('dir', 'ltr');
  });

  it('renders nothing for empty or missing content', () => {
    const { container } = render(
      <>
        <UntrustedText>{null}</UntrustedText>
        <UntrustedText>{undefined}</UntrustedText>
        <UntrustedText>{''}</UntrustedText>
      </>,
    );
    expect(container).toBeEmptyDOMElement();
  });
});
