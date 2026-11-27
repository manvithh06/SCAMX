import '@testing-library/jest-dom/vitest';

/**
 * jsdom implements neither of these, and both are required by code the app
 * legitimately uses:
 *
 *  - `ResizeObserver` is how Recharts' ResponsiveContainer measures its box.
 *  - `matchMedia` is read by anything checking `prefers-reduced-motion`.
 *
 * These are environment gaps, not stubs of our own behaviour, so polyfilling
 * them keeps the tests exercising the real components.
 */
class ResizeObserverStub implements ResizeObserver {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
}

if (!('ResizeObserver' in globalThis)) {
  globalThis.ResizeObserver = ResizeObserverStub as unknown as typeof ResizeObserver;
}

if (!window.matchMedia) {
  window.matchMedia = ((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia;
}

// Recharts needs a non-zero box to render; jsdom reports every element as 0x0.
Object.defineProperty(HTMLElement.prototype, 'offsetWidth', {
  configurable: true,
  value: 800,
});
Object.defineProperty(HTMLElement.prototype, 'offsetHeight', {
  configurable: true,
  value: 400,
});
