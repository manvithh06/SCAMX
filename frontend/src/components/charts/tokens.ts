/**
 * Chart colour tokens.
 *
 * These are deliberately NOT the same hexes as the `verdict` colours in
 * tailwind.config.js, and the difference is intentional:
 *
 *   - Text and badges use lighter steps, because they must clear text-contrast
 *     requirements against the navy surface as *ink*.
 *   - Chart *fills* use the steps below, which sit inside the lightness band a
 *     dark chart surface needs and clear a 3:1 fill contrast.
 *
 * Both sets were checked with the data-viz palette validator against the chart
 * surface (#0c1322). The chromatic three pass every check including CVD
 * separation on adjacent pairs; `unknown` is a deliberate neutral gray, since
 * INSUFFICIENT_EVIDENCE means "no reading", not "another category" - the one
 * place a chroma-floor failure is the correct outcome rather than a defect.
 *
 * Identity is never carried by colour alone anywhere in the dashboard: the
 * time series ships a legend, and every distribution is a labelled row.
 */
import type { Verdict } from '@/types/api';

// Colours are CSS custom properties, so every chart follows the active theme
// (light "paper" or dark "graphite") without re-rendering logic. SVG
// presentation attributes accept var() in all evergreen browsers.
const token = (name: string) => `rgb(var(--${name}))`;

export const CHART_SURFACE = token('elevated');

/** Verdict series fills: the same hues as the verdict ink, per theme. */
export const VERDICT_FILL: Record<Verdict, string> = {
  SAFE: token('safe'),
  SUSPICIOUS: token('suspicious'),
  DANGEROUS: token('dangerous'),
  INSUFFICIENT_EVIDENCE: token('unknown'),
};

/** Single hue for magnitude-only bars, where the row label carries identity. */
export const MAGNITUDE_FILL = token('n-300');

/** Recessive grid and axis ink. */
export const AXIS_INK = token('n-500');
export const GRID_INK = token('hairline');

/** Hover band behind a bar or point. */
export const CURSOR_FILL = 'rgb(var(--ink) / 0.04)';

/** Shared axis/tick styling so every chart reads as one system. */
export const AXIS_PROPS = {
  stroke: AXIS_INK,
  fontSize: 11,
  tickLine: false,
  axisLine: false,
} as const;

export const VERDICT_ORDER: Verdict[] = [
  'DANGEROUS',
  'SUSPICIOUS',
  'SAFE',
  'INSUFFICIENT_EVIDENCE',
];

export const VERDICT_SHORT: Record<Verdict, string> = {
  DANGEROUS: 'Dangerous',
  SUSPICIOUS: 'Suspicious',
  SAFE: 'Safe',
  INSUFFICIENT_EVIDENCE: 'Not enough evidence',
};
