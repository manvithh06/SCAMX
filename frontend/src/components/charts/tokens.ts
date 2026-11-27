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

export const CHART_SURFACE = '#0c1322';

/** Validated fill steps for verdict series. */
export const VERDICT_FILL: Record<Verdict, string> = {
  SAFE: '#199e70',
  SUSPICIOUS: '#c98500',
  DANGEROUS: '#d5213f',
  INSUFFICIENT_EVIDENCE: '#6b7280',
};

/** Single hue for magnitude-only bars, where the row label carries identity. */
export const MAGNITUDE_FILL = '#14b8a6';

/** Recessive grid and axis ink. */
export const AXIS_INK = '#64748b';
export const GRID_INK = '#1c2740';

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
