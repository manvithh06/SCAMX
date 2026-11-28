/** @type {import('tailwindcss').Config} */

// Every colour resolves to a CSS variable holding RGB channels (see
// src/index.css), so one class list renders correctly in both the light
// "paper" theme and the dark "graphite" theme, and opacity modifiers such as
// `bg-brand-500/10` keep working.
const v = (name) => `rgb(var(--${name}) / <alpha-value>)`;
const scale = (prefix, steps) =>
  Object.fromEntries(steps.map((step) => [step, v(`${prefix}-${step}`)]));

const STEPS = [50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950];

export default {
  darkMode: ['class', '[data-theme="dark"]'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: v('canvas'),
        surface: v('surface'),
        elevated: v('elevated'),
        hairline: v('hairline'),
        rule: v('rule'),
        ink: v('ink'),
        paper: v('paper'),
        // The neutral ramp is semantic, not literal: `slate-100` is always
        // "primary text" and `slate-500` always "secondary text", whichever
        // theme is active. Warm neutrals, never blue-grey.
        slate: scale('n', STEPS),
        white: v('ink'),
        brand: scale('brand', [50, 100, 200, 300, 400, 500, 600, 700, 800, 900]),
        verdict: {
          safe: v('safe'),
          suspicious: v('suspicious'),
          dangerous: v('dangerous'),
          unknown: v('unknown'),
        },
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        // Display face: Archivo, a variable grotesque narrowed via font-stretch.
        display: ['"Archivo Variable"', 'Archivo', '"IBM Plex Sans"', 'system-ui', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      fontSize: {
        '2xs': ['0.6875rem', { lineHeight: '1rem', letterSpacing: '0.01em' }],
      },
      borderRadius: {
        lg: '0.375rem',
        xl: '0.5rem',
        '2xl': '0.75rem',
      },
      boxShadow: {
        panel: '0 1px 0 0 rgb(var(--shadow) / 0.04), 0 1px 3px 0 rgb(var(--shadow) / 0.05)',
        lift: '0 1px 0 0 rgb(var(--shadow) / 0.04), 0 12px 32px -12px rgb(var(--shadow) / 0.18)',
        glow: '0 0 0 1px rgb(var(--brand-500) / 0.25)',
      },
      keyframes: {
        'fade-up': {
          from: { opacity: '0', transform: 'translateY(4px)' },
          to: { opacity: '1', transform: 'translateY(0)' },
        },
        shimmer: {
          '100%': { transform: 'translateX(100%)' },
        },
        sweep: {
          '0%,100%': { opacity: '0.35' },
          '50%': { opacity: '1' },
        },
      },
      animation: {
        'fade-up': 'fade-up 0.4s cubic-bezier(0.2,0.8,0.2,1) both',
        shimmer: 'shimmer 1.8s infinite',
        sweep: 'sweep 2s ease-in-out infinite',
      },
    },
  },
  plugins: [],
};
