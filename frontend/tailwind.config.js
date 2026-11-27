/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // Deep navy ground. `canvas` is the page, `surface` panels, `elevated`
        // cards that sit on panels.
        canvas: '#070b14',
        surface: '#0c1322',
        elevated: '#111a2d',
        hairline: '#1c2740',
        // Teal/cyan accent, the product's primary.
        brand: {
          50: '#effdfa', 100: '#c8fdf2', 200: '#95f8e7', 300: '#5aebd8',
          400: '#2dd4bf', 500: '#14b8a6', 600: '#0d9488', 700: '#0f766e',
          800: '#115e59', 900: '#134e4a',
        },
        // Verdict palette. Chosen for contrast on the navy ground and
        // distinguishable without relying on hue alone (each pairs with an icon).
        verdict: {
          safe: '#34d399',
          suspicious: '#fbbf24',
          dangerous: '#fb7185',
          unknown: '#94a3b8',
        },
      },
      fontFamily: {
        sans: ['Inter var', 'Inter', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      fontSize: {
        '2xs': ['0.6875rem', { lineHeight: '1rem', letterSpacing: '0.02em' }],
      },
      boxShadow: {
        panel: '0 1px 0 0 rgba(255,255,255,0.04) inset, 0 8px 32px -12px rgba(0,0,0,0.6)',
        glow: '0 0 0 1px rgba(45,212,191,0.2), 0 8px 32px -8px rgba(45,212,191,0.18)',
      },
      backgroundImage: {
        'grid-faint':
          'linear-gradient(to right, rgba(255,255,255,0.025) 1px, transparent 1px), linear-gradient(to bottom, rgba(255,255,255,0.025) 1px, transparent 1px)',
        'brand-sheen':
          'radial-gradient(60% 50% at 50% 0%, rgba(45,212,191,0.12) 0%, transparent 70%)',
      },
      backgroundSize: { 'grid-faint': '44px 44px' },
      keyframes: {
        'fade-up': {
          from: { opacity: '0', transform: 'translateY(6px)' },
          to: { opacity: '1', transform: 'translateY(0)' },
        },
        shimmer: {
          '100%': { transform: 'translateX(100%)' },
        },
        'sweep': {
          '0%,100%': { opacity: '0.35' },
          '50%': { opacity: '1' },
        },
      },
      animation: {
        'fade-up': 'fade-up 0.35s cubic-bezier(0.16,1,0.3,1) both',
        shimmer: 'shimmer 1.8s infinite',
        sweep: 'sweep 2s ease-in-out infinite',
      },
    },
  },
  plugins: [],
};
