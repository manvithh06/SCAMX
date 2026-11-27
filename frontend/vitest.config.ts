import { defineConfig, mergeConfig } from 'vitest/config';
import viteConfig from './vite.config';

// Kept separate from vite.config.ts because Vite's own UserConfig has no
// `test` key; merging here keeps the `@` alias and plugins in one place.
export default mergeConfig(
  viteConfig,
  defineConfig({
    test: {
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
      globals: true,
      css: false,
      restoreMocks: true,
    },
  }),
);
