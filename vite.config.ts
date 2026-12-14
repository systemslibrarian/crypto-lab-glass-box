import { defineConfig, configDefaults } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// base must match the GitHub Pages project subpath:
// https://systemslibrarian.github.io/crypto-lab-glass-box/
export default defineConfig({
  base: '/crypto-lab-glass-box/',
  plugins: [
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'glass-box-python-kit.zip',
      prefix: 'glass-box-python-kit',
    }),
  ],
  worker: {
    // The lab's heavy work -- building 2,032 lookup tables, tracing hundreds of
    // encryptions and scoring 4,096 key hypotheses -- runs in a module worker.
    // `es` keeps the worker an ES module in the production bundle too, so the
    // `import` graph the unit tests exercise is the one that ships.
    format: 'es',
  },
  build: { target: 'es2022', sourcemap: true },
  test: {
    // Colocated unit tests only; keep the Playwright specs in e2e/ out of the
    // Vitest run so they are not collected as unit tests.
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
  },
});
