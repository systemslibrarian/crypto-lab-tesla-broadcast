import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-tesla-broadcast/',
  plugins: [
    // The Challenge runs student Python in the page. Both files it needs are served
    // from this site: the Python runtime and the take-home kit built from python/.
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'tesla-broadcast-python-kit.zip',
      prefix: 'tesla-broadcast-python-kit',
    }),
  ],
  worker: { format: 'es' as const },
  build: { target: 'es2022' },
  test: { include: ['src/**/*.test.ts'] },
});
