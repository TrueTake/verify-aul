import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['src/**/*.test.ts', 'scripts/**/*.test.ts'],
    environment: 'node',
    setupFiles: ['src/__test-utils__/vitest-setup.ts'],
    globals: false,
    // Tests rely on WebCrypto (globalThis.crypto.subtle), available in Node 20+
    // via the built-in crypto.webcrypto binding. No polyfill needed.
  },
});
