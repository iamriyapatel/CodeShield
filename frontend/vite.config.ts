import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

/**
 * Fallback for hosts that ignore the headers in ../vercel.json. A meta tag can't
 * restrict the scan worker; only the response header on its script can.
 */
const contentSecurityPolicy: Plugin = {
  name: 'codeshield-csp',
  apply: 'build',
  transformIndexHtml: () => [{
    tag: 'meta',
    injectTo: 'head-prepend',
    attrs: {
      'http-equiv': 'Content-Security-Policy',
      content: "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'",
    },
  }],
};

export default defineConfig({
  plugins: [react(), contentSecurityPolicy],
  // Inlined files become data: URLs, which the policy blocks.
  build: { assetsInlineLimit: 0 },
  worker: {
    format: 'es',
    // vercel.json matches this file name.
    rollupOptions: { output: { entryFileNames: 'assets/scan-worker-[hash].js', inlineDynamicImports: true } },
  },
});
