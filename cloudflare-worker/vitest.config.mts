import { cloudflareTest } from '@cloudflare/vitest-pool-workers';
import { defineConfig } from 'vitest/config';

// package.json overrides workerd to 1.20261217.1: it stores values up to 8 MB, as
// production is documented to. The engines that vitest-pool-workers ships, up to 0.23.0
// (workerd 1.20260815.1), stop at about 2 MB (measured 2026-12-26), so the largest relay
// frame could not be tested. Drop the override once the shipped engine is newer.
export default defineConfig({
  plugins: [
    cloudflareTest({
      // Load bindings (SIGNALING_ROOM DO, migrations) + main + compat date from the
      // real wrangler.toml so /pull tests hit the same binding topology as production.
      // Without this, env.SIGNALING_ROOM is undefined in the isolate.
      wrangler: { configPath: './wrangler.toml' },
      // nodejs_compat is required by the vitest-pool-workers harness only; it is NOT in
      // wrangler.toml because the production worker uses just WebCrypto + DO APIs.
      miniflare: { compatibilityFlags: ['nodejs_compat'] },
    }),
  ],
});
