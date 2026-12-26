import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

// The largest relay frame can only be tested on an engine that stores values up to 8 MB, as
// production is documented to. workerd 1.20261216.1, which vitest-plugin 1.13.0 ships, does;
// 1.20260611.1 fails that test with SQLITE_TOOBIG (both measured 2026-12-26).
export default defineConfig({
  plugins: [
    cloudflareTest({
      // Load bindings (SIGNALING_ROOM DO, migrations) + main + compat date from the
      // real wrangler.toml so /pull tests hit the same binding topology as production.
      // Without this, env.SIGNALING_ROOM is undefined in the isolate.
      wrangler: { configPath: './wrangler.toml' },
      // nodejs_compat is required by the vitest-plugin harness only; it is NOT in
      // wrangler.toml because the production worker uses just WebCrypto + DO APIs.
      miniflare: { compatibilityFlags: ['nodejs_compat'] },
    }),
  ],
});
