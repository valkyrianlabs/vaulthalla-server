- Web console: every page sends a per-request Content-Security-Policy from middleware.ts (src/lib/csp.ts): script-src
  'self' 'nonce-…' 'strict-dynamic' 'wasm-unsafe-eval', object-src 'none', base-uri 'self', form-action 'self',
  frame-ancestors 'none', connect-src limited to the page's origin and its socket. The root layout renders per request
  so Next.js can stamp the nonce; next.config.ts sends frame-ancestors only for paths the middleware skips.
