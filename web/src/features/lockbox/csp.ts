// Response hardening for the public `/lockbox` page (design/core/lockbox.md, "Web"), applied by middleware.ts. The page
// handles credentials typed by someone outside the organisation, so it gets the strictest policy the app can run under:
// nothing loads or connects anywhere but this origin, scripts run only from this origin or with the per-request nonce
// (Next.js stamps it on its own inline scripts when it finds it in the request's CSP header, which needs the page to
// render per request), no form can post anywhere, and the page can't be framed, cached, indexed or leak a Referer.
// Pure: see csp.test.ts. The host, socket-origin and nonce helpers are shared with the console policy (lib/csp.ts).

import { assertNonce, connectSources, makeNonce, type CspInput } from '../../lib/csp.ts'

export const LOCKBOX_PATH = '/lockbox'

export const isLockboxPath = (pathname: string) => pathname === LOCKBOX_PATH || pathname === `${LOCKBOX_PATH}/`

export const LOCKBOX_HEADERS: Readonly<Record<string, string>> = {
  'Cache-Control': 'no-store, max-age=0',
  'Referrer-Policy': 'no-referrer',
  'X-Robots-Tag': 'noindex, nofollow, noarchive',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin',
}

export { makeNonce }

export type LockboxCspInput = CspInput

export const lockboxCsp = ({ nonce, host, secure, wsOrigin, dev = false }: LockboxCspInput) => {
  assertNonce(nonce)
  const connect = connectSources({ host, secure, wsOrigin })
  return [
    "default-src 'none'",
    // Development only: React's dev build evaluates code for its stack frames, and the dev server injects styles.
    `script-src 'self' 'nonce-${nonce}'${dev ? " 'unsafe-eval'" : ''}`,
    `style-src 'self'${dev ? " 'unsafe-inline'" : ''}`,
    "img-src 'self'",
    "font-src 'self'",
    `connect-src ${connect.join(' ')}`,
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ')
}
