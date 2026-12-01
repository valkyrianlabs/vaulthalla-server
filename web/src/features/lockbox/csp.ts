// Response hardening for the public `/lockbox` page (design/core/lockbox.md, "Web"), applied by middleware.ts. The page
// handles credentials typed by someone outside the organisation, so it gets the strictest policy the app can run under:
// nothing loads or connects anywhere but this origin, scripts run only from this origin or with the per-request nonce
// (Next.js stamps it on its own inline scripts when it finds it in the request's CSP header, which needs the page to
// render per request), no form can post anywhere, and the page can't be framed, cached, indexed or leak a Referer.
// Pure: see csp.test.ts.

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

export const makeNonce = () => {
  const bytes = crypto.getRandomValues(new Uint8Array(18))
  return btoa(String.fromCharCode(...bytes))
}

// The Host header goes into the policy, so only a plain host[:port] is accepted (anything else could add directives).
const HOST = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$/

const wsOriginOf = (value: string | undefined) => {
  if (!value) return null
  try {
    const url = new URL(value)
    return url.protocol === 'ws:' || url.protocol === 'wss:' ? url.origin : null
  } catch {
    return null
  }
}

export interface LockboxCspInput {
  nonce: string
  // The host the browser used (Host, or X-Forwarded-Host behind a proxy) and whether it arrived over https.
  host: string | null
  secure: boolean
  // NEXT_PUBLIC_VAULTHALLA_WS_ORIGIN when the socket lives on another origin (development and e2e only).
  wsOrigin?: string
  dev?: boolean
}

export const lockboxCsp = ({ nonce, host, secure, wsOrigin, dev = false }: LockboxCspInput) => {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(nonce)) throw new Error('Invalid nonce')
  // 'self' covers ws(s) to the same host in CSP Level 3 browsers; the explicit origin covers older Safari.
  const connect = ["'self'"]
  if (host && HOST.test(host)) connect.push(`${secure ? 'wss' : 'ws'}://${host}`)
  const extra = wsOriginOf(wsOrigin)
  if (extra && !connect.includes(extra)) connect.push(extra)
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
