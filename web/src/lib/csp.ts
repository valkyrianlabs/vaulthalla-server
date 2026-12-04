// Content-Security-Policy for every console page, applied per request by middleware.ts. The public `/lockbox` page has
// its own stricter policy (features/lockbox/csp.ts); the helpers here are shared by both.
//
// Scripts run only with the per-request nonce: Next.js reads it from the request's CSP header and stamps it on every
// script it renders, which needs the page to render per request (app/layout.tsx calls connection()). 'strict-dynamic'
// lets those scripts load the app's own chunks and the model viewer's Draco decoder script, and makes browsers ignore
// 'self' for scripts (it stays for browsers without CSP Level 3). 'wasm-unsafe-eval' allows compiling WebAssembly only
// (the model viewer's Draco and meshopt decoders, both bundled); it does not allow eval() or new Function().
// Styles keep 'unsafe-inline': React and the component library set style attributes, which nonces can't cover.
// Pure: see csp.test.ts.

export const makeNonce = () => {
  const bytes = crypto.getRandomValues(new Uint8Array(18))
  return btoa(String.fromCharCode(...bytes))
}

export const assertNonce = (nonce: string) => {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(nonce)) throw new Error('Invalid nonce')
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

export interface CspInput {
  nonce: string
  // The host the browser used (Host, or X-Forwarded-Host behind a proxy) and whether it arrived over https.
  host: string | null
  secure: boolean
  // NEXT_PUBLIC_VAULTHALLA_WS_ORIGIN when the socket lives on another origin (development and e2e only).
  wsOrigin?: string
  dev?: boolean
}

/** connect-src sources for the page's own origin and its socket. */
export const connectSources = ({ host, secure, wsOrigin }: Pick<CspInput, 'host' | 'secure' | 'wsOrigin'>) => {
  // 'self' covers ws(s) to the same host in CSP Level 3 browsers; the explicit origin covers older Safari.
  const connect = ["'self'"]
  if (host && HOST.test(host)) connect.push(`${secure ? 'wss' : 'ws'}://${host}`)
  const extra = wsOriginOf(wsOrigin)
  if (extra && !connect.includes(extra)) connect.push(extra)
  return connect
}

export const consoleCsp = ({ nonce, host, secure, wsOrigin, dev = false }: CspInput) => {
  assertNonce(nonce)
  return [
    "default-src 'self'",
    // Development only: React's dev build evaluates code for its stack frames.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic' 'wasm-unsafe-eval'${dev ? " 'unsafe-eval'" : ''}`,
    "style-src 'self' 'unsafe-inline'",
    // blob: previews (PDF pages, conflict images, model textures) and data: icons in the stylesheet.
    "img-src 'self' blob: data:",
    "font-src 'self'",
    // blob: the model viewer reads the files it was handed as object URLs.
    `connect-src ${[...connectSources({ host, secure, wsOrigin }), 'blob:'].join(' ')}`,
    "media-src 'self'",
    "worker-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ')
}
