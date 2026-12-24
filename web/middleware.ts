import { NextRequest, NextResponse } from 'next/server'
import { parseLegacySharePath, shareHref } from './src/features/share/shareLocation.ts'
import { LOCKBOX_HEADERS, isLockboxPath, lockboxCsp } from './src/features/lockbox/csp.ts'
import { consoleCsp, makeNonce, type CspInput } from './src/lib/csp.ts'

export const config = {
  matcher: ['/((?!api|_next|favicon.ico|robots.txt|sitemap.xml).*)'],
}

const PUBLIC_PATH_PREFIXES = ['/login', '/share', '/gift', '/lockbox']
const PUBLIC_FILES = new Set(['/favicon.ico', '/robots.txt', '/sitemap.xml'])
const STATIC_ASSET_PATTERN = /\.(?:avif|css|gif|ico|jpeg|jpg|js|json|map|png|svg|txt|webmanifest|webp|woff|woff2)$/i

const isPublic = (req: NextRequest) => {
  const { pathname } = req.nextUrl
  if (PUBLIC_FILES.has(pathname)) return true
  if (pathname.startsWith('/_next') || pathname.startsWith('/api')) return true
  if (PUBLIC_PATH_PREFIXES.some(path => pathname === path || pathname.startsWith(`${path}/`))) return true
  return STATIC_ASSET_PATTERN.test(pathname)
}

const redirectToLogin = (req: NextRequest) => {
  const redir = new URL('/login', req.url)
  redir.searchParams.set('next', req.nextUrl.pathname + req.nextUrl.search)
  return NextResponse.redirect(redir)
}

// Presence only: no refresh cookie means login. Whether the cookie is still valid is the websocket session gate's
// call (SessionGate → auth.refresh), which sends a refused session to /login and shows its reconnect state when the
// daemon is down. Pages carry no data (everything loads over the socket after the gate), so there is nothing to
// protect here, and an upstream check per navigation only added a round trip (#171).

// Every page runs under a per-request CSP with a fresh script nonce: the public Lockbox page (design/core/lockbox.md,
// "Web") under its own strict one (src/features/lockbox/csp.ts), every other page under the console's
// (src/lib/csp.ts). The policy goes on the request too: Next.js reads the nonce from the request's CSP header and stamps
// it on the scripts it renders. Pages render per request (app/layout.tsx), so every response has a fresh nonce.
// next.config.ts sends no CSP for the paths this middleware runs on, so this is each page's only CSP from Next.js.
const policyInput = (req: NextRequest): CspInput => {
  const host = req.headers.get('x-forwarded-host') ?? req.headers.get('host')
  const proto = req.headers.get('x-forwarded-proto') ?? req.nextUrl.protocol.replace(/:$/, '')
  return {
    nonce: makeNonce(),
    host,
    secure: proto === 'https',
    wsOrigin: process.env.NEXT_PUBLIC_VAULTHALLA_WS_ORIGIN,
    dev: process.env.NODE_ENV === 'development',
  }
}

const withPolicy = (req: NextRequest, csp: string) => {
  const headers = new Headers(req.headers)
  headers.set('Content-Security-Policy', csp)
  const res = NextResponse.next({ request: { headers } })
  res.headers.set('Content-Security-Policy', csp)
  return res
}

const lockboxResponse = (req: NextRequest) => {
  const res = withPolicy(req, lockboxCsp(policyInput(req)))
  for (const [name, value] of Object.entries(LOCKBOX_HEADERS)) res.headers.set(name, value)
  return res
}

export function middleware(req: NextRequest) {
  if (isLockboxPath(req.nextUrl.pathname)) return lockboxResponse(req)
  // Links issued before #327 put the share token (and folder names) in the path, where access logs and `Referer`
  // see them. Answer them with one redirect to the fragment form, which never leaves the browser again.
  if (req.nextUrl.pathname.startsWith('/share/')) {
    const location = parseLegacySharePath(req.nextUrl.pathname)
    const target = new URL(location ? shareHref(location) : '/share', req.url)
    const res = NextResponse.redirect(target, 308)
    res.headers.set('Referrer-Policy', 'no-referrer')
    res.headers.set('Cache-Control', 'no-store')
    return res
  }
  if (isPublic(req) || req.cookies.get('refresh')?.value) return withPolicy(req, consoleCsp(policyInput(req)))
  return redirectToLogin(req)
}
