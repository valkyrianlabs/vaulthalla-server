import type { Metadata } from 'next'
import { connection } from 'next/server'
import { LockboxPage } from '@/features/lockbox/LockboxPage'

export const metadata: Metadata = {
  title: 'Secure request',
  robots: { index: false, follow: false, nocache: true },
  referrer: 'no-referrer',
}

// The token and the opener's public key live in the URL fragment (`/lockbox#<token>.<key>`): LockboxPage reads them in
// the browser. Rendered per request (never prerendered) so Next.js can put middleware's per-request CSP nonce on its
// scripts; a static page would carry no nonce and could not run under the route's policy.
export default async function Page() {
  await connection()
  return <LockboxPage />
}
