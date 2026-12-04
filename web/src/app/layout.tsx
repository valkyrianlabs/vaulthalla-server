import React from 'react'
import type { Metadata, Viewport } from 'next'
import { connection } from 'next/server'
import { Geist, Geist_Mono } from 'next/font/google'
import '@/app/globals.css'

const geistSans = Geist({ variable: '--font-geist-sans', subsets: ['latin'] })
const geistMono = Geist_Mono({ variable: '--font-geist-mono', subsets: ['latin'] })

export const metadata: Metadata = {
  title: { default: 'Vaulthalla', template: '%s · Vaulthalla' },
  description: 'The Final Cloud',
}

export const viewport: Viewport = { themeColor: '#05080d', colorScheme: 'dark' }

// Every page renders per request, never prerendered: the content security policy (middleware.ts, src/lib/csp.ts) gives
// each response a fresh script nonce, and Next.js can stamp it only on scripts it renders for that request. A static
// page would carry no nonce and could not run.
export default async function RootLayout({ children }: { children: React.ReactNode }) {
  await connection()
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable}`}>
      <body>
        {children}
      </body>
    </html>
  )
}
