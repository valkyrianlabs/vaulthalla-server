'use client'

import React, { useEffect, useState } from 'react'
import Link from 'next/link'
import { cn } from '@/util/cn'
import { tierLabel } from '@/features/vaults/buckets/parts'

// Small pieces the progress and the copies cards share.

// This moment, once a second while something counts down.
export const useNow = (ticking: boolean) => {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!ticking) return
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [ticking])
  return now
}

// "AWS, Glacier Deep Archive": what people know a copy by. Its short name only where that doesn't tell two apart.
export const copyTitle = (remote: { name: string; provider: string | null; storage_tier: string | null }) =>
  [remote.provider ?? remote.name, remote.storage_tier ? tierLabel(remote.provider ?? undefined, remote.storage_tier) : null]
    .filter(Boolean)
    .join(', ')

// The vault's own Sync & cost tab.
export const VaultLink = ({ id, name }: { id: number; name: string }) => (
  <Link href={`/vaults/${id}/sync`} className="hover:text-accent-text">
    {name}
  </Link>
)

const FILL = {
  accent: 'bg-accent',
  moving: 'bg-accent/45',
  ok: 'bg-ok',
  // Striped: this server's own records say so, and nobody else.
  records: 'bg-[repeating-linear-gradient(115deg,color-mix(in_srgb,var(--ok)_60%,transparent)_0_4px,color-mix(in_srgb,var(--ok)_22%,transparent)_4px_8px)]',
} as const
export type BarPart = { percent: number; fill: keyof typeof FILL }

export const Bar = ({ parts, label, text, className }: { parts: BarPart[]; label: string; text: string; className?: string }) => (
  <div
    role="progressbar"
    aria-label={label}
    aria-valuemin={0}
    aria-valuemax={100}
    aria-valuenow={Math.floor(parts.reduce((sum, p) => sum + p.percent, 0))}
    aria-valuetext={text}
    className={cn('flex h-2 w-full overflow-hidden rounded-full bg-surface-3', className)}>
    {parts.map((part, i) => (
      <div key={i} className={cn('h-full transition-[width,background-color] duration-700 ease-linear motion-reduce:transition-none', FILL[part.fill])} style={{ width: `${part.percent}%` }} />
    ))}
  </div>
)

export const Swatch = ({ fill }: { fill: keyof typeof FILL }) => (
  <span className={cn('mr-1.5 inline-block h-1.5 w-5 rounded-full align-middle', FILL[fill])} aria-hidden />
)
