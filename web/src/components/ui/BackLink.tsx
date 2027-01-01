import React from 'react'
import Link from 'next/link'
import { ChevronLeftIcon } from '@/components/ui/icons'
import { cn } from '@/util/cn'

// The way up from a detail page, above its title: what is there, never just "Back".
export const BackLink = ({ href, children, className }: { href: string; children: React.ReactNode; className?: string }) => (
  <Link
    href={href}
    className={cn('group mb-3 -ml-1 flex w-fit max-w-full items-center gap-1 rounded-md py-0.5 pr-1.5 pl-1 text-sm text-fg-subtle transition-colors hover:text-fg', className)}>
    <ChevronLeftIcon className="size-3.5 shrink-0 transition-transform group-hover:-translate-x-0.5" aria-hidden />
    <span className="truncate">{children}</span>
  </Link>
)
