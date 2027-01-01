import React from 'react'
import { cn } from '@/util/cn'

// Something came to a good end just now: the check draws itself, once.
export const DrawnCheck = ({ className }: { className?: string }) => (
  <svg viewBox="0 0 24 24" className={cn('shrink-0 text-ok', className)} fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
    <circle cx="12" cy="12" r="9" pathLength={1} strokeDasharray={1} className="origin-center -rotate-90 animate-draw" />
    <path d="M8 12.5l3 3 5-6" pathLength={1} strokeDasharray={1} className="animate-draw [animation-delay:260ms]" />
  </svg>
)
