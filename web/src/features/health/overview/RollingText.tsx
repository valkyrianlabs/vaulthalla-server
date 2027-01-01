'use client'

import React, { useState } from 'react'
import { cn } from '@/util/cn'
import { rollParts } from '@/features/health/overview/roll'

// Text whose figures roll when the server reports another value, once, and are cyan for a moment. The first text just stands
// there, and so does one that is told again. The digit that leaves is a pseudo-element, so there is only ever one text to read.
export const RollingText = ({ text, className }: { text: string; className?: string }) => {
  const [seen, setSeen] = useState<{ text: string; was: string | null; turn: number }>({ text, was: null, turn: 0 })
  if (seen.text !== text) setSeen({ text, was: seen.text, turn: seen.turn + 1 })
  const roll = seen.was === null ? null : rollParts(seen.was, text)
  if (!roll)
    return (
      <span key={seen.turn} className={cn('tabular', seen.turn > 0 && 'animate-fade-in', className)}>
        {text}
      </span>
    )
  return (
    <span key={seen.turn} className={cn('animate-changed tabular', className)} data-rolling={roll.up ? 'up' : 'down'}>
      {roll.parts.map((part, i) =>
        part.was === null ?
          part.text
        : <span
            key={i}
            data-was={part.was}
            className={cn(
              'relative inline-block overflow-clip before:absolute before:inset-x-0 before:opacity-0 before:content-[attr(data-was)]',
              roll.up ? 'before:animate-digit-out-up' : 'before:animate-digit-out-down',
            )}>
            <span className={cn('inline-block', roll.up ? 'animate-digit-in-up' : 'animate-digit-in-down')}>{part.text}</span>
          </span>,
      )}
    </span>
  )
}
