import React from 'react'
import { cn } from '@/util/cn'
import { toneClasses, type Tone } from '@/lib/tone'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { Changing } from '@/components/ui/Changing'

// How many things wait behind a top-bar button and how serious they are, beside its icon. The button's name says it in words.
export const CountMark = ({ tone, count }: { tone: Tone; count: number }) => (
  <span className={cn('tabular inline-flex items-center gap-1 text-xs font-semibold [&_svg]:!size-3.5', toneClasses[tone].text)}>
    <StatusIcon tone={tone} />
    <Changing>{count > 9 ? '9+' : count}</Changing>
  </span>
)
