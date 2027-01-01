import React from 'react'
import { cn } from '@/util/cn'
import { toneClasses, type Tone } from '@/lib/tone'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { RollingText } from '@/components/ui/RollingText'

// How many things wait behind a top-bar button and how serious they are, beside its icon. The button's name says it in words.
export const CountMark = ({ tone, count }: { tone: Tone; count: number }) => (
  <span className={cn('tabular inline-flex items-center gap-1 text-xs font-semibold [&_svg]:!size-3.5', toneClasses[tone].text)}>
    <StatusIcon key={tone} tone={tone} className="animate-mark-in" />
    <RollingText text={count > 9 ? '9+' : count} />
  </span>
)
