import React from 'react'
import { cn } from '@/util/cn'
import { toneClasses, type Tone } from '@/lib/tone'
import { ArrowsRotateIcon, CircleCheckIcon, CircleInfoIcon, CircleXmarkIcon, HelpCircleIcon, TriangleExclamationIcon } from '@/components/ui/icons'

// One shape per status: warning (triangle) and error (crossed circle) are told apart without their colours.
const ICON: Partial<Record<Tone, React.ComponentType<React.SVGProps<SVGSVGElement>>>> = {
  ok: CircleCheckIcon,
  info: CircleInfoIcon,
  warn: TriangleExclamationIcon,
  danger: CircleXmarkIcon,
  unknown: HelpCircleIcon,
}

export const hasStatusIcon = (tone: Tone) => tone in ICON

// The mark in front of a status word. The tones that aren't a status (accent, neutral) get a plain dot. `pulse`: still
// going on. Pass `label` only where no word stands beside it.
export const StatusIcon = ({ tone, pulse = false, label, className }: { tone: Tone; pulse?: boolean; label?: string; className?: string }) => {
  const t = toneClasses[tone]
  const Icon = tone === 'info' && pulse ? ArrowsRotateIcon : ICON[tone]
  const named = label ? ({ role: 'img', 'aria-label': label } as const) : ({ 'aria-hidden': true } as const)
  if (Icon) return <Icon {...named} className={cn('size-3.5 shrink-0', t.text, pulse && 'animate-pulse', className)} />
  return (
    <span {...named} className={cn('relative flex size-1.5 shrink-0', className)}>
      {pulse ? <span className={cn('absolute inline-flex size-full animate-ping rounded-full opacity-60', t.dot)} /> : null}
      <span className={cn('relative inline-flex size-full rounded-full', t.dot)} />
    </span>
  )
}
