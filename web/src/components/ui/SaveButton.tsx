'use client'

import React, { useEffect, useState } from 'react'
import { cn } from '@/util/cn'
import { Button, type ButtonProps } from '@/components/ui/Button'
import { CheckIcon } from '@/components/ui/icons'

const HOLD = 1800
// The fresh answer that makes the form clean may come a moment after the save itself.
const GRACE = 1500

// The save button of a form: it can be pressed while something is unsaved, and once a save leaves nothing unsaved it says
// so where the press was made, for a moment. A save that failed leaves the form dirty and confirms nothing.
export const SaveButton = ({ dirty, loading = false, disabled, children, ...props }: ButtonProps & { dirty: boolean; loading?: boolean }) => {
  const [was, setWas] = useState(loading)
  const [phase, setPhase] = useState<'idle' | 'ended' | 'saved'>('idle')
  if (was !== loading) {
    setWas(loading)
    setPhase(loading ? 'idle' : 'ended')
  }
  if (phase === 'ended' && !dirty) setPhase('saved')
  if (phase === 'saved' && dirty) setPhase('idle')
  useEffect(() => {
    if (phase === 'idle') return
    const timer = setTimeout(() => setPhase('idle'), phase === 'saved' ? HOLD : GRACE)
    return () => clearTimeout(timer)
  }, [phase])
  const saved = phase === 'saved'
  return (
    <Button {...props} loading={loading} disabled={disabled || !dirty} className={cn('relative', props.className, saved && 'disabled:opacity-100')}>
      <span className={cn('inline-flex items-center gap-2', saved && 'opacity-0')}>{children}</span>
      {saved ?
        <span aria-hidden className="absolute inset-0 flex animate-pop-in items-center justify-center gap-1.5">
          <CheckIcon /> Saved
        </span>
      : null}
    </Button>
  )
}
