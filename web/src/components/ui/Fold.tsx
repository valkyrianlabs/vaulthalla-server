'use client'

import React, { useState } from 'react'
import { cn } from '@/util/cn'

// What unrolls below its button and rolls up again. What is in it is only there while it is open or closing.
export const Fold = ({ open, id, className, children }: { open: boolean; id?: string; className?: string; children: React.ReactNode }) => {
  const [was, setWas] = useState(open)
  const [moving, setMoving] = useState(false)
  if (was !== open) {
    setWas(open)
    setMoving(true)
  }
  return (
    <div
      id={id}
      inert={!open}
      onTransitionEnd={event => event.target === event.currentTarget && setMoving(false)}
      className={cn('grid transition-[grid-template-rows,opacity] duration-base ease-enter', open ? 'grid-rows-[1fr]' : 'grid-rows-[0fr] opacity-0')}>
      {/* Cut off only on the way: a tooltip or a focus ring at the edge is whole. */}
      <div className={cn('min-h-0 min-w-0', (moving || !open) && 'overflow-clip')}>{open || moving ? <div className={className}>{children}</div> : null}</div>
    </div>
  )
}
