'use client'

import React from 'react'
import { usePins } from '@/features/health/overview/usePins'

// The place of the pinned trends while their chunk is on its way, as high as they will be. It also asks for the pins meanwhile, so
// the chunk and the answer come side by side.
export const PinsBones = () => {
  const { pins, ready } = usePins()
  if (!ready) return null
  return (
    <div aria-hidden data-testid="health-pins-bones">
      <div className="mb-2.5 min-h-8" />
      {pins.length ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {pins.map(id => (
            <div key={id} className="panel min-w-0 px-4 pt-3 pb-2">
              <div className="skeleton h-4 w-28" />
              <div className="mt-1.5 h-7" />
              <div className="skeleton h-[120px]" />
            </div>
          ))}
        </div>
      ) : null}
    </div>
  )
}
