'use client'

// Tabs whose panels are part of the page (Radix). For tabs that are links, see LinkTabs in Tabs.tsx.

import React, { useLayoutEffect, useRef } from 'react'
import * as RT from '@radix-ui/react-tabs'
import { cn } from '@/util/cn'
import { arrive } from '@/components/ui/arrive'
import { listClass, tabClass, useOpenTabInView } from '@/components/ui/Tabs'

export const Tabs = RT.Root

// A panel comes from the side its tab lies on. The one that is open with the page just stands there.
const useSide = () => {
  const panel = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => {
    const el = panel.current
    if (!el) return
    const look = () => {
      if (el.dataset.state !== 'active') return
      const strip = document.getElementById(el.getAttribute('aria-labelledby') ?? '')?.closest<HTMLElement>('[role=tablist]')
      if (!strip) return
      const index = [...strip.querySelectorAll('[role=tab]')].findIndex(tab => tab.id === el.getAttribute('aria-labelledby'))
      const was = strip.dataset.at
      strip.dataset.at = String(index)
      if (was !== undefined && Number(was) !== index) arrive(el, index > Number(was) ? '14px 0' : '-14px 0')
    }
    look()
    const observer = new MutationObserver(look)
    observer.observe(el, { attributeFilter: ['data-state'] })
    return () => observer.disconnect()
  }, [])
  return panel
}

export const TabsContent = ({ className, ...props }: React.ComponentPropsWithoutRef<typeof RT.Content>) => (
  <RT.Content ref={useSide()} className={cn('pt-5 focus:outline-none', className)} {...props} />
)
export const TabsList = ({ className, ...props }: React.ComponentPropsWithoutRef<typeof RT.List>) => (
  <RT.List ref={useOpenTabInView(null)} className={cn(listClass, className)} {...props} />
)
export const TabsTrigger = ({ className, ...props }: React.ComponentPropsWithoutRef<typeof RT.Trigger>) => (
  <RT.Trigger className={cn(tabClass, className)} {...props} />
)
