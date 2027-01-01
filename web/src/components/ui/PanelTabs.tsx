'use client'

// Tabs whose panels are part of the page (Radix). For tabs that are links, see LinkTabs in Tabs.tsx.

import React from 'react'
import * as RT from '@radix-ui/react-tabs'
import { cn } from '@/util/cn'
import { listClass, tabClass, useOpenTabInView } from '@/components/ui/Tabs'

export const Tabs = RT.Root
export const TabsContent = ({ className, ...props }: React.ComponentPropsWithoutRef<typeof RT.Content>) => (
  <RT.Content className={cn('pt-5 focus:outline-none', className)} {...props} />
)
export const TabsList = ({ className, ...props }: React.ComponentPropsWithoutRef<typeof RT.List>) => (
  <RT.List ref={useOpenTabInView(null)} className={cn(listClass, className)} {...props} />
)
export const TabsTrigger = ({ className, ...props }: React.ComponentPropsWithoutRef<typeof RT.Trigger>) => (
  <RT.Trigger className={cn(tabClass, className)} {...props} />
)
