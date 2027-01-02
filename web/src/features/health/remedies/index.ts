'use client'

import dynamic from 'next/dynamic'

// Loaded when a finding is looked at: no page's first load carries it.
export const Remedies = dynamic(() => import('./Remedies'), { ssr: false })
