'use client'

import { Toaster as Sonner } from 'sonner'
import { DrawnCheck } from '@/components/ui/DrawnCheck'

// Above a bar that stands at the bottom of a page (globals.css, --toasts): what was saved doesn't lie on the button for the next time.
export const Toaster = () => (
  <Sonner
    theme="dark"
    position="bottom-right"
    gap={8}
    offset={{ bottom: 'var(--toasts)' }}
    mobileOffset={{ bottom: 'var(--toasts)' }}
    icons={{ success: <DrawnCheck className="size-5" /> }}
    toastOptions={{
      classNames: {
        toast: 'glass-strong !rounded-card !border-line-strong !bg-overlay !text-fg !shadow-[var(--shadow-pop)]',
        description: '!text-fg-subtle',
        actionButton: '!bg-accent !text-accent-ink',
        error: '!border-danger-line [&_[data-icon]]:text-danger',
        success: '!border-ok-line [&_[data-icon]]:text-ok',
      },
    }}
  />
)
