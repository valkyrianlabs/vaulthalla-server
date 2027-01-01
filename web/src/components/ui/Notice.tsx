import React from 'react'
import { cn } from '@/util/cn'
import { toneClasses, type Tone } from '@/lib/tone'
import { StatusIcon } from '@/components/ui/StatusIcon'

type NoticeTone = Extract<Tone, 'warn' | 'danger' | 'info' | 'ok'>

// A message box about something that needs attention. The tone always brings its icon, so it never speaks by colour alone.
export const Notice = ({ tone = 'warn', className, children, ...props }: React.HTMLAttributes<HTMLDivElement> & { tone?: NoticeTone }) => {
  const t = toneClasses[tone]
  return (
    <div {...props} className={cn('flex items-start gap-2.5 rounded-control border px-3 py-2.5 text-sm', t.bg, t.border, t.text, className)}>
      <StatusIcon tone={tone} className="mt-0.5 size-4" />
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  )
}

// One line of the same kind inside other text: the icon, then the words.
export const StatusLine = ({ tone = 'warn', className, children, ...props }: React.HTMLAttributes<HTMLParagraphElement> & { tone?: NoticeTone }) => (
  <p {...props} className={cn('flex items-start gap-1.5', toneClasses[tone].text, className)}>
    <StatusIcon tone={tone} className="mt-[0.15em] size-[1.1em]" />
    <span className="min-w-0">{children}</span>
  </p>
)
