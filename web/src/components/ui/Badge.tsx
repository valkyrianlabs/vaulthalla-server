import React from 'react'
import { cn } from '@/util/cn'
import { severityLabel, severityTone, toneClasses, type Tone } from '@/lib/tone'
import { StatusIcon, hasStatusIcon } from '@/components/ui/StatusIcon'

// A status tone always brings its icon, so a badge never says it by colour alone. `dot` is for the tones without one
// (accent, neutral); `icon` replaces the tone's own.
export const Badge = ({
  tone = 'neutral',
  children,
  className,
  dot = false,
  pulse = false,
  icon: Icon,
  title,
}: {
  tone?: Tone
  children: React.ReactNode
  className?: string
  dot?: boolean
  pulse?: boolean
  icon?: React.ComponentType<React.SVGProps<SVGSVGElement>>
  title?: string
}) => {
  const t = toneClasses[tone]
  return (
    <span
      title={title}
      className={cn(
        'inline-flex h-6 max-w-full items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium whitespace-nowrap transition-colors duration-slow [&_svg]:text-inherit',
        t.bg,
        t.border,
        t.text,
        className,
      )}>
      {Icon ? <Icon className="size-3.5 shrink-0" aria-hidden /> : dot || hasStatusIcon(tone) ? <StatusIcon tone={tone} pulse={pulse} /> : null}
      <span className="truncate">{children}</span>
    </span>
  )
}

// A backend severity, rendered as-is. Missing severity is "Unknown", never healthy.
export const SeverityBadge = ({ severity, label, className }: { severity?: string | null; label?: string; className?: string }) => (
  <Badge tone={severityTone(severity)} dot className={className}>
    {label ?? severityLabel(severity)}
  </Badge>
)

export const Kbd = ({ children, className }: { children: React.ReactNode; className?: string }) => (
  <kbd
    className={cn(
      'inline-flex h-5 min-w-5 items-center justify-center rounded border border-line-strong bg-surface-2 px-1 font-mono text-[11px] text-fg-subtle',
      className,
    )}>
    {children}
  </kbd>
)
