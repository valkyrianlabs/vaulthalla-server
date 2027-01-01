'use client'

import React, { useEffect, useRef, useState } from 'react'
import { Button, type ButtonProps } from '@/components/ui/Button'
import { IconButton } from '@/components/ui/IconButton'
import { notify } from '@/components/ui/Toast'
import { CheckIcon, CopyIcon } from '@/components/ui/icons'

// The console's copy buttons: one confirmation, for a moment, whose check pops in. Nothing says "Copied" that wasn't.
const useCopy = (text: string) => {
  const [copied, setCopied] = useState(false)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
    } catch {
      notify.info('Copy it by hand', 'Clipboard access isn’t available here.')
      return
    }
    setCopied(true)
    clearTimeout(timer.current)
    timer.current = setTimeout(() => setCopied(false), 1600)
  }
  return [copied, () => void copy()] as const
}

const Copied = (props: React.SVGProps<SVGSVGElement>) => <CheckIcon {...props} className="animate-mark-in" />

// `label` names what is copied, where the words on the button don't.
export const CopyButton = ({ text, label, children = 'Copy', size = 'sm', ...props }: Omit<ButtonProps, 'onClick'> & { text: string; label?: string }) => {
  const [copied, copy] = useCopy(text)
  return (
    <>
      <Button size={size} aria-label={label} {...props} onClick={copy}>
        {copied ? <Copied aria-hidden /> : <CopyIcon aria-hidden />}
        {copied ? 'Copied' : children}
      </Button>
      <span className="sr-only" role="status">
        {copied ? 'Copied' : ''}
      </span>
    </>
  )
}

export const CopyIconButton = ({ text, label, ...props }: Omit<ButtonProps, 'size' | 'children' | 'onClick'> & { text: string; label: string }) => {
  const [copied, copy] = useCopy(text)
  return <IconButton {...props} label={copied ? 'Copied' : label} icon={copied ? Copied : CopyIcon} size="icon-sm" onClick={copy} />
}
