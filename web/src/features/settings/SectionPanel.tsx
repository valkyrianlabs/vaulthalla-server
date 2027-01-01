'use client'

import React, { useId, useState } from 'react'
import dynamic from 'next/dynamic'
import Link from 'next/link'
import { cn } from '@/util/cn'
import { Panel } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { ArrowUpRightFromSquareIcon, ChevronRightIcon, TriangleExclamationIcon } from '@/components/ui/icons'
import { useDraft } from '@/features/settings/draft'
import { SettingField } from '@/features/settings/fields'
import { blocksFor, pathKey, settingId, type Block } from '@/features/settings/groups'
import { getAt, sameJson, type JsonObject } from '@/features/settings/patch'
import type { SectionDef } from '@/features/settings/schema'

const ServerTrashSettings = dynamic(() => import('@/features/trash/ServerTrashSettings'), { ssr: false })
const PricingSourcePanel = dynamic(
  () => import('@/features/pricing/PricingSourcePanel').then(m => m.PricingSourcePanel),
  { ssr: false },
)

const Heading = ({ children }: { children: React.ReactNode }) => (
  <h3 className="text-fg-muted mb-3 text-[13px] font-semibold tracking-wide uppercase">{children}</h3>
)

const Fields = ({ blocks, settings, highlighted }: { blocks: Block[]; settings: JsonObject; highlighted?: string }) => {
  const { edits, change } = useDraft()
  return blocks.map((block, i) => (
    <div key={`${pathKey(block.path)}:${block.label ?? ''}`} className={cn(block.label && i > 0 && 'border-line border-t pt-4')}>
      {block.label ?
        <Heading>{block.label}</Heading>
      : null}
      <div className="grid gap-4 sm:grid-cols-2">
        {block.fields.map(f => {
          const path = [...block.path, f.key]
          const key = pathKey(path)
          const before = getAt(settings, path)
          const made = edits[key]
          return (
            <SettingField
              key={key}
              id={settingId(key)}
              def={f}
              value={made ? made.value : before}
              changed={!!made && !sameJson(made.value, before)}
              highlighted={highlighted === key}
              onChange={value => change(path, value, before)}
            />
          )
        })}
      </div>
    </div>
  ))
}

const pick = (blocks: Block[], advanced: boolean) =>
  blocks.map(b => ({ ...b, fields: b.fields.filter(f => !!f.advanced === advanced) })).filter(b => b.fields.length)

const Advanced = ({ blocks, settings, target, highlighted }: { blocks: Block[]; settings: JsonObject; target?: string; highlighted?: string }) => {
  const id = useId()
  const { edits } = useDraft()
  const keys = blocks.flatMap(b => b.fields.map(f => pathKey([...b.path, f.key])))
  const changed = keys.filter(key => edits[key]).length
  const wanted = target && keys.includes(target) ? target : undefined
  const [open, setOpen] = useState(changed > 0 || !!wanted)
  // Opens for a setting somebody is led to, and can be closed again.
  const [led, setLed] = useState(wanted)
  if (wanted !== led) {
    setLed(wanted)
    if (wanted) setOpen(true)
  }
  return (
    <div className="border-line border-t pt-3">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
        className="text-fg-muted hover:text-fg -mx-2 flex items-center gap-2 rounded-md px-2 py-1 text-sm transition-colors">
        <ChevronRightIcon className={cn('size-3 transition-transform duration-200', open && 'rotate-90')} aria-hidden />
        Advanced
        <span className="text-fg-subtle text-xs">
          {keys.length} setting{keys.length === 1 ? '' : 's'}
          {changed ? `, ${changed} changed` : ''}
        </span>
      </button>
      <div id={id} hidden={!open} className="animate-fade-in space-y-5 pt-4">
        {open ?
          <Fields blocks={blocks} settings={settings} highlighted={highlighted} />
        : null}
      </div>
    </div>
  )
}

const Body = ({ section, settings, target, highlighted }: { section: SectionDef; settings: JsonObject; target?: string; highlighted?: string }) => {
  if (section.managedAt)
    return (
      <Button asChild variant="secondary" size="sm">
        <Link href={section.managedAt.href}>
          Manage in {section.managedAt.label}
          <ArrowUpRightFromSquareIcon aria-hidden />
        </Link>
      </Button>
    )
  if (section.panel) return <ServerTrashSettings />
  const blocks = blocksFor(section, settings)
  const main = pick(blocks, false)
  const advanced = pick(blocks, true)
  return (
    <div className="space-y-5">
      {section.key === 'pricing' ?
        <div>
          <Heading>Pricing source</Heading>
          <PricingSourcePanel />
        </div>
      : null}
      {section.warning ?
        <p className="rounded-control border-warn-line bg-warn-soft text-warn flex items-start gap-2 border px-3 py-2 text-sm">
          <TriangleExclamationIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
          {section.warning}
        </p>
      : null}
      {section.seeAlso ?
        <p className="text-fg-subtle text-sm">
          {section.seeAlso.text}{' '}
          <Link href={section.seeAlso.href} className="text-accent-text hover:underline">
            {section.seeAlso.label}
          </Link>
        </p>
      : null}
      <Fields blocks={main} settings={settings} highlighted={highlighted} />
      {advanced.length ?
        <Advanced blocks={advanced} settings={settings} target={target} highlighted={highlighted} />
      : null}
    </div>
  )
}

// One section of config.yaml: what people change, then the rest under "Advanced".
export const SectionPanel = ({
  section,
  settings,
  target,
  highlighted,
}: {
  section: SectionDef
  settings: JsonObject
  // The setting the address leads to, and the one marked now.
  target?: string
  highlighted?: string
}) => (
  <Panel
    id={section.key}
    className="scroll-mt-18"
    title={
      <span className="flex flex-wrap items-center gap-2">
        {section.label}
        {section.restart ?
          <Badge tone="neutral" className="h-5 px-2 text-[11px]">
            restart required
          </Badge>
        : null}
      </span>
    }
    description={
      <>
        {section.description}
        {section.applies ?
          <span className="text-fg-faint mt-0.5 block text-xs">{section.applies}</span>
        : null}
      </>
    }>
    <Body section={section} settings={settings} target={target} highlighted={highlighted} />
  </Panel>
)
