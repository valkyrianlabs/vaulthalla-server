'use client'

import React, { useEffect, useRef, useState } from 'react'
import Link from 'next/link'
import { PageHeader } from '@/components/ui/Panel'
import { EmptyState } from '@/components/ui/State'
import { MagnifyingGlassIcon } from '@/components/ui/icons'
import { changesOf, type Change } from '@/features/settings/changes'
import { useDraft, useHash } from '@/features/settings/draft'
import { GROUP_ICONS } from '@/features/settings/groupIcons'
import { groupById, GROUPS, placeOf, sectionsIn, sectionsOf, settingId, type GroupId, type SettingsGroup } from '@/features/settings/groups'
import type { JsonObject } from '@/features/settings/patch'
import { SaveBar } from '@/features/settings/SaveBar'
import type { SectionDef } from '@/features/settings/schema'
import { SectionPanel } from '@/features/settings/SectionPanel'
import { SettingsGate } from '@/features/settings/SettingsGate'

const item =
  'flex h-9 shrink-0 items-center gap-2.5 rounded-control px-3 text-sm whitespace-nowrap text-fg-subtle transition-colors hover:bg-surface-2 hover:text-fg aria-[current=page]:bg-surface-3 aria-[current=page]:text-fg [&_svg]:size-4'

const Changed = () => <span role="img" className="bg-accent size-1.5 shrink-0 rounded-full" aria-label="Has unsaved changes" />

// The groups: a rail beside the page, a row of tabs above it on a narrow window.
const Rail = ({ groups, here, sections, changes }: { groups: SettingsGroup[]; here: GroupId; sections: SectionDef[]; changes: Change[] }) => {
  const list = useRef<HTMLUListElement>(null)
  useEffect(() => {
    const row = list.current
    const now = row?.querySelector<HTMLElement>('[aria-current=page]')
    if (row && now) row.scrollLeft = now.offsetLeft - (row.clientWidth - now.offsetWidth) / 2
  }, [here])
  const changedIn = new Set(changes.map(c => c.setting.group.id))
  const changedSections = new Set(changes.map(c => c.setting.section.key))
  return (
    <nav aria-label="Settings groups" className="min-w-0">
      <ul
        ref={list}
        className="border-line scrollbar-thin relative flex gap-1 overflow-x-auto border-b pb-2 lg:sticky lg:top-18 lg:flex-col lg:overflow-visible lg:border-0 lg:pb-0">
        <li className="lg:border-line lg:mb-1 lg:border-b lg:pb-2">
          <Link href="/settings" className={item}>
            <MagnifyingGlassIcon aria-hidden />
            All settings
          </Link>
        </li>
        {groups.map(group => {
          const Icon = GROUP_ICONS[group.id]
          return (
            <li key={group.id}>
              <Link href={`/settings/${group.id}`} aria-current={group.id === here ? 'page' : undefined} className={item}>
                <Icon aria-hidden />
                <span className="lg:flex-1">{group.label}</span>
                {changedIn.has(group.id) ?
                  <Changed />
                : null}
              </Link>
              {group.id === here && sections.length > 1 ?
                <ul className="border-line my-1 ml-5 hidden space-y-0.5 border-l pl-2.5 lg:block">
                  {sections.map(s => (
                    <li key={s.key}>
                      <a
                        href={`#${s.key}`}
                        className="text-fg-subtle hover:bg-surface-2 hover:text-fg flex items-center justify-between gap-2 rounded-md px-2.5 py-1 text-[13px] transition-colors">
                        <span className="truncate">{s.label}</span>
                        {changedSections.has(s.key) ?
                          <Changed />
                        : null}
                      </a>
                    </li>
                  ))}
                </ul>
              : null}
            </li>
          )
        })}
      </ul>
    </nav>
  )
}

const MARKED_MS = 4000

// Goes to the section or setting in the address, and marks a setting for a moment.
const useTarget = (settings: JsonObject) => {
  const hash = useHash()
  const place = placeOf(hash, settings)
  const setting = place?.setting
  const section = place?.section
  const [marked, setMarked] = useState<string>()
  useEffect(() => {
    if (!section) return
    const element = document.getElementById(setting ? settingId(setting) : section)
    element?.scrollIntoView({ block: setting ? 'center' : 'start' })
    if (!setting) return
    // Not on a phone, where it would open the keyboard.
    if (window.matchMedia('(pointer: fine)').matches) element?.focus({ preventScroll: true })
    const on = setTimeout(() => setMarked(setting))
    const off = setTimeout(() => setMarked(undefined), MARKED_MS)
    return () => {
      clearTimeout(on)
      clearTimeout(off)
    }
  }, [hash, section, setting])
  return { target: setting, marked }
}

const Group = ({ group, settings }: { group: SettingsGroup; settings: JsonObject }) => {
  const { edits } = useDraft()
  const { target, marked } = useTarget(settings)
  const all = sectionsOf(settings)
  const sections = sectionsIn(group, all)
  const changes = changesOf(settings, edits)
  return (
    <div className="grid gap-5 lg:grid-cols-[14rem_minmax(0,1fr)] lg:gap-8">
      <Rail
        groups={GROUPS.filter(g => g.id === group.id || sectionsIn(g, all).length)}
        here={group.id}
        sections={sections}
        changes={changes}
      />
      <div className="min-w-0">
        <div className="animate-fade-in space-y-5">
          {sections.length ?
            sections.map(s => <SectionPanel key={s.key} section={s} settings={settings} target={target} highlighted={marked} />)
          : <EmptyState className="panel" title="Nothing to set here" description="This server has no settings of this kind." />}
        </div>
        <SaveBar settings={settings} changes={changes} here={group.id} />
      </div>
    </div>
  )
}

export const GroupPage = ({ id }: { id: string }) => {
  const group = groupById(id)
  if (!group) return null
  return (
    <>
      <PageHeader eyebrow="Settings" title={group.label} description={group.description} />
      <SettingsGate>{settings => <Group group={group} settings={settings} />}</SettingsGate>
    </>
  )
}
