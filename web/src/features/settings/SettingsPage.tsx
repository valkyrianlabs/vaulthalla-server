'use client'

import React, { useEffect, useMemo } from 'react'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { useHelloCapability } from '@/lib/hello'
import { cn } from '@/util/cn'
import { Badge } from '@/components/ui/Badge'
import { Input } from '@/components/ui/Field'
import { PageHeader } from '@/components/ui/Panel'
import { ChevronRightIcon, ListIcon, MagnifyingGlassIcon } from '@/components/ui/icons'
import { useIsSuperAdmin } from '@/features/cost/queries'
import { changesOf, type Change } from '@/features/settings/changes'
import { useDraft, useHash } from '@/features/settings/draft'
import { GROUP_ICONS } from '@/features/settings/groupIcons'
import { GROUPS, placeOf, sectionsIn, sectionsOf, settingId, type SettingsGroup } from '@/features/settings/groups'
import type { JsonObject } from '@/features/settings/patch'
import { SaveBar } from '@/features/settings/SaveBar'
import { SECTIONS } from '@/features/settings/schema'
import { searchIndex, searchSettings, type Found } from '@/features/settings/search'
import { SettingsGate } from '@/features/settings/SettingsGate'

const card =
  'panel group flex h-full items-start gap-4 px-5 py-4 transition-colors duration-150 hover:border-accent-line hover:bg-surface-2 focus-visible:border-accent-line'
const tile = 'border-line bg-surface-2 grid size-10 shrink-0 place-items-center rounded-xl border [&_svg]:size-4.5'

const GroupCard = ({ group, changes }: { group: SettingsGroup; changes: Change[] }) => {
  const Icon = GROUP_ICONS[group.id]
  const changed = changes.filter(c => c.setting.group.id === group.id).length
  return (
    <Link href={`/settings/${group.id}`} className={card}>
      <span className={tile}>
        <Icon aria-hidden />
      </span>
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-center gap-2">
          <span className="text-fg text-[15px] font-semibold">{group.label}</span>
          {changed ?
            <Badge tone="info" dot className="h-5 px-2 text-[11px]">
              {changed} unsaved
            </Badge>
          : null}
        </span>
        <span className="text-fg-subtle mt-1 block text-sm">{group.description}</span>
      </span>
    </Link>
  )
}

const SHOWN = 20

const Results = ({ found, text }: { found: Found[]; text: string }) => (
  <section aria-label="Search results" className="animate-fade-in">
    <p role="status" className="text-fg-subtle mb-3 text-sm">
      {!found.length ?
        `Nothing matches “${text.trim()}”. Try another word, such as port, trash or price.`
      : found.length > SHOWN ?
        `The first ${SHOWN} of ${found.length} matches. One more word narrows it down.`
      : `${found.length} match${found.length === 1 ? '' : 'es'}`}
    </p>
    {found.length ?
      <ul className="panel divide-line divide-y overflow-hidden">
        {found.slice(0, SHOWN).map(result => (
          <li key={result.id}>
            <Link
              href={result.href}
              className="group hover:bg-surface-2 focus-visible:bg-surface-2 flex items-center gap-4 px-5 py-3 -outline-offset-2 transition-colors">
              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-baseline gap-x-2.5">
                  <span className="text-fg text-sm font-medium">{result.label}</span>
                  <span className="text-fg-subtle text-xs">{result.where.join(' › ')}</span>
                </span>
                {result.hint ?
                  <span className="text-fg-subtle mt-0.5 line-clamp-1 text-[13px]">{result.hint}</span>
                : null}
              </span>
              <ChevronRightIcon className="size-3 shrink-0 opacity-60 transition-opacity group-hover:opacity-100" aria-hidden />
            </Link>
          </li>
        ))}
      </ul>
    : null}
  </section>
)

const Landing = ({ settings }: { settings: JsonObject }) => {
  const router = useRouter()
  const { edits, search, setSearch } = useDraft()
  const index = useMemo(() => searchIndex(settings), [settings])
  const found = useMemo(() => searchSettings(index, search), [index, search])
  const changes = changesOf(settings, edits)

  // Everything was on this page once, and anchors to it (/settings#pricing) are in health remedies and other pages.
  const place = placeOf(useHash(), settings)
  const old = place ? `/settings/${place.group.id}` : null
  useEffect(() => {
    if (old) router.replace(`${old}${window.location.hash}`)
  }, [old, router])
  if (old) return null

  const sections = sectionsOf(settings)
  return (
    <>
      <form
        role="search"
        className="relative mb-6"
        onSubmit={event => {
          event.preventDefault()
          if (found[0]) router.push(found[0].href)
        }}>
        <MagnifyingGlassIcon aria-hidden className="pointer-events-none absolute top-1/2 left-4 size-4 -translate-y-1/2" />
        <Input
          type="search"
          value={search}
          onChange={event => setSearch(event.target.value)}
          aria-label="Search the settings"
          placeholder="Search every setting"
          autoComplete="off"
          spellCheck={false}
          className="h-12 pl-11 text-base"
        />
      </form>
      {search.trim() ?
        <Results found={found} text={search} />
      : <ul className="animate-fade-in grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
            {GROUPS.filter(g => sectionsIn(g, sections).length).map(g => (
              <li key={g.id}>
                <GroupCard group={g} changes={changes} />
              </li>
            ))}
          </ul>
      }
      <SaveBar settings={settings} changes={changes} />
    </>
  )
}

// Not part of what needs the settings: it asks the server for its own.
const StepByStepCard = () => {
  const stepByStep = useHelloCapability('settings.change', useIsSuperAdmin())
  const { search } = useDraft()
  // With an anchor of a section the page is about to go to its group.
  const anchor = useHash().slice(1)
  const leaving = anchor.startsWith(settingId('')) || SECTIONS.some(s => s.key === anchor)
  if (!stepByStep || search.trim() || leaving) return null
  return (
    <Link href="/settings/change" className={cn(card, 'animate-fade-in mt-4 h-auto items-center')}>
      <span className={tile}>
        <ListIcon aria-hidden />
      </span>
      <span className="min-w-0 flex-1">
        <span className="text-fg block text-[15px] font-semibold">Change something step by step</span>
        <span className="text-fg-subtle mt-1 block text-sm">
          Say what you want to change, and answer one question at a time.
        </span>
      </span>
      <ChevronRightIcon className="size-3.5 shrink-0" aria-hidden />
    </Link>
  )
}

export const SettingsPage = () => (
  // The save bar stays below the card, which is not in the gate.
  <div className="flex flex-col">
    <PageHeader
      title="Settings"
      description={
        <>
          How this server is set up. It is kept in{' '}
          <code className="text-fg-muted font-mono text-xs">/etc/vaulthalla/config.yaml</code>, and only the values you
          change are written.
        </>
      }
    />
    <SettingsGate>{settings => <Landing settings={settings} />}</SettingsGate>
    <StepByStepCard />
  </div>
)
