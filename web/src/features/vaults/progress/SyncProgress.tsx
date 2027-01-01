'use client'

import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { cn } from '@/util/cn'
import { Badge } from '@/components/ui/Badge'
import { DrawnCheck } from '@/components/ui/DrawnCheck'
import { ENTER, reducedMotion } from '@/components/ui/arrive'
import { RollingText } from '@/components/ui/RollingText'
import { StatusLine } from '@/components/ui/Notice'
import { Panel } from '@/components/ui/Panel'
import { formatBytes, formatInt, formatTime } from '@/lib/format'
import { useVaultProgress } from '@/features/vaults/progress/push'
import { RUN_TONE, RUN_WORD } from '@/features/vaults/sync/runs/model'
import { Bar, copyTitle, useNow, VaultLink } from '@/features/vaults/progress/parts'
import {
  aloneText,
  fileName,
  filePercent,
  files,
  finishedRounds,
  nextText,
  retryText,
  roundBar,
  roundPercent,
  roundState,
  timeLeft,
  vaultRounds,
  wholePercent,
  type RemoteProgress,
  type SyncFile,
  type SyncPass,
  type VaultProgress,
  type VaultRound,
} from '@/features/vaults/progress/model'

// The rounds that run now, one card for each bucket, and the last round's failures until a later one settles them.
const SyncProgress = ({ vaultId }: { vaultId: number }) => {
  const { query, live } = useVaultProgress(vaultId)
  const data = query.data
  return data?.vault ? <Rounds vaults={[data.vault]} serverNow={data.now} at={query.dataUpdatedAt} live={live} /> : null
}

const keyOf = (round: VaultRound) => `${round.vault.vault_id}-${round.remote.remote_id}`

// A round that is over says how it ended for a moment before its card closes.
const HOLD_MS = 2_600
const CLOSE_MS = 320

// A card on its way out: where it stood, and `over` when it still has something to say. One the server has nothing more to say of
// closes at once, as it was.
interface Leaving {
  round: VaultRound
  over: boolean
  index: number
}
const useLeaving = (vaults: VaultProgress[], rounds: VaultRound[]) => {
  const ids = rounds.map(r => `${keyOf(r)}/${r.pass.run}`).join()
  const [seen, setSeen] = useState({ ids, rounds })
  const [leaving, setLeaving] = useState<Leaving[]>([])
  if (seen.ids !== ids) {
    setSeen({ ids, rounds })
    const shown = new Set(rounds.map(keyOf))
    const over = new Map(finishedRounds(seen.rounds.filter(r => r.pass === r.remote.running), vaults).map(r => [keyOf(r), r]))
    const gone = seen.rounds.flatMap((r, index): Leaving[] => {
      const ended = over.get(keyOf(r))
      return shown.has(keyOf(r)) ? [] : [{ round: ended ?? r, over: ended !== undefined, index }]
    })
    if (gone.length || leaving.some(l => shown.has(keyOf(l.round)))) setLeaving([...leaving.filter(l => !shown.has(keyOf(l.round))), ...gone])
  } else if (seen.rounds !== rounds) setSeen({ ids, rounds })
  return [leaving, (gone: Leaving) => setLeaving(now => now.filter(l => l !== gone))] as const
}

// `named`: rounds of several vaults, so each says whose it is. `serverNow`: the server's clock when the answer came, `at`.
// `live`: the server answers. Without it nobody knows whether a round still runs.
export const Rounds = ({ vaults, serverNow, at, live, named = false }: { vaults: VaultProgress[]; serverNow: number; at: number; live: boolean; named?: boolean }) => {
  const rounds = useMemo(() => vaultRounds(vaults), [vaults])
  const [leaving, drop] = useLeaving(vaults, rounds)
  const now = useNow(rounds.length > 0 && live)
  // What is there when the page opens just stands there; a round that begins later makes its room.
  const opened = useRef(false)
  useEffect(() => void (opened.current = true), [])
  if (!rounds.length && !leaving.length) return null
  // The server's clock against this one: every time in the answer is the server's.
  const skew = serverNow - at / 1000
  const cards: { round: VaultRound; out: Leaving | null }[] = rounds.map(round => ({ round, out: null }))
  for (const out of leaving) cards.splice(Math.min(out.index, cards.length), 0, { round: out.round, out })
  return (
    // The space below is the cards' own, so it closes with the last one.
    <div className="mb-0" data-testid="sync-progress">
      {cards.map(({ round, out }) => {
        const { vault, remote, pass } = round
        const props = { remote, pass, skew, now, live, heard: at, whose: named ? <VaultLink id={vault.vault_id} name={vault.vault_name} /> : undefined }
        return (
          <Place key={keyOf(round)} opened={opened} hold={out?.over ? HOLD_MS : 0} gone={out && (() => drop(out))}>
            {out?.over ? <OverRound {...props} /> : pass === remote.running ? <RunningRound {...props} /> : <EndedRound {...props} />}
          </Place>
        )
      })}
    </div>
  )
}

// A card takes its space as it comes and gives it back as it goes.
// `gone`: what to do once it is closed; `hold`: how long it waits before that.
const Place = ({ gone, hold, opened, children }: { gone: (() => void) | null; hold: number; opened: React.RefObject<boolean>; children: React.ReactNode }) => {
  const [closing, setClosing] = useState(false)
  const over = gone !== null
  const card = useRef<HTMLDivElement>(null)
  const height = useRef(0)
  const wasOver = useRef(over)
  const place = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => {
    if (!opened.current || reducedMotion()) return
    place.current?.animate([{ height: '0px', opacity: 0, overflow: 'clip' }, { height: `${card.current?.offsetHeight}px`, overflow: 'clip' }], { duration: CLOSE_MS, easing: ENTER })
  }, [opened])
  // A finished round is a shorter card: it shrinks to that, and what is below comes along.
  useLayoutEffect(() => {
    const el = card.current
    if (!el) return
    const before = height.current
    height.current = el.offsetHeight
    if (wasOver.current !== over && before && !reducedMotion()) el.animate([{ height: `${before}px`, overflow: 'clip' }, { height: `${el.offsetHeight}px`, overflow: 'clip' }], { duration: CLOSE_MS, easing: ENTER })
    wasOver.current = over
  })
  useEffect(() => {
    if (!over) return setClosing(false)
    const close = setTimeout(() => setClosing(true), hold)
    const leave = setTimeout(() => gone?.(), hold + CLOSE_MS)
    return () => {
      clearTimeout(close)
      clearTimeout(leave)
    }
    // Once per round that finished; `gone` is a new function on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [over])
  return (
    <div className={cn('grid transition-[grid-template-rows,opacity] duration-slow ease-enter', closing ? 'grid-rows-[0fr] opacity-0' : 'grid-rows-[1fr]')}>
      <div ref={place} className={cn('min-h-0 min-w-0', closing && 'overflow-hidden')}>
        <div ref={card} className="pb-4">{children}</div>
      </div>
    </div>
  )
}

interface RoundProps {
  remote: RemoteProgress
  pass: SyncPass
  skew: number
  now: number
  live: boolean
  // When the server said this, by this machine's clock.
  heard: number
  whose?: React.ReactNode
}

const overPercent = (pass: SyncPass) => (pass.status === 'success' ? 100 : roundPercent(pass))

// Nobody says any more how it goes.
const AWAY = { label: 'Unknown', tone: 'unknown', pulse: false } as const

const RunningRound = ({ remote, pass, skew, now, live, heard, whose }: RoundProps) => {
  const state = live ? roundState(pass, now / 1000 + skew) : AWAY
  const percent = roundPercent(pass)
  const bar = roundBar(pass)
  const left = live ? timeLeft(pass.time_left) : null
  const why = aloneText(pass)
  const failures = pass.failed.files ? pass.failures : (remote.last?.failures ?? [])
  return (
    <Panel
      title={
        <>
          {whose ?? 'Syncing'} <span className="font-normal text-fg-subtle">{whose ? 'to' : 'with'} {copyTitle(remote)}</span>
        </>
      }
      actions={
        <Badge tone={state.tone} dot pulse={state.pulse}>
          {state.label}
        </Badge>
      }>
      <div className="flex flex-wrap items-end justify-between gap-x-7 gap-y-3 tabular">
        <div className="flex items-end gap-5">
          <p className="text-5xl leading-none font-semibold tracking-tight text-fg">
            <RollingText quiet text={Math.floor(percent)} />
            <span className="ml-0.5 text-2xl text-fg-subtle">%</span>
          </p>
          <div className="text-sm">
            {pass.total.bytes ?
              <p className="text-fg">
                {formatBytes(pass.bytes_moved)} of {formatBytes(pass.total.bytes)}
              </p>
            : null}
            <p className="text-fg-subtle">
              {pass.total.files ? `${formatInt(pass.done.files)} of ${files(pass.total.files)}` : `${formatInt(pass.removals_done)} of ${formatInt(pass.removals)} deleted`}
            </p>
          </div>
        </div>
        <div className="text-sm sm:text-right">
          <p className="text-base font-semibold text-fg">{!live ? 'Can’t reach the server' : left ?? (pass.active.length || pass.active_hidden ? 'Measuring the speed' : 'Nothing is moving')}</p>
          <p className="text-fg-subtle">{!live ? `As of ${formatTime(heard)}` : pass.bytes_per_second === null ? 'No data in the last half minute' : `${formatBytes(pass.bytes_per_second)}/s now`}</p>
        </div>
      </div>
      <Bar
        className="mt-3.5 h-2.5"
        label={`Sync with ${copyTitle(remote)}`}
        text={`${wholePercent(percent)}${left ? `, ${left}` : ''}`}
        parts={[
          { percent: bar.done, fill: 'accent' },
          { percent: bar.moving, fill: 'moving' },
        ]}
      />
      {why ? <p className="mt-2.5 text-sm text-fg-subtle">{why}</p> : null}

      {pass.active.length || pass.active_hidden || failures.length ?
        <ul className="mt-4 divide-y divide-line/60 border-t border-line/60">
          {pass.active.map((file, i) => (
            <MovingFile key={`${file.file_id ?? file.path}-${i}`} file={file} skew={skew} now={now} />
          ))}
          {pass.active_hidden ?
            <li className="py-2.5 text-sm text-fg-subtle">
              {files(pass.active_hidden)} {pass.active_hidden === 1 ? 'is' : 'are'} moving that you can’t see
            </li>
          : null}
          {failures.map((file, i) => (
            <FailedFile key={`${file.file_id ?? file.path}-${i}`} file={file} earlier={!pass.failed.files} />
          ))}
        </ul>
      : null}

      <Footer>
        {pass.waiting.files ?
          <span>
            <b className="font-semibold text-fg">{files(pass.waiting.files)}</b> waiting, {formatBytes(pass.waiting.bytes)}
          </span>
        : null}
        {pass.failed.files ?
          <span>
            <b className="font-semibold text-danger">{formatInt(pass.failed.files)} failed</b> so far
          </span>
        : null}
        {pass.removals && pass.total.files ?
          <span>
            {formatInt(pass.removals_done)} of {formatInt(pass.removals)} deletions
          </span>
        : null}
        <span>Started {formatTime(pass.started_at)}</span>
        {live ? <span>{nextText(remote.next, remote.state, skew, now)}</span> : null}
      </Footer>
    </Panel>
  )
}

const OverRound = ({ remote, pass, skew, now, whose }: RoundProps) => (
  <Panel
    title={
      <>
        {whose ?? 'Last round'} <span className="font-normal text-fg-subtle">{whose ? 'to' : 'with'} {copyTitle(remote)}</span>
      </>
    }
    actions={
      pass.status === 'success' ?
        <span role="status" className="inline-flex items-center gap-2 text-sm font-medium text-ok">
          <DrawnCheck className="size-5" />
          {RUN_WORD.success}
        </span>
      : <span role="status">
          <Badge tone={RUN_TONE[pass.status]} dot>
            {RUN_WORD[pass.status]}
          </Badge>
        </span>
    }>
    <Bar
      className="h-2.5"
      label={`Sync with ${copyTitle(remote)}`}
      text={wholePercent(overPercent(pass))}
      parts={[{ percent: overPercent(pass), fill: pass.status === 'success' ? 'ok' : 'accent' }]}
    />
    <Footer>
      {pass.total.bytes ? <span>{pass.status === 'success' ? '' : `${formatBytes(pass.bytes_moved)} of `}{formatBytes(pass.total.bytes)}</span> : null}
      {pass.total.files ? <span>{pass.status === 'success' ? '' : `${formatInt(pass.done.files)} of `}{files(pass.total.files)}</span> : null}
      {pass.ended_at ? <span>Ended {formatTime(pass.ended_at)}</span> : null}
      <span>{nextText(remote.next, remote.state, skew, now)}</span>
    </Footer>
  </Panel>
)

const EndedRound = ({ remote, pass, skew, now, whose }: RoundProps) => (
  <Panel
    title={
      <>
        {whose ?? 'Last round'} <span className="font-normal text-fg-subtle">{whose ? 'to' : 'with'} {copyTitle(remote)}</span>
      </>
    }
    description={whose ? 'Not everything went in the last round.' : undefined}
    actions={
      <Badge tone="danger" dot>
        {formatInt(pass.failed.files)} failed
      </Badge>
    }>
    {pass.failures.length ?
      <ul className="divide-y divide-line/60">
        {pass.failures.map((file, i) => (
          <FailedFile key={`${file.file_id ?? file.path}-${i}`} file={file} earlier={false} />
        ))}
      </ul>
    : <p className="text-sm text-fg-subtle">{files(pass.failed.files)} could not be synced.</p>}
    {pass.failures.length && pass.failures.length < pass.failed.files ?
      <p className="mt-2 text-sm text-fg-subtle">and {formatInt(pass.failed.files - pass.failures.length)} more</p>
    : null}
    <Footer>
      {pass.ended_at ? <span>Ended {formatTime(pass.ended_at)}</span> : null}
      <span>{nextText(remote.next, remote.state, skew, now)}</span>
    </Footer>
  </Panel>
)

const Footer = ({ children }: { children: React.ReactNode }) => (
  <p className="mt-3.5 flex flex-wrap gap-x-5 gap-y-1 border-t border-line/60 pt-3.5 text-sm text-fg-muted tabular">{children}</p>
)

const MovingFile = ({ file, skew, now }: { file: SyncFile; skew: number; now: number }) => {
  const retry = retryText(file, skew, now)
  const percent = filePercent(file)
  const fetching = file.bytes_fetched !== null && file.bytes_done === 0
  const amount = fetching ? (file.bytes_fetched ?? 0) : file.bytes_done
  return (
    <li className="py-2.5">
      <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1.5 text-sm lg:grid-cols-[minmax(0,1.5fr)_minmax(5rem,1fr)_9.5rem_5.5rem]">
        <span className="truncate text-fg" title={file.path}>
          {fileName(file.path)}
        </span>
        <Bar
          className="order-last col-span-2 h-1 lg:order-none lg:col-span-1"
          label={fileName(file.path)}
          text={wholePercent(percent)}
          parts={[{ percent, fill: 'accent' }]}
        />
        <span className="text-right text-xs text-fg-subtle tabular">
          {formatBytes(amount)} of {formatBytes(file.bytes)}
        </span>
        <span className="hidden text-right text-xs text-fg-subtle tabular lg:block">
          {file.bytes_per_second === null ? '' : `${formatBytes(file.bytes_per_second)}/s`}
        </span>
      </div>
      {fetching ? <p className="mt-1 text-xs text-fg-subtle">Fetched from another copy first: it is not on this server.</p> : null}
      {retry ? <StatusLine className="mt-1 text-xs">{retry}</StatusLine> : null}
    </li>
  )
}

const FailedFile = ({ file, earlier }: { file: SyncFile; earlier: boolean }) => (
  <li className="py-2.5 text-sm">
    <div className="flex items-center justify-between gap-4">
      <span className="min-w-0 truncate text-fg" title={file.path}>
        {fileName(file.path)}
      </span>
      <span className="shrink-0 text-xs text-danger">
        {earlier ? 'Failed last round' : 'Failed'}
        {file.ended_at ? `, ${formatTime(file.ended_at)}` : ''}
      </span>
    </div>
    <p className="mt-0.5 text-xs break-words text-fg-subtle">
      {file.error ? `${file.error.replace(/\.$/, '')}. ` : ''}
      {earlier ? 'Tried again in this round.' : 'Tried again in the next round.'}
    </p>
  </li>
)

export default SyncProgress
