import React from 'react'
import { formatInt } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { FileZipperIcon, TriangleExclamationIcon } from '@/components/ui/icons'
import type { WsContract } from '@/util/generated/wsContract'
import type { PackageInfo } from '@/features/packages/model'
import { NAME } from '@/features/packages/name'
import { countFiles } from '@/features/packages/selection'

// What became of a package's files since it was wrapped. A draft is packed again when it is sent, and one that has ended
// isn't sent any more: neither has anything to tell.
export const tells = (p: PackageInfo) => p.state !== 'draft' && p.state !== 'ended'

export const sinceText = (p: PackageInfo) =>
  !tells(p) ? '' : ([[p.missing, 'missing'], [p.changed, 'changed'], [p.moved, 'moved']] as const).filter(([n]) => n).map(([n, what]) => `${formatInt(n)} ${what}`).join(', ')

const SHOWN = 5

const Names = ({ names, total }: { names: string[]; total: number }) =>
  names.length ? (
    <ul className="mt-1 space-y-0.5">
      {names.slice(0, SHOWN).map((name, i) => (
        <li key={i} className="truncate" title={name}>
          {name}
        </li>
      ))}
      {total > SHOWN ? <li>and {formatInt(total - SHOWN)} more</li> : null}
    </ul>
  ) : null

type Lists = Pick<WsContract['package.get']['response'], 'missing_paths' | 'changed_paths' | 'moved_paths' | 'added' | 'added_paths'>

// `lists`: the files by name, for whoever sent it; until they are here, or for somebody else, there are only numbers.
export const Since = ({ pack: p, lists, onRepack }: { pack: PackageInfo; lists?: Lists; onRepack: () => void }) => {
  if (!tells(p)) return null
  const added = lists?.added ?? 0
  const are = (n: number, one: string, many: string) => `${countFiles(n)} ${n === 1 ? one : many}`
  const notes = [
    { n: p.changed, text: `${are(p.changed, 'has', 'have')} new content. The new version is sent.`, names: lists?.changed_paths },
    { n: p.moved, text: `${are(p.moved, 'was', 'were')} moved or renamed in the vault. The download stays the same.`, names: lists?.moved_paths.map(m => `${m.path} is now ${m.to}`) },
    { n: added, text: `${are(added, 'is', 'are')} new in what you picked, and not in this ${NAME.one}.`, names: lists?.added_paths },
  ].filter(note => note.n)
  if (!p.missing && !notes.length) return null
  return (
    <>
      {p.missing ? (
        <div className="flex gap-2 rounded-control border border-warn-line bg-warn-soft px-3 py-2.5 text-xs text-warn">
          <TriangleExclamationIcon className="mt-px size-3.5 shrink-0 text-inherit" aria-hidden />
          <div className="min-w-0 flex-1">
            <p className="font-medium">{p.files ? 'Incomplete' : 'Nothing in it can be sent any more'}</p>
            <p className="mt-0.5">
              {are(p.missing, 'was', 'were')} deleted from the vault, or can’t be read there any more. {p.files ? 'The download goes out without them.' : 'The link has nothing to download.'}
            </p>
            <Names names={lists?.missing_paths ?? []} total={p.missing} />
          </div>
        </div>
      ) : null}
      {notes.length ? (
        <section aria-label="Since it was wrapped" className="text-xs text-fg-subtle">
          <h3 className="mb-2 text-[13px] font-medium text-fg-muted">Since it was wrapped</h3>
          <ul className="space-y-2.5">
            {notes.map(note => (
              <li key={note.text}>
                <p className="text-fg-muted">{note.text}</p>
                <Names names={note.names ?? []} total={note.n} />
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {p.mine && (p.missing || added) ? (
        <Button onClick={onRepack}>
          <FileZipperIcon aria-hidden /> Pack it again
        </Button>
      ) : null}
    </>
  )
}
