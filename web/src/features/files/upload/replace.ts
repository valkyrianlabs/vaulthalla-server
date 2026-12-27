// Before an upload to a vault: which names are taken there, and one question for all of them (ReplaceDialog). Loaded with
// `import()` when an upload starts.
import { api } from '@/lib/session'
import { isWsError } from '@/lib/ws/errors'
import type { PickedFile } from '@/features/files/transfers'
import { doneText, fateOf, giveOwnNames, leastKept, ownDate, type Choice, type Kept, type ReplaceCheck, type Taken } from '@/models/replace'
import { fileDigest } from './blake2b.ts'

export interface PlannedFile extends PickedFile {
  // Replace this content (fs.replace.check content_version): a person said so.
  ifMatch?: string
}

export interface ReplaceQuestion {
  taken: Taken[]
  // Files of this upload whose name is free.
  others: number
  kept: Kept
  // Contents are still being compared: `taken` may say more in a moment.
  comparing: boolean
  vaultId: number
  // Versions were switched on: they keep only what is on the server's disk, so the server says again what becomes of these.
  askWhatIsKept: () => Promise<void>
  answer: (choice: Choice | null) => void
}

export interface Plan {
  files: PlannedFile[]
  // Already there with the same content: nothing to send.
  unchanged: PickedFile[]
  // Nobody was asked: what the upload does about the names that were taken.
  note?: string | null
}

const MOST = 1000
const nameOf = (item: PickedFile) => item.relativePath || item.file.name
const askedOf = (item: PickedFile, digest?: string) => ({
  name: nameOf(item),
  size_bytes: item.file.size,
  modified_at: ownDate(item.file.lastModified),
  ...(digest ? { digest } : {}),
})

// Throws an AbortError when the person cancels. `show` puts the question on the screen, again whenever more is known, and
// takes it away with null.
export const planUpload = async (
  vaultId: number,
  folder: string,
  files: PickedFile[],
  signal: AbortSignal,
  show: (question: ReplaceQuestion | null) => void,
): Promise<Plan> => {
  const check = (asked: ReturnType<typeof askedOf>[]) => api.send('fs.replace.check', { vault_id: vaultId, path: folder, files: asked }, { signal })
  const checks: ReplaceCheck[] = []
  let kept: Kept = { kept: 'nothing', kept_seconds: 0, low_space: false, ask: false, asks: true, may_keep_versions: false }
  try {
    for (let at = 0; at < files.length; at += MOST) {
      const answer = await check(files.slice(at, at + MOST).map(item => askedOf(item)))
      checks.push(...answer.files)
      kept = at ? leastKept(kept, answer) : answer
    }
    if (files.length > MOST)
      await giveOwnNames(checks, files.map(nameOf), async name => (await check([{ name, size_bytes: 0, modified_at: null }])).files[0].there === 'nothing')
  } catch (error) {
    if (signal.aborted || isWsError(error, 'aborted')) throw new DOMException('Cancelled', 'AbortError')
    // An older server, or no right to look there: it refuses what is taken itself, as ever.
    return { files, unchanged: [] }
  }
  const taken = files.map((_, i) => i).filter(i => checks[i].there !== 'nothing')
  if (!taken.length) return { files, unchanged: [] }

  const about = () => taken.map(i => ({ check: checks[i], size: files[i].file.size, modified: files[i].file.lastModified }))
  const note = kept.ask ? null : doneText(about(), kept.kept)
  const choice = !kept.ask ? 'replace' : await new Promise<Choice>((resolve, reject) => {
    const compared = new AbortController()
    const cancelled = () => done(null)
    const done = (answer: Choice | null) => {
      signal.removeEventListener('abort', cancelled)
      compared.abort()
      show(null)
      if (answer) resolve(answer)
      else reject(new DOMException('Cancelled', 'AbortError'))
    }
    signal.addEventListener('abort', cancelled)
    let isComparing = false
    const askWhatIsKept = async () => {
      let now: Kept | null = null
      for (let at = 0; at < taken.length; at += MOST) {
        const answer = await check(taken.slice(at, at + MOST).map(i => askedOf(files[i])))
        now = now ? leastKept(now, answer) : answer
      }
      if (compared.signal.aborted) return
      if (now) kept = now
      tell(isComparing)
    }
    const tell = (comparing: boolean) => {
      isComparing = comparing
      show({
        taken: about(),
        others: files.length - taken.length,
        kept,
        comparing,
        vaultId,
        askWhatIsKept,
        answer: done,
      })
    }
    const compare = async () => {
      // The small ones first: most of the answers come at once.
      const open = taken.filter(i => checks[i].comparable && !checks[i].same).sort((a, b) => files[a].file.size - files[b].file.size)
      for (const [n, i] of open.entries()) {
        const digest = await fileDigest(files[i].file, compared.signal)
        const answer = await check([askedOf(files[i], digest)])
        if (compared.signal.aborted) return
        // Only what the digest adds: the free names were given out for all files together.
        checks[i] = { ...checks[i], same: answer.files[0].same, same_since: answer.files[0].same_since }
        tell(n + 1 < open.length)
      }
    }
    const some = taken.some(i => checks[i].comparable && !checks[i].same)
    tell(some)
    if (some) void compare().catch(() => compared.signal.aborted || tell(false))
  })

  const plan: Plan = { files: [], unchanged: [], note }
  files.forEach((item, i) => {
    const fate = fateOf(checks[i], choice)
    if (fate.do === 'nothing') plan.unchanged.push(item)
    else if (fate.do === 'replace') plan.files.push({ ...item, ifMatch: fate.version })
    else plan.files.push(fate.do === 'rename' ? { ...item, relativePath: fate.name } : item)
  })
  return plan
}
