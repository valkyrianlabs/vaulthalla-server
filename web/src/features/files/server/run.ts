// Items one after another: the daemon runs one job per vault at a time. Pure, so it is tested without a server.
import type { LocalJob } from '../../../models/localSpace.ts'

export interface Outcome<Report> {
  path: string
  report: Report | null // the final one
  error: unknown
}

// Why it ended early, by a person or because nothing more can be done now.
type Ended = { stopped: string | null }

export interface RunDeps<Report extends Ended> {
  // Starts the item's job; the report alone when there was nothing to run.
  start: (path: string) => Promise<{ report: Report; job: LocalJob | null }>
  job: () => Promise<LocalJob | null>
  reportOf: (job: LocalJob) => Report | null
  wait: () => Promise<void>
  onJob: (job: LocalJob, index: number) => void
  // No further item is started (the window was closed, or the person stopped it).
  ended: () => boolean
}

export const GONE = 'The server was restarted meanwhile. What was done stays done; start it again for the rest.'

export const runItems = async <Report extends Ended>(paths: string[], deps: RunDeps<Report>): Promise<Outcome<Report>[]> => {
  const out: Outcome<Report>[] = []
  for (const [index, path] of paths.entries()) {
    if (index && deps.ended()) break
    try {
      const begun = await deps.start(path)
      if (!begun.job) {
        out.push({ path, report: begun.report, error: null })
        continue
      }
      const id = begun.job.id
      let job: LocalJob = begun.job
      deps.onJob(job, index)
      while (job.finished_at === null) {
        await deps.wait()
        // A dropped connection says nothing about the job.
        const now = await deps.job().catch(() => job)
        if (!now || now.id !== id) throw new Error(GONE)
        job = now
        deps.onJob(job, index)
      }
      const report = deps.reportOf(job)
      out.push({ path, report, error: job.error ? new Error(job.error) : null })
      if (report?.stopped) break
    } catch (error) {
      out.push({ path, report: null, error })
    }
  }
  return out
}
