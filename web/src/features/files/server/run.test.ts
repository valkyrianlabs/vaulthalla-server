import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { LocalJob } from '../../../models/localSpace.ts'
import { GONE, runItems } from './run.ts'

type Report = { n: number; stopped: string | null }

const job = (id: number, over: Partial<LocalJob> = {}): LocalJob => ({
  id, kind: 'free', path: `/${id}`, folder: false, started_by: 'ann', started_at: '', finished_at: null,
  done: { files: 0, bytes: 0 }, total: { files: 1, bytes: 1 }, stopping: false, error: null, keep: null, free: null, ...over,
})

// A server that ends a job at the second question.
const server = (over: Partial<Parameters<typeof runItems<Report>>[1]> = {}) => {
  const started: string[] = []
  let current: LocalJob | null = null
  let asked = 0
  return {
    started,
    set: (next: LocalJob | null) => (current = next),
    deps: {
      start: async (path: string) => {
        started.push(path)
        asked = 0
        current = job(started.length)
        return { report: { n: 0, stopped: null }, job: current }
      },
      job: async () => (++asked < 2 ? current : (current = current && { ...current, finished_at: 'now' })),
      reportOf: (j: LocalJob) => ({ n: j.id, stopped: null }),
      wait: async () => {},
      onJob: () => {},
      ended: () => false,
      ...over,
    },
  }
}

test('one after the other, each with its own final report', async () => {
  const s = server()
  const out = await runItems<Report>(['/a', '/b'], s.deps)
  assert.deepEqual(s.started, ['/a', '/b'])
  assert.deepEqual(out.map(o => o.report?.n), [1, 2])
})

test('nothing to run, a refusal and a job that broke off: the next item still runs', async () => {
  const s = server()
  const start = async (path: string) => {
    if (path === '/here') return { report: { n: 7, stopped: null }, job: null }
    if (path === '/no') throw new Error('refused')
    return { report: { n: 0, stopped: null }, job: job(3, { finished_at: 'now', error: 'broke' }) }
  }
  const out = await runItems<Report>(['/here', '/no', '/broke'], { ...s.deps, start })
  assert.equal(out[0].report?.n, 7)
  assert.equal((out[1].error as Error).message, 'refused')
  assert.equal((out[2].error as Error).message, 'broke')
})

test('a job that ended early, whoever stopped it, or a closed window, starts nothing further', async () => {
  const stopped = server()
  const out = await runItems<Report>(['/a', '/b'], { ...stopped.deps, reportOf: () => ({ n: 1, stopped: 'ann stopped it' }) })
  assert.equal(out.length, 1)
  const closed = server({ ended: () => true })
  assert.equal((await runItems<Report>(['/a', '/b'], closed.deps)).length, 1)
})

test('a dropped connection is asked again, a restarted server is said', async () => {
  const s = server()
  let n = 0
  const flaky = async () => {
    if (n++ === 0) throw new Error('disconnected')
    return job(1, { finished_at: 'now' })
  }
  assert.equal((await runItems<Report>(['/a'], { ...s.deps, job: flaky }))[0].error, null)
  const gone = await runItems<Report>(['/a'], { ...server().deps, job: async () => null })
  assert.equal((gone[0].error as Error).message, GONE)
})
