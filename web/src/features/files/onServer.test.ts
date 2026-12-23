import { test } from 'node:test'
import assert from 'node:assert/strict'
import { ON_SERVER_HEADER, waitUntilOnServer } from './onServer.ts'

const head = (state: string) => new Response(null, { status: 200, headers: { [ON_SERVER_HEADER]: state } })
const refusal = (status: number, code: string) => new Response(JSON.stringify({ code, error: 'x' }), { status })

// Answers in order; what was asked.
const scripted = (...answers: (Response | Error)[]) => {
  const asked: string[] = []
  return {
    asked,
    deps: {
      fetch: async (_url: string, init: RequestInit) => {
        asked.push(init.method ?? 'GET')
        const next = answers.shift()
        if (!next) throw new Error('nothing more is scripted')
        if (next instanceof Error) throw next
        return next
      },
      sleep: async () => {},
    },
  }
}
const signal = new AbortController().signal

test('one byte that arrives means the file is there', async () => {
  const s = scripted(new Response('x', { status: 206 }))
  await waitUntilOnServer('/f', signal, s.deps)
  assert.deepEqual(s.asked, ['GET'])
})

test('the proxy gives up after a minute, the server does not', async () => {
  const s = scripted(new Response('', { status: 504 }), head('arriving'), new Error('offline'), head('arriving'), head('yes'))
  await waitUntilOnServer('/f', signal, s.deps)
  assert.deepEqual(s.asked, ['GET', 'HEAD', 'HEAD', 'HEAD', 'HEAD'])
})

test('a download that ended without the file is asked for again, and its refusal is said', async () => {
  const s = scripted(new Response('', { status: 504 }), head('no'), refusal(507, 'fetch_no_space'))
  await assert.rejects(waitUntilOnServer('/f', signal, s.deps), /no room/)
})

test('each refusal has its own text, without a code in it', async () => {
  for (const [status, code, text] of [[409, 'content_archived', /archived/], [503, 'fetch_budget', /cost limit/], [500, 'internal', /Try again later/]] as const)
    await assert.rejects(waitUntilOnServer('/f', signal, scripted(refusal(status, code)).deps), (e: Error) => text.test(e.message) && !e.message.includes('_'))
})

test('it does not go on for ever', async () => {
  const s = scripted(...Array.from({ length: 4 }, () => [new Response('', { status: 504 }), head('no')]).flat())
  await assert.rejects(waitUntilOnServer('/f', signal, s.deps), /Try again later/)
})
