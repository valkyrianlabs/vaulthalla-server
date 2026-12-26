import assert from 'node:assert/strict'
import test from 'node:test'
import { initialChoice, isAmount, needsSaving, neighbour, startAt, stepOf, SUMMARY, type Guide, type GuideQuestion } from './model.ts'

const question = (id: string, over: Partial<GuideQuestion> = {}): GuideQuestion => ({
  id,
  name: id,
  title: id,
  text: '',
  keep_in_mind: '',
  applies: '',
  keys: [],
  choices: [
    { id: 'a', title: 'A', text: '', unavailable: '' },
    { id: 'b', title: 'B', text: '', unavailable: '' },
  ],
  recommended: 'a',
  current: 'a',
  preselected: 'a',
  answer: 'A',
  answered: false,
  value: null,
  ...over,
})

const guide = (over: Partial<Guide> = {}): Guide => ({
  status: 'started',
  question: null,
  vault_id: null,
  steps: [
    { id: 's1', title: '', facts: [], questions: [question('one', { answered: true }), question('two')] },
    { id: 's2', title: '', facts: [], questions: [question('three')] },
  ],
  facts: [],
  open: [],
  answered: 1,
  total: 3,
  ...over,
})

test('goes on where it was left, and past what is answered', () => {
  assert.equal(startAt(guide()), 'two')
  assert.equal(startAt(guide({ question: 'three' })), 'three')
  assert.equal(startAt(guide({ question: 'one' })), 'two')
  assert.equal(startAt(guide({ question: 'gone' })), 'two')
  assert.equal(startAt(guide({ status: 'finished' })), SUMMARY)
  const done = guide()
  for (const step of done.steps) for (const q of step.questions) q.answered = true
  assert.equal(startAt(done), SUMMARY)
})

test('back and forth crosses the steps and ends in the summary', () => {
  assert.equal(neighbour(guide(), 'one', -1), null)
  assert.equal(neighbour(guide(), 'two', 1), 'three')
  assert.equal(neighbour(guide(), 'three', 1), SUMMARY)
  assert.equal(neighbour(guide(), SUMMARY, -1), 'three')
  assert.equal(stepOf(guide(), 'three').id, 's2')
})

test('never opens with a choice that can’t be taken', () => {
  const blocked = question('q', { preselected: 'b', current: 'a' })
  blocked.choices[1].unavailable = 'Not here.'
  assert.equal(initialChoice(blocked), 'a')
  assert.equal(initialChoice(question('q', { preselected: 'b' })), 'b')
  assert.equal(initialChoice(question('q', { preselected: '', current: '' })), '')
})

test('saves only what is new', () => {
  assert.equal(needsSaving(question('q'), 'a', null), true)
  assert.equal(needsSaving(question('q', { answered: true }), 'a', null), false)
  assert.equal(needsSaving(question('q', { answered: true }), 'b', null), true)
  assert.equal(needsSaving(question('q', { answered: true, value: '10' }), 'a', '10'), false)
  assert.equal(needsSaving(question('q', { answered: true, value: '10' }), 'a', '12.50'), true)
})

test('amounts', () => {
  for (const good of ['1', '10', '12.5', '12.50', '0.01']) assert.ok(isAmount(good), good)
  for (const bad of ['', '0', '0.00', '-1', '1,50', '1.234', 'ten', '1e3']) assert.ok(!isAmount(bad), bad)
})
