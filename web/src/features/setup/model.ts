import type { WsContract } from '../../util/generated/wsContract.ts'

export type Guide = WsContract['setup.guide.get']['response']['guide']
export type GuideStep = Guide['steps'][number]
export type GuideQuestion = GuideStep['questions'][number]

export const SUMMARY = 'summary'

export const allQuestions = (guide: Guide): GuideQuestion[] => guide.steps.flatMap(step => step.questions)

export const stepOf = (guide: Guide, question: string): GuideStep =>
  guide.steps.find(step => step.questions.some(q => q.id === question)) ?? guide.steps[0]

// Where to start: the question it was left at if that is still open, else the first open one, else the summary. A guide
// that was finished opens with the summary, everything in one view.
export const startAt = (guide: Guide): string => {
  if (guide.status === 'finished') return SUMMARY
  const open = allQuestions(guide).filter(q => !q.answered)
  return (open.find(q => q.id === guide.question) ?? open[0])?.id ?? SUMMARY
}

export const neighbour = (guide: Guide, question: string, by: 1 | -1): string | null => {
  const ids = [...allQuestions(guide).map(q => q.id), SUMMARY]
  return ids[ids.indexOf(question) + by] ?? null
}

export const answeredIn = (step: GuideStep): number => step.questions.filter(q => q.answered).length

// The choice a question opens with: never one that can't be taken here.
export const initialChoice = (question: GuideQuestion): string => {
  const usable = (id: string) => question.choices.some(c => c.id === id && (!c.unavailable || id === question.current))
  return [question.preselected, question.current].find(usable) ?? ''
}

// Whether Continue has something to save: an answer nobody gave yet, another choice, or another amount.
export const needsSaving = (question: GuideQuestion, choice: string, value: string | null): boolean =>
  !question.answered || choice !== question.current || (value !== null && value !== question.value)

export const isAmount = (text: string): boolean => /^\d{1,9}(\.\d{1,2})?$/.test(text) && Number(text) > 0
