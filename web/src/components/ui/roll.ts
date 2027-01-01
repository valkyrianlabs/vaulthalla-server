// A figure that changed, digit by digit: the ones that differ roll, the rest stand still. Pure: see roll.test.ts.
export interface RollPart {
  text: string
  // The digit it was, when that one rolls.
  was: string | null
}

const shape = (text: string) => text.replace(/\d[\d.,]*/g, '#')
const value = (text: string) => Number.parseFloat((/\d[\d.,]*/.exec(text)?.[0] ?? '').replace(/,/g, ''))

// null: not the same sentence with another number, so nothing rolls and the new text just appears.
export const rollParts = (was: string, now: string): { up: boolean; parts: RollPart[] } | null => {
  if (was === now || shape(was) !== shape(now)) return null
  const parts: RollPart[] = []
  // Digits are compared from the right of each number, so 9 → 10 rolls the last one and brings a new first one.
  const old = was.match(/\d[\d.,]*|[^\d]+/g) ?? []
  const fresh = now.match(/\d[\d.,]*|[^\d]+/g) ?? []
  fresh.forEach((piece, i) => {
    const before = old[i] ?? ''
    if (!/^\d/.test(piece) || piece === before) {
      parts.push({ text: piece, was: null })
      return
    }
    ;[...piece].forEach((char, j) => {
      const from = before[j + before.length - piece.length]
      parts.push({ text: char, was: /\d/.test(char) && from !== char ? (from ?? '') : null })
    })
  })
  return { up: !(value(now) < value(was)), parts }
}
