// From which side a page comes. Pure: see pageSide.test.ts.

// A list of places (the sidebar, a strip of tabs) and the one that is open; -1: none of them.
export interface Place {
  list: string
  index: number
}

export interface Where {
  path: string
  menu: Place | null
}

// Folders of one vault: the list of files moves by itself, what is around it stays.
export const sameVault = (a: string, b: string) => {
  const vault = (path: string) => /^\/files\/[^/]+/.exec(path)?.[0]
  return vault(a) !== undefined && vault(a) === vault(b)
}

const depth = (path: string) => path.split('/').filter(Boolean).length

// As the CSS property `translate` has it: deeper comes from the right and the way back from the left; in the sidebar what is
// further down comes from below and what is further up from above.
export const cameFrom = (before: Where, now: Where): string => {
  const [a, b] = [before.menu?.index ?? -1, now.menu?.index ?? -1]
  if (a !== b && a >= 0 && b >= 0) return b > a ? '0 12px' : '0 -12px'
  const steps = depth(now.path) - depth(before.path)
  if (a === b && steps) return steps > 0 ? '14px 0' : '-14px 0'
  return '0 8px'
}
