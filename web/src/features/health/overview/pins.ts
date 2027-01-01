// The trends somebody pinned to the overview: at most three, kept on the account in the preference that used to hold the card
// layout ("dashboard.home"). A pin is a card of that layout with the variant "trend" and the series as its id; whatever else is
// stored there is a layout from before and is ignored. Pure: see pins.test.ts.
export const PIN_LIMIT = 3
export const PINS_KEY = { preference_key: 'dashboard.home' } as const
const VARIANT = 'trend'

export const pinsOf = (layout: unknown): string[] => {
  const cards = (layout as { cards?: unknown } | null | undefined)?.cards
  if (!Array.isArray(cards)) return []
  const pins = cards
    .filter((c): c is { id: string; order?: unknown } => !!c && typeof c === 'object' && c.variant === VARIANT && typeof c.id === 'string' && c.id !== '')
    .map((c, i) => ({ id: c.id, order: typeof c.order === 'number' ? c.order : i }))
    .sort((a, b) => a.order - b.order)
    .map(c => c.id)
  return [...new Set(pins)].slice(0, PIN_LIMIT)
}

export const layoutOf = (pins: string[]) => ({ cards: pins.slice(0, PIN_LIMIT).map((id, order) => ({ id, variant: VARIANT, order })) })

// Pins or unpins one. A fourth is refused (the same list comes back), never pushed out.
export const toggled = (pins: string[], key: string): string[] =>
  pins.includes(key) ? pins.filter(k => k !== key) : pins.length < PIN_LIMIT ? [...pins, key] : pins
