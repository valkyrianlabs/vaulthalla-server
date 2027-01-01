// How something comes to its place from script, where CSS can't know from which side. Reduced motion: it only fades.
export const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches

export const ENTER = 'cubic-bezier(0.2, 0.8, 0.2, 1)'

// `from`: where it waits, as the CSS property `translate` has it. It can be read and pressed at once: nothing waits for the end.
export const arrive = (el: Element, from: string, delay = 0) => {
  if (reducedMotion()) el.animate([{ opacity: 0 }, {}], 80)
  else el.animate([{ opacity: 0, translate: from }, {}], { duration: 260, easing: ENTER, delay, fill: 'backwards' })
}
