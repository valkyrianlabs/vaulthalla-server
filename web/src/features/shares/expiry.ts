// The end date a new share link starts with. The person can move it or clear it; only this dialog sets it, so a link
// made by anything that sends no date still never ends.
export const DEFAULT_LINK_DAYS = 30

const two = (n: number) => String(n).padStart(2, '0')

// The value of a datetime-local input: local time, to the minute.
export const localDateTime = (d: Date) =>
  `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}T${two(d.getHours())}:${two(d.getMinutes())}`

export const defaultLinkEnd = (now: Date) => {
  const end = new Date(now)
  end.setDate(end.getDate() + DEFAULT_LINK_DAYS)
  return localDateTime(end)
}
