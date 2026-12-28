import { isLocalHost } from '../shares/linkAddress.ts'

// "files.example.com" and "https://Files.example.com/" are both https://files.example.com; null: nothing links could start with.
export const addressFrom = (text: string): string | null => {
  const typed = text.trim()
  let url: URL
  try {
    url = new URL(/^[a-z]+:\/\//i.test(typed) ? typed : `https://${typed}`)
  } catch {
    return null
  }
  const bare = !url.username && !url.password && url.pathname === '/' && !url.search && !url.hash && !typed.includes('?') && !typed.includes('#')
  return typed && url.protocol === 'https:' && url.hostname.includes('.') && bare ? url.origin : null
}

// Addresses somebody may want to add: what the server found, and the one the console is open at if people outside could reach it.
export const suggestionsFor = (have: string[], known: string[], here: { protocol: string; host: string; origin: string }) => {
  const open = here.protocol === 'https:' && !isLocalHost(here.host) ? [here.origin] : []
  return [...new Set([...open, ...known])].filter(a => !have.includes(a))
}
