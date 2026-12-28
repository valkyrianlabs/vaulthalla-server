import { create } from 'zustand'
import { QUOTA_HEADER, shortageFrom, type Shortage } from '@/features/share/quota'

// The refusal this visitor has in front of them.
export const useShortage = create<{ shortage: Shortage | null }>(() => ({ shortage: null }))

// Looks at an answer. True: this server's quota had no room, and the page says so.
export const noteShortage = (header: string | null) => {
  const shortage = shortageFrom(header)
  if (shortage) useShortage.setState({ shortage })
  return Boolean(shortage)
}

// Asks without starting anything. The shortage, or null: it can go ahead, or something else is the matter, which starting it will say.
export const askForRoom = async (url: string): Promise<Shortage | null> => {
  try {
    const answer = await fetch(url, { method: 'HEAD', credentials: 'same-origin', cache: 'no-store' })
    return shortageFrom(answer.headers.get(QUOTA_HEADER))
  } catch {
    return null
  }
}
