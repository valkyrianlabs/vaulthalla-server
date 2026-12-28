// Email addresses as people type and paste them: one or several, separated by commas, semicolons, spaces or new lines, and
// "Alex Smith <alex@example.com>" as mail programs copy them.

const ADDRESS = /^[^\s@<>"(),:;\\]+@[^\s@<>"(),:;\\]+$/

const words = (text: string) => text.replace(/[^,;\n<>]*<([^<>]*)>/g, ' $1 ').split(/[\s,;]+/).filter(Boolean)

export const isAddress = (text: string) => ADDRESS.test(text)

export const readAddresses = (text: string): { emails: string[]; rest: string[] } => {
  const emails = new Set<string>(), rest: string[] = []
  for (const word of words(text)) {
    if (isAddress(word)) emails.add(word.toLowerCase())
    else rest.push(word)
  }
  return { emails: [...emails], rest }
}

export const withAddresses = (list: string[], more: string[]) => [...new Set([...list, ...more])]
