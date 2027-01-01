// What a failed sync or operation said, for a person: without the log's marks before it ("[FSTask:initBins]"), and with a
// provider's XML cut down to what it says. Pure: see plainError.test.ts.
export const plainError = (text: string): string =>
  text
    .replace(/^(\[[\w: ]+\]\s*)+/, '')
    .replace(/(<\?xml|<Error>)[^]*/, xml => (/<Message>([^<]+)/.exec(xml) ?? /<Code>([^<]+)/.exec(xml))?.[1] ?? '')
    .replace(/:\s*$/, '')
