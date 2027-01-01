'use client'

import { useEffect, useState } from 'react'
import { useIsFetching } from '@tanstack/react-query'

const PATIENCE_MS = 2_000
const STILL_MS = 80

// Whether a page made of many parts has all it opens with: the code of its parts, and every first answer they asked for. A part that
// is late doesn't hold up the others for longer than two seconds. Once it is quiet it stays so.
export const useQuiet = (load: () => Promise<unknown>) => {
  const [loaded, setLoaded] = useState(false)
  const [quiet, setQuiet] = useState(false)
  const waiting = useIsFetching({ predicate: q => q.state.status === 'pending' })
  useEffect(() => {
    const timer = setTimeout(() => setQuiet(true), PATIENCE_MS)
    const done = () => setLoaded(true)
    // Code that can't be had is told where it is missing.
    load().then(done, done)
    return () => clearTimeout(timer)
    // Once, as the page opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  useEffect(() => {
    if (!loaded || waiting || quiet) return
    // An answer can make a part ask for more.
    const timer = setTimeout(() => setQuiet(true), STILL_MS)
    return () => clearTimeout(timer)
  }, [loaded, waiting, quiet])
  return quiet
}
