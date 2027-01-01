'use client'

import React, { useState } from 'react'

// A figure that shows it changed: the new one rolls in and is tinted for a moment. Nothing plays when it first appears or
// when an answer brings the same figure again.
export const Changing = ({ children }: { children: string | number }) => {
  const [seen, setSeen] = useState(children)
  const [changes, setChanges] = useState(0)
  if (seen !== children) {
    setSeen(children)
    setChanges(changes + 1)
  }
  return (
    <span key={changes} className={changes ? 'inline-block animate-roll-in' : undefined}>
      {children}
    </span>
  )
}
