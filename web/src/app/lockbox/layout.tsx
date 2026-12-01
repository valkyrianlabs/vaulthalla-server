import React from 'react'

// No console providers (query client, toasts, confirm host): the page talks to the server through its own socket only
// and keeps its first load small.
export default function Layout({ children }: { children: React.ReactNode }) {
  return <>{children}</>
}
