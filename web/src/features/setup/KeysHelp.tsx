import React from 'react'
import Link from 'next/link'
import { CommandCopy } from '@/features/vaults/CommandCopy'

// What the two ways to back up the keys look like. Neither passes them through the browser.
export const KeysHelp = ({ choice }: { choice: string }) => {
  if (choice === 'desktop')
    return (
      <p className="text-sm text-fg-muted">
        Pair the Mac with this server on the <Link href="/devices" className="text-accent-text hover:underline">Devices</Link> page, then open Recovery Keys in Vaulthalla Desktop.
      </p>
    )
  if (choice !== 'command') return null
  return (
    <div className="text-sm text-fg-muted">
      <p>On the server, with your own GPG key:</p>
      <CommandCopy command="vh vault keys export all --recipient <your GPG key> --output vault-keys.json.gpg" label="Copy the command for the vault keys" />
      <CommandCopy command="vh secret export all --recipient <your GPG key> --output server-secrets.json.gpg" label="Copy the command for the server’s secrets" />
      <p className="mt-2">Then move both files off this machine.</p>
    </div>
  )
}
