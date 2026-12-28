'use client'

import React, { useState } from 'react'
import { useWs } from '@/lib/query'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Field'
import { PlusIcon, XmarkIcon } from '@/components/ui/icons'
import { AddressCheck } from '@/features/shares/ShareThrough'
import { addressFrom, suggestionsFor } from '@/features/settings/publicAddress'

const MOST = 16

// sharing.public_urls: where other people reach this server. Only somebody adds one here, never a request that came in under it.
export const PublicAddresses = ({ id, value, onChange }: { id: string; value: string[]; onChange: (next: string[]) => void }) => {
  const [typed, setTyped] = useState('')
  const [error, setError] = useState<string | null>(null)
  const known = useWs('share.address.suggestions', {}, { staleTime: 60_000, retry: false }).data?.addresses ?? []
  const suggested = suggestionsFor(value, known, window.location)
  const add = (text: string) => {
    const address = addressFrom(text)
    if (!address) return setError('Use an address like https://files.example.com, with nothing behind it.')
    if (value.includes(address)) return setError('It is on the list already.')
    setError(null)
    setTyped('')
    onChange([...value, address])
  }
  return (
    <div className="space-y-2">
      {value.length ? (
        <ul className="divide-y divide-line rounded-card border border-line" aria-label="Public addresses">
          {value.map((address, i) => (
            <li key={address} className="px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="min-w-0 flex-1 truncate font-mono text-xs text-fg">{address}</span>
                {i === 0 ? (
                  value.length > 1 ? <Badge tone="info">Links start with it</Badge> : null
                ) : (
                  <Button size="sm" variant="ghost" onClick={() => onChange([address, ...value.filter(a => a !== address)])}>
                    Put first
                  </Button>
                )}
                <Button size="sm" variant="ghost" aria-label={`Remove ${address}`} onClick={() => onChange(value.filter(a => a !== address))}>
                  <XmarkIcon aria-hidden />
                </Button>
              </div>
              <AddressCheck place={{ node_id: null, address }} className="mt-1" />
            </li>
          ))}
        </ul>
      ) : null}
      {value.length < MOST ? (
        <div className="flex gap-2">
          <Input
            id={id}
            value={typed}
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            placeholder="https://files.example.com"
            className="font-mono text-xs"
            aria-invalid={Boolean(error) || undefined}
            onChange={e => setTyped(e.target.value)}
            onKeyDown={e => {
              if (e.key !== 'Enter') return
              e.preventDefault()
              add(typed)
            }}
          />
          <Button disabled={!typed.trim()} onClick={() => add(typed)}>
            <PlusIcon aria-hidden /> Add
          </Button>
        </div>
      ) : null}
      {error ? (
        <p role="alert" className="text-xs text-danger">
          {error}
        </p>
      ) : null}
      {suggested.length ? (
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-fg-subtle">
          This may be one:
          {suggested.map(address => (
            <button key={address} type="button" className="font-mono text-accent-text hover:underline" onClick={() => add(address)}>
              {address}
            </button>
          ))}
        </p>
      ) : null}
    </div>
  )
}
