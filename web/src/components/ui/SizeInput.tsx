'use client'

import React, { useState } from 'react'
import { Input, Select } from '@/components/ui/Field'
import { sizeBytes, sizeEntry, sizeText, sizeUnits, type SizeEntry, type SizeUnit } from '@/lib/size'

// A size, typed in MB, GB or TB and given back in bytes (null: empty).
export const SizeInput = ({
  id,
  value,
  onChange,
  unitLabel = 'Unit',
  placeholder,
  disabled,
  invalid,
  className,
}: {
  id: string
  value: number | null
  onChange: (bytes: number | null) => void
  unitLabel?: string
  placeholder?: string
  disabled?: boolean
  invalid?: boolean
  className?: string
}) => {
  const [entry, setEntry] = useState(() => sizeEntry(value))
  const [shown, setShown] = useState(value)
  // A value from outside (loaded, saved, reset) is shown as it is; what somebody is typing stays as they type it.
  if (value !== shown) {
    setShown(value)
    setEntry(sizeEntry(value))
  }
  const change = (next: SizeEntry) => {
    const bytes = sizeBytes(next)
    setEntry(next)
    setShown(bytes)
    onChange(bytes)
  }
  const binary = entry.unit.endsWith('iB') && value
  return (
    <div className={className}>
      <div className="flex gap-2">
        <Input
          id={id}
          inputMode="decimal"
          autoComplete="off"
          placeholder={placeholder}
          disabled={disabled}
          aria-invalid={invalid || undefined}
          className="tabular"
          value={entry.amount}
          onChange={event => {
            const amount = event.target.value.replace(',', '.').trim()
            if (/^\d*\.?\d*$/.test(amount)) change({ ...entry, amount })
          }}
        />
        <div className="w-24 shrink-0">
          <Select aria-label={unitLabel} disabled={disabled} value={entry.unit} onChange={event => change({ ...entry, unit: event.target.value as SizeUnit })}>
            {sizeUnits(entry.unit).map(unit => (
              <option key={unit} value={unit}>
                {unit}
              </option>
            ))}
          </Select>
        </div>
      </div>
      {binary ? <p className="text-fg-subtle tabular mt-1.5 text-xs">That is {sizeText(value)}.</p> : null}
    </div>
  )
}
