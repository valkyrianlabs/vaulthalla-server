'use client'

import React, { useId } from 'react'
import { cn } from '@/util/cn'
import { PRICING_SOURCE_COPY, pricingChoiceOptions, type PricingChoice } from '@/features/pricing/source'

// The two choices, as a card radio group (the console's two-choice style). Full Sovereignty is the preselected answer
// wherever the question is asked. Self-contained so the new-vault route pulls in nothing else.
export const PricingSourceChoice = ({
  value,
  onChange,
  testId = 'pricing-source',
}: {
  value: PricingChoice | null
  onChange: (value: PricingChoice) => void
  testId?: string
}) => {
  const name = useId()
  return (
    <div>
      <fieldset className="space-y-2" data-testid={testId}>
        <legend className="text-fg mb-2 text-sm font-medium">{PRICING_SOURCE_COPY.legend}</legend>
        {pricingChoiceOptions().map(option => (
          <label
            key={option.value}
            className={cn(
              'rounded-control flex cursor-pointer items-start gap-3 border px-3 py-2.5 transition-colors',
              value === option.value ? 'border-accent-line bg-accent-soft' : 'border-line hover:border-line-strong',
            )}>
            <input
              type="radio"
              name={name}
              className="mt-1"
              value={option.value}
              checked={value === option.value}
              onChange={() => onChange(option.value)}
              data-testid={`${testId}-${option.value}`}
            />
            <span className="min-w-0">
              <span className="text-fg block text-sm font-medium">{option.title}</span>
              <span className="text-fg-subtle block text-xs">{option.hint}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <p className="text-fg-subtle mt-2 text-xs">{PRICING_SOURCE_COPY.noBudgets}</p>
    </div>
  )
}
