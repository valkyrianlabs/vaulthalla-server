'use client'

import React, { useState } from 'react'
import { api } from '@/lib/session'
import { Button } from '@/components/ui/Button'
import { Field, Input } from '@/components/ui/Field'
import { InlineError } from '@/components/ui/State'
import { Segmented } from '@/components/ui/Tabs'
import { notify } from '@/components/ui/Toast'
import { CopyIcon } from '@/components/ui/icons'
import {
  ACCESS_KEY_WARNING,
  type AuthMode,
  type RolesAnywhere,
  type RolesAnywhereValues,
} from '@/features/aws/rolesAnywhere'

// What the setup is for: an existing key (its id), a key still to be created (its name), or SES email.
export type SetupTarget = { id: number } | { name: string } | { email: true }

export const AuthModePicker = ({ value, onChange }: { value: AuthMode; onChange: (mode: AuthMode) => void }) => (
  <div className="space-y-2">
    <Segmented
      label="How to sign in to AWS"
      value={value}
      onChange={onChange}
      options={[
        { value: 'roles_anywhere', label: 'IAM Roles Anywhere (recommended)' },
        { value: 'access_key', label: 'Access key' },
      ]}
    />
    {value === 'access_key' ?
      <p className="text-warn text-sm">{ACCESS_KEY_WARNING}</p>
    : null}
  </div>
)

const SetupCommands = ({ target, region }: { target: SetupTarget; region: string }) => {
  const [commands, setCommands] = useState<string | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const ready = !('name' in target) || Boolean(target.name.trim())

  const load = async () => {
    setBusy(true)
    setError(null)
    try {
      const { commands: text } = await api.send('aws.setup', {
        ...('name' in target ? { name: target.name.trim() } : target),
        ...(region.trim() && region.trim() !== 'auto' ? { region: region.trim() } : {}),
      })
      setCommands(text)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(commands ?? '')
      notify.success('Commands copied')
    } catch {
      notify.info('Copy them manually', 'Clipboard access isn’t available here.')
    }
  }

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          variant="secondary"
          size="sm"
          onClick={() => void load()}
          loading={busy}
          disabled={!ready}>
          Show the AWS setup commands
        </Button>
        {commands ?
          <Button type="button" variant="secondary" size="sm" onClick={() => void copy()}>
            <CopyIcon aria-hidden />
            Copy
          </Button>
        : null}
        {ready ? null : <span className="text-fg-subtle text-xs">Give the credential a name first.</span>}
      </div>
      <InlineError error={error} />
      {commands ?
        <>
          <pre className="border-line text-fg max-h-80 overflow-auto rounded-md border bg-black/40 px-2.5 py-2 font-mono text-xs">
            {commands}
          </pre>
          <p className="text-fg-subtle text-xs">
            Run them in a shell signed in to AWS as an administrator. The last line prints the three ARNs: paste them
            here, or run that command on the server.
          </p>
        </>
      : null}
    </div>
  )
}

export const RolesAnywhereFields = ({
  idPrefix,
  stored,
  values,
  problems,
  onChange,
  target,
  region,
}: {
  idPrefix: string
  stored: RolesAnywhere | null
  values: RolesAnywhereValues
  problems: Partial<RolesAnywhereValues>
  onChange: (values: RolesAnywhereValues) => void
  target: SetupTarget
  region: string
}) => {
  const fields: { key: keyof RolesAnywhereValues; label: string }[] = [
    { key: 'trust_anchor_arn', label: 'Trust anchor ARN' },
    { key: 'profile_arn', label: 'Profile ARN' },
    { key: 'role_arn', label: 'Role ARN' },
  ]
  return (
    <div className="space-y-4">
      <p className="text-fg-subtle text-sm">
        Vaulthalla issues a short-lived certificate for every session and trades it for temporary AWS credentials. No
        secret is stored.
      </p>
      <SetupCommands target={target} region={region} />
      {fields.map(({ key, label }) => (
        <Field
          key={key}
          label={label}
          htmlFor={`${idPrefix}-${key}`}
          error={values[key].trim() ? problems[key] : undefined}
          required>
          <Input
            id={`${idPrefix}-${key}`}
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
            value={values[key]}
            aria-invalid={Boolean(values[key].trim() && problems[key])}
            onChange={event => onChange({ ...values, [key]: event.target.value })}
          />
        </Field>
      ))}
      {stored?.certificate_source === 'files' ?
        <p className="text-fg-subtle text-sm">
          Signs in with the certificate file <code className="font-mono text-xs">{stored.certificate_path}</code> on the
          server. Change it with <code className="font-mono text-xs">vh</code> there.
        </p>
      : null}
    </div>
  )
}
