'use client'

import React, { useState } from 'react'
import { api } from '@/lib/session'
import { Button } from '@/components/ui/Button'
import { Checkbox } from '@/components/ui/Choice'
import { Field, Input } from '@/components/ui/Field'
import { InlineError } from '@/components/ui/State'
import { Segmented } from '@/components/ui/Tabs'
import { notify } from '@/components/ui/Toast'
import { StatusLine } from '@/components/ui/Notice'
import { ArrowUpRightFromSquareIcon, CopyIcon } from '@/components/ui/icons'
import {
  ACCESS_KEY_WARNING,
  fromSetupCode,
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
      <StatusLine className="text-sm">{ACCESS_KEY_WARNING}</StatusLine>
    : null}
  </div>
)

// The bucket the AWS setup covers. Only an API key has one.
export type SetupBucket = { value: string; onChange: (bucket: string) => void }

// `name`: the new key it was made for. AWS trusts a certificate issued for that name.
type Setup = { console_url: string | null; region: string; commands: string; name: string | null }

const AwsSetup = ({
  idPrefix,
  target,
  region,
  bucket,
}: {
  idPrefix: string
  target: SetupTarget
  region: string
  bucket?: SetupBucket
}) => {
  const [create, setCreate] = useState(false)
  const [setup, setSetup] = useState<Setup | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const name = 'name' in target ? target.name.trim() : null
  const missing =
    name === '' ? 'Give the credential a name first.'
    : bucket && !('id' in target) && !bucket.value.trim() ? 'Name the bucket first.'
    : null

  const load = async () => {
    setBusy(true)
    setError(null)
    // Opened by the click itself: a tab opened after the answer would count as a pop-up.
    const tab = window.open('about:blank', '_blank')
    try {
      const answer = await api.send('aws.setup', {
        ...('name' in target ? { name: name ?? '' } : target),
        ...(region.trim() && region.trim() !== 'auto' ? { region: region.trim() } : {}),
        ...(bucket?.value.trim() ? { bucket: bucket.value.trim(), create_bucket: create } : {}),
      })
      setSetup({ ...answer, name })
      if (tab && answer.console_url) {
        tab.opener = null
        tab.location.replace(answer.console_url)
      } else tab?.close()
    } catch (err) {
      tab?.close()
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(setup?.commands ?? '')
      notify.success('Commands copied')
    } catch {
      notify.info('Copy them manually', 'Clipboard access isn’t available here.')
    }
  }

  return (
    <div className="space-y-4">
      {bucket ?
        <div className="space-y-3">
          <Field
            label="Bucket"
            htmlFor={`${idPrefix}-setup-bucket`}
            hint="The only bucket this credential may use. AWS enforces it.">
            <Input
              id={`${idPrefix}-setup-bucket`}
              autoComplete="off"
              spellCheck={false}
              className="font-mono"
              value={bucket.value}
              onChange={event => bucket.onChange(event.target.value)}
            />
          </Field>
          <label className="text-fg flex items-center gap-2 text-sm" htmlFor={`${idPrefix}-setup-create`}>
            <Checkbox id={`${idPrefix}-setup-create`} checked={create} onCheckedChange={setCreate} />
            Create this bucket in AWS
          </label>
        </div>
      : null}
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" variant="primary" onClick={() => void load()} loading={busy} disabled={Boolean(missing)}>
          Set up in AWS
          <ArrowUpRightFromSquareIcon aria-hidden />
        </Button>
        {missing ?
          <span className="text-fg-subtle text-xs">{missing}</span>
        : null}
      </div>
      <InlineError error={error} />
      {setup ?
        <>
          {setup.name !== name ?
            <StatusLine className="text-sm">
              The setup in AWS is for a credential named “{setup.name}”. Use that name, or set up again.
            </StatusLine>
          : null}
          {setup.console_url ?
            <ol className="text-fg-subtle list-decimal space-y-1 pl-5 text-sm">
              <li>
                In the AWS tab, sign in as an administrator.{' '}
                <a
                  href={setup.console_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-accent-text hover:underline">
                  Open it again
                </a>
              </li>
              <li>Tick the box about IAM resources and choose Create stack. It takes under a minute.</li>
              <li>Copy SetupCode from the Outputs tab and paste it here.</li>
            </ol>
          : <p className="text-fg-subtle text-sm">
              AWS has no setup page for {setup.region}. Run the commands below instead.
            </p>
          }
          <details open={!setup.console_url}>
            <summary className="text-fg-subtle hover:text-fg cursor-pointer text-sm">Use the AWS CLI instead</summary>
            <div className="mt-2 space-y-2">
              <pre className="border-line text-fg max-h-80 overflow-auto rounded-md border bg-black/40 px-2.5 py-2 font-mono text-xs">
                {setup.commands}
              </pre>
              <div className="flex flex-wrap items-center gap-3">
                <Button type="button" variant="secondary" size="sm" onClick={() => void copy()}>
                  <CopyIcon aria-hidden />
                  Copy
                </Button>
                <span className="text-fg-subtle text-xs">
                  Run them in a shell signed in to AWS as an administrator, then paste the last line here.
                </span>
              </div>
            </div>
          </details>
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
  bucket,
}: {
  idPrefix: string
  stored: RolesAnywhere | null
  values: RolesAnywhereValues
  problems: Partial<RolesAnywhereValues>
  onChange: (values: RolesAnywhereValues) => void
  target: SetupTarget
  region: string
  bucket?: SetupBucket
}) => {
  const [code, setCode] = useState('')
  const paste = (text: string) => {
    setCode(text)
    const arns = fromSetupCode(text)
    if (arns) onChange(arns)
  }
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
      <AwsSetup idPrefix={idPrefix} target={target} region={region} bucket={bucket} />
      <Field
        label="Setup code"
        htmlFor={`${idPrefix}-setup-code`}
        error={
          code.trim() && !fromSetupCode(code) ? 'That isn’t a setup code. Copy SetupCode from the stack’s Outputs tab.' : undefined
        }
        hint="From AWS, when the setup there is complete.">
        <Input
          id={`${idPrefix}-setup-code`}
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          placeholder="arn:aws:rolesanywhere:…"
          value={code}
          aria-invalid={Boolean(code.trim() && !fromSetupCode(code))}
          onChange={event => paste(event.target.value)}
        />
      </Field>
      <details open={Boolean(stored)}>
        <summary className="text-fg-subtle hover:text-fg cursor-pointer text-sm">The three ARNs</summary>
        <div className="mt-3 space-y-4">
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
        </div>
      </details>
      {stored?.certificate_source === 'files' ?
        <p className="text-fg-subtle text-sm">
          Signs in with the certificate file <code className="font-mono text-xs">{stored.certificate_path}</code> on the
          server. Change it with <code className="font-mono text-xs">vh</code> there.
        </p>
      : null}
    </div>
  )
}
