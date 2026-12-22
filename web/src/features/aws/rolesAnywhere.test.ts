import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fromSetupCode, rolesAnywhereProblems, toRolesAnywhere, withArns } from './rolesAnywhere.ts'

const arns = {
  trust_anchor_arn: 'arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/11111111-2222-3333-4444-555555555555',
  profile_arn: 'arn:aws:rolesanywhere:us-east-1:123456789012:profile/11111111-2222-3333-4444-555555555555',
  role_arn: 'arn:aws:iam::123456789012:role/vaulthalla',
}

test('well-formed ARNs pass, and an ARN in the wrong field does not', () => {
  assert.deepEqual(rolesAnywhereProblems(arns), {})
  const swapped = rolesAnywhereProblems({ ...arns, profile_arn: arns.role_arn, role_arn: arns.profile_arn })
  assert.deepEqual(Object.keys(swapped).sort(), ['profile_arn', 'role_arn'])
})

test('a setup code is any text that names the three ARNs once', () => {
  const code = `${arns.trust_anchor_arn},${arns.profile_arn},${arns.role_arn}`
  assert.deepEqual(fromSetupCode(code), arns)
  assert.deepEqual(fromSetupCode(` ${code}\n`), arns)
  assert.deepEqual(fromSetupCode(`${arns.role_arn},${arns.trust_anchor_arn},${arns.profile_arn}`), arns)
  assert.deepEqual(
    fromSetupCode(`vh api-key create 'x' --trust-anchor ${arns.trust_anchor_arn} --profile ${arns.profile_arn} --role ${arns.role_arn}`),
    arns,
  )
  for (const bad of ['', 'yes', `${arns.trust_anchor_arn},${arns.profile_arn}`, `${code},${arns.role_arn}-other`])
    assert.equal(fromSetupCode(bad), null, bad)
})

test('editing the ARNs keeps the duration and certificate files and drops the server-set subject', () => {
  const stored = toRolesAnywhere({
    ...arns,
    duration_seconds: 3600,
    certificate_source: 'files',
    certificate_path: '/etc/pki/vh.pem',
    private_key_path: '/etc/pki/vh.key',
    subject: 'vaulthalla-abc',
  })
  const edited = withArns(stored, { ...arns, role_arn: ' arn:aws:iam::123456789012:role/other ' })
  assert.equal(edited.role_arn, 'arn:aws:iam::123456789012:role/other')
  assert.equal(edited.duration_seconds, 3600)
  assert.equal(edited.certificate_source, 'files')
  assert.equal(edited.certificate_path, '/etc/pki/vh.pem')
  assert.equal('subject' in edited, false)
})
