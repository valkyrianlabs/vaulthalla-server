// IAM Roles Anywhere: how an AWS credential or SES email signs in without a long-lived access key. Mirrors
// aws::RolesAnywhere (core/include/aws/RolesAnywhere.hpp).

export type AuthMode = 'access_key' | 'roles_anywhere'

export interface RolesAnywhere {
  trust_anchor_arn: string
  profile_arn: string
  role_arn: string
  duration_seconds?: number | null
  certificate_source?: 'managed' | 'files'
  certificate_path?: string | null
  private_key_path?: string | null
  chain_path?: string | null
  subject?: string | null
}

export interface RolesAnywhereValues {
  trust_anchor_arn: string
  profile_arn: string
  role_arn: string
}

export const ACCESS_KEY_WARNING =
  'An IAM user’s access key never expires and is a known way to lose an AWS account. IAM Roles Anywhere is recommended instead.'

export const toRolesAnywhere = (input: unknown): RolesAnywhere | null => {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null
  const data = input as Record<string, unknown>
  const text = (key: string) => (typeof data[key] === 'string' ? (data[key] as string) : null)
  return {
    trust_anchor_arn: text('trust_anchor_arn') ?? '',
    profile_arn: text('profile_arn') ?? '',
    role_arn: text('role_arn') ?? '',
    duration_seconds: typeof data.duration_seconds === 'number' ? data.duration_seconds : null,
    certificate_source: data.certificate_source === 'files' ? 'files' : 'managed',
    certificate_path: text('certificate_path'),
    private_key_path: text('private_key_path'),
    chain_path: text('chain_path'),
    subject: text('subject'),
  }
}

export const toAuthMode = (input: unknown): AuthMode => (input === 'roles_anywhere' ? 'roles_anywhere' : 'access_key')

export const rolesAnywhereValues = (config: RolesAnywhere | null): RolesAnywhereValues => ({
  trust_anchor_arn: config?.trust_anchor_arn ?? '',
  profile_arn: config?.profile_arn ?? '',
  role_arn: config?.role_arn ?? '',
})

const shapes: { key: keyof RolesAnywhereValues; shape: RegExp; problem: string }[] = [
  {
    key: 'trust_anchor_arn',
    shape: /^arn:aws[a-z-]*:rolesanywhere:[a-z0-9-]+:\d{12}:trust-anchor\/\S+$/,
    problem: 'Use a trust anchor ARN: arn:aws:rolesanywhere:…:trust-anchor/…',
  },
  {
    key: 'profile_arn',
    shape: /^arn:aws[a-z-]*:rolesanywhere:[a-z0-9-]+:\d{12}:profile\/\S+$/,
    problem: 'Use a profile ARN: arn:aws:rolesanywhere:…:profile/…',
  },
  {
    key: 'role_arn',
    shape: /^arn:aws[a-z-]*:iam::\d{12}:role\/\S+$/,
    problem: 'Use a role ARN: arn:aws:iam::…:role/…',
  },
]

// The three ARNs in `text`: the SetupCode AWS shows, or any text that names each of them once. Null when one is missing
// or there twice. Mirrors aws::withSetupCode (core/src/aws/RolesAnywhere.cpp).
export const fromSetupCode = (text: string): RolesAnywhereValues | null => {
  const found: Partial<RolesAnywhereValues> = {}
  // A role's name may hold a comma, which also separates the ARNs: it ends where the next ARN starts.
  const arns =
    /arn:aws[a-z-]*:(?:rolesanywhere:[a-z0-9-]+:\d{12}:(trust-anchor|profile)\/[A-Za-z0-9-]+|iam::\d{12}:role\/(?:(?!,arn:)[\w+=,.@/-])+)/g
  for (const [arn, kind] of text.matchAll(arns)) {
    const key =
      kind === 'trust-anchor' ? 'trust_anchor_arn'
      : kind === 'profile' ? 'profile_arn'
      : 'role_arn'
    if (found[key] && found[key] !== arn) return null
    found[key] = arn
  }
  const { trust_anchor_arn, profile_arn, role_arn } = found
  return trust_anchor_arn && profile_arn && role_arn ? { trust_anchor_arn, profile_arn, role_arn } : null
}

// The server checks more (one account, one region); this catches an ARN pasted into the wrong field.
export const rolesAnywhereProblems = (values: RolesAnywhereValues): Partial<RolesAnywhereValues> => {
  const out: Partial<RolesAnywhereValues> = {}
  for (const { key, shape, problem } of shapes) if (!shape.test(values[key].trim())) out[key] = problem
  return out
}

// `config` with the edited ARNs: the duration and certificate files, set with the CLI, stay as they are.
export const withArns = (config: RolesAnywhere | null, values: RolesAnywhereValues): RolesAnywhere => {
  const out: RolesAnywhere = {
    ...(config ?? { certificate_source: 'managed' }),
    trust_anchor_arn: values.trust_anchor_arn.trim(),
    profile_arn: values.profile_arn.trim(),
    role_arn: values.role_arn.trim(),
  }
  delete out.subject // the server's to set
  return out
}
