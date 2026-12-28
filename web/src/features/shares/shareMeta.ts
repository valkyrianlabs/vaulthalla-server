import type { ShareLink, ShareLinkType, ShareOperation } from '@/models/linkShare'
import type { Tone } from '@/lib/tone'
import { shareOperations } from '../../util/shareOperations.ts'

export type SharePreset = 'access' | 'download' | 'upload'

// What a link gives, in the words of its dialog, its list and its documentation. `file` is the text for a single file.
export const PRESETS: Record<SharePreset, { title: string; description: string; file?: { title: string; description: string }; role: string; linkType: ShareLinkType; dirOnly?: boolean }> = {
  download: {
    title: 'Just the download',
    description: 'The whole folder as one ZIP file. No list of what is in it.',
    file: { title: 'Just the download', description: 'The file, and nothing else.' },
    role: 'share_download_only',
    linkType: 'download',
  },
  access: {
    title: 'Browse and download',
    description: 'They look through the folder and take what they like.',
    file: { title: 'Look at it, then download', description: 'A page that shows the file and has a download button.' },
    role: 'share_browse_download',
    linkType: 'access',
  },
  upload: {
    title: 'Let people upload',
    description: 'They put files into the folder. They don’t see what is in it.',
    role: 'share_upload_dropbox',
    linkType: 'upload',
    dirOnly: true,
  },
}

export const presetText = (preset: SharePreset, isDirectory: boolean) => (!isDirectory && PRESETS[preset].file) || PRESETS[preset]

export const presetOf = (share: Pick<ShareLink, 'link_type'>): SharePreset => share.link_type

// What happens when somebody opens the link.
export const whatTheySee = ({ preset, named, isDirectory }: { preset: SharePreset; named: boolean; isDirectory: boolean }) => {
  const zip = isDirectory ? ', as one ZIP file' : ''
  const then =
    preset === 'download' ? (named ? `the download starts${zip}.` : `the download starts as soon as they open the link${zip}.`)
    : preset === 'upload' ? 'they get a page to drop files into. They don’t see what is already there.'
    : isDirectory ? 'they can look through the folder and download what they like.'
    : 'they see the file on a page, with a button to download it.'
  return named ?
      `They enter their email address and the code we send there. Then ${then}`
    : then.charAt(0).toUpperCase() + then.slice(1)
}

export const presetOperations = (preset: SharePreset, isDirectory: boolean): ShareOperation[] => {
  if (preset === 'upload') return ['upload']
  if (preset === 'download') return isDirectory ? ['metadata', 'list', 'download'] : ['metadata', 'download']
  return isDirectory ? ['metadata', 'list', 'preview', 'download'] : ['metadata', 'preview', 'download']
}

export type ShareState = 'active' | 'expired' | 'revoked' | 'disabled'

export const shareState = (share: Pick<ShareLink, 'revoked_at' | 'disabled_at' | 'expires_at'>): ShareState => {
  if (share.revoked_at) return 'revoked'
  if (share.disabled_at) return 'disabled'
  if (share.expires_at && Date.parse(share.expires_at) < Date.now()) return 'expired'
  return 'active'
}

export const shareStateTone: Record<ShareState, Tone> = { active: 'ok', expired: 'warn', disabled: 'warn', revoked: 'neutral' }

const OP_LABEL: Record<ShareOperation, string> = {
  metadata: 'details',
  list: 'browse',
  preview: 'preview',
  download: 'download',
  upload: 'upload',
  mkdir: 'create folders',
  overwrite: 'overwrite',
}

export const describeOps = (ops: ShareLink['allowed_ops']) => {
  const list = shareOperations(ops).filter(op => op !== 'metadata')
  return list.length ? list.map(op => OP_LABEL[op]).join(', ') : 'nothing'
}

export const describeLink = (share: Pick<ShareLink, 'link_type' | 'allowed_ops'>) =>
  share.link_type === 'download' ? 'just the download' : describeOps(share.allowed_ops)

// "alex@example.com and 2 more". Older links kept no address until its owner used the link.
export const describeAudience = (share: Pick<ShareLink, 'access_mode' | 'recipients'>) => {
  if (share.access_mode === 'public') return 'Anyone with the link'
  const all = share.recipients ?? []
  const [first] = all.flatMap(r => (r.email ? [r.email] : []))
  if (!first) return all.length === 1 ? 'One named person' : `${all.length || 'No'} named people`
  return all.length > 1 ? `${first} and ${all.length - 1} more` : first
}

export const publicUrl = (path: string) => (typeof window === 'undefined' ? path : new URL(path, window.location.origin).toString())
