import { test } from 'node:test'
import assert from 'node:assert/strict'
import { recipientKind, rootDownload, sessionlessUrl } from './recipient.ts'
import { describeLink } from '../shares/shareMeta.ts'

const folderOps = new Set(['metadata', 'list', 'download'])
const fileOps = new Set(['metadata', 'download'])

// Public and email-verified links reach the same ready state, so access mode plays no part in the choice.
test('a download link never gets the file browser', () => {
  assert.equal(recipientKind({ link_type: 'download', target_type: 'directory' }, folderOps), 'download')
  assert.equal(recipientKind({ link_type: 'download', target_type: 'file' }, fileOps), 'download')
})

test('access and upload links are unchanged', () => {
  assert.equal(recipientKind({ link_type: 'access', target_type: 'directory' }, folderOps), 'browser')
  assert.equal(recipientKind({ link_type: 'access', target_type: 'file' }, fileOps), 'browser')
  assert.equal(recipientKind({ link_type: 'upload', target_type: 'directory' }, new Set(['upload'])), 'dropbox')
})

test('a folder downloads the share root', () => {
  assert.deepEqual(rootDownload('directory', 'Tapes', null), { target: '/', label: 'Tapes', isDir: true })
})

test('a file downloads its own entry, or the root when it was not described', () => {
  const file = { id: 7, path: '/', name: 'tape.mkv' }
  assert.deepEqual(rootDownload('file', 'Tapes', file), { target: file, label: 'tape.mkv', isDir: false })
  assert.deepEqual(rootDownload('file', 'tape.mkv', null), { target: '/', label: 'tape.mkv', isDir: false })
})

test('only a public link downloads without a session', () => {
  assert.equal(sessionlessUrl({ access_mode: 'public' }, 'vhs_a b'), '/download/link?t=vhs_a%20b')
  assert.equal(sessionlessUrl({ access_mode: 'email_validated' }, 'vhs_a'), null)
})

test('a download link is listed as download only', () => {
  assert.equal(describeLink({ link_type: 'download', allowed_ops: ['metadata', 'list', 'download'] }), 'download only')
  assert.equal(describeLink({ link_type: 'access', allowed_ops: ['metadata', 'list', 'download'] }), 'browse, download')
})
