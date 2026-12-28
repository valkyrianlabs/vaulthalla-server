import { test } from 'node:test'
import assert from 'node:assert/strict'
import { describeAudience, presetText, whatTheySee } from './shareMeta.ts'

test('says what happens when somebody opens the link, for every kind of it', () => {
  const says = (preset: 'download' | 'access' | 'upload', named: boolean, isDirectory: boolean) => whatTheySee({ preset, named, isDirectory })
  assert.equal(says('download', false, false), 'The download starts as soon as they open the link.')
  assert.equal(says('download', false, true), 'The download starts as soon as they open the link, as one ZIP file.')
  assert.equal(says('download', true, false), 'They enter their email address and the code we send there. Then the download starts.')
  assert.equal(says('download', true, true), 'They enter their email address and the code we send there. Then the download starts, as one ZIP file.')
  assert.match(says('access', false, true), /^They can look through the folder/)
  assert.match(says('access', true, false), /Then they see the file on a page/)
  assert.match(says('upload', false, true), /^They get a page to drop files into/)
})

test('a single file is not called a folder', () => {
  for (const preset of ['download', 'access'] as const) assert.doesNotMatch(presetText(preset, false).description, /folder|ZIP/)
})

test('says who may open a link, also where an older one kept no address', () => {
  const named = (...emails: (string | null)[]) =>
    describeAudience({ access_mode: 'email_validated', recipients: emails.map(email => ({ email, vault_role_id: 1 })) })
  assert.equal(describeAudience({ access_mode: 'public', recipients: [] }), 'Anyone with the link')
  assert.equal(named('alex@example.com'), 'alex@example.com')
  assert.equal(named('alex@example.com', null, 'sam@example.com'), 'alex@example.com and 2 more')
  assert.equal(named(null), 'One named person')
  assert.equal(named(null, null), '2 named people')
})
