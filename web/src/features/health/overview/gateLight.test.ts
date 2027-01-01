import assert from 'node:assert/strict'
import test from 'node:test'
import { FRAGMENT, SCENE, lightOf, rgbOf } from './gateLight.ts'

test('calm when well, slower and in the status colour when not, still when nobody answers', () => {
  const [well, warning, critical] = [lightOf('healthy', true), lightOf('warning', true), lightOf('critical', true)]
  assert.equal(well.token, '--accent')
  assert.equal(warning.token, '--warn')
  assert.equal(critical.token, '--danger')
  assert.ok(well.pulse < warning.pulse && warning.pulse < critical.pulse)
  assert.ok(well.pace > warning.pace && warning.pace > critical.pace)
  assert.deepEqual([lightOf('healthy', false).still, lightOf('healthy', false).token], [true, '--unknown'])
  // Not known yet: calm, never an alarm.
  assert.deepEqual(lightOf(null, true), well)
})

test('a token is read as a colour, and anything else is not', () => {
  assert.deepEqual(rgbOf(' #ff0080 '), [1, 0, 128 / 255])
  assert.equal(rgbOf('rgb(1 2 3)'), null)
  for (const [name] of SCENE) assert.match(FRAGMENT, new RegExp(`\\b${name}\\b`))
})
