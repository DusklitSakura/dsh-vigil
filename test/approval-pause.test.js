/**
 * Approval timeout pause/resume: the confirmation dialog pauses the fail-closed
 * countdown while a paid AI analysis runs and resumes afterwards.
 */

import assert from 'node:assert/strict'
import test from 'node:test'

import { createApprovalQueue, createApprovalRoute } from '../src/approval.js'

test('approval: pause/resume extends the fail-closed timer', async () => {
  const queue = createApprovalQueue({ timeoutMs: 6000 })
  const waiting = queue.request({ tool: 'plugin_manager', reason: 'local install' })
  const entry = queue.list()[0]
  assert.ok(entry, 'request must be pending')
  assert.equal(entry.paused, false)
  const originalExpiry = Date.parse(entry.expiresAt)

  const paused = queue.pause(entry.id)
  assert.equal(paused.ok, true)
  assert.equal(paused.paused, true)
  assert.equal(queue.list()[0].paused, true)

  // Hold it longer than the remaining timeout would have allowed.
  await new Promise(resolve => setTimeout(resolve, 120))
  const resumed = queue.resume(entry.id)
  assert.equal(resumed.ok, true)
  assert.equal(resumed.paused, false)
  assert.ok(Date.parse(resumed.expiresAt) >= originalExpiry, 'resume must not shorten the deadline')
  assert.equal(queue.list()[0].paused, false)

  queue.resolve(entry.id, 'deny')
  assert.equal((await waiting).action, 'deny')
  queue.dispose()
})

test('approval route: pause and resume actions are accepted', async () => {
  const queue = createApprovalQueue({ timeoutMs: 6000 })
  const waiting = queue.request({ tool: 'plugin_manager', reason: 'local install' })
  const route = createApprovalRoute({ getQueue: () => queue })
  const post = body => route.fetch(new Request('http://x/api/dsh-vigil/approval', {
    method: 'POST',
    body: JSON.stringify(body),
  }))
  const id = queue.list()[0].id
  const paused = await (await post({ id, action: 'pause' })).json()
  assert.equal(paused.ok, true)
  assert.equal(paused.paused, true)
  const resumed = await (await post({ id, action: 'resume' })).json()
  assert.equal(resumed.ok, true)
  assert.equal(resumed.paused, false)
  queue.resolve(id, 'deny')
  await waiting
  queue.dispose()
})
