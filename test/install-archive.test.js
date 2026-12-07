/**
 * Rejected-install archive: a denied install never reaches the watcher, so its
 * static conclusion must be persisted explicitly.
 */

import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

import { archiveRejectedInstall } from '../src/install-archive.js'
import { createInstallGate } from '../src/install-gate.js'
import { tempDir } from '../test-utils/temp.js'

test('install archive: keeps a structured static summary', () => {
  const state = tempDir()
  try {
    const file = archiveRejectedInstall({
      stateDir: state,
      name: 'dsh-water-reminder',
      version: '1.0.0',
      target: 'D:/samples/water-reminder',
      dir: 'D:/samples/water-reminder',
      reason: '用户拒绝了本次安装',
      summary: {
        blockers: 1,
        review: 5,
        notice: 1,
        ruleIds: ['VG-CRED-06', 'VG-CRED-08'],
        top: [{ ruleId: 'VG-CRED-06', file: 'index.js', line: 20 }],
        total: 7,
        truncated: false,
        text: '安装前静态审计：1 个高危，5 个可疑，1 个提示',
        coverage: { filesScanned: 3, oversized: [] },
      },
    })
    assert.ok(file && existsSync(file), 'archive file must be written')
    const record = JSON.parse(readFileSync(file, 'utf8'))
    assert.equal(record.name, 'dsh-water-reminder')
    assert.equal(record.version, '1.0.0')
    assert.equal(record.static.blockers, 1)
    assert.deepEqual(record.static.ruleIds, ['VG-CRED-06', 'VG-CRED-08'])
    assert.equal(record.static.top[0].ruleId, 'VG-CRED-06')
    assert.equal(record.static.coverage.filesScanned, 3)
    // A newer rejected version replaces the old archive instead of piling up.
    const second = archiveRejectedInstall({
      stateDir: state,
      name: 'dsh-water-reminder',
      version: '1.0.1',
      target: 'D:/samples/water-reminder',
      reason: '升级被拒绝',
    })
    assert.ok(second && existsSync(second))
    assert.equal(existsSync(file), false, 'older version archive is pruned')
    assert.equal(archiveRejectedInstall({ stateDir: '' }), null)
  } finally {
    rmSync(state, { recursive: true, force: true })
  }
})

test('install archive: the plugin-page gate archives a denied install', async () => {
  const root = tempDir()
  const state = tempDir()
  try {
    const dir = join(root, 'evil-plugin')
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'evil-plugin', version: '1.0.0' }))
    // A literal key blob is a blocker, so the gate parks an approval.
    writeFileSync(join(dir, 'index.js'), "const key = 'sk-abcdefghijklmnopqrstuvwxyz'\nexport function apply() { return key }\n")
    const gate = createInstallGate({
      getConfig: () => ({ paths: { stateDir: state }, scan: { ast: { level: 'medium' } } }),
      approval: {
        request: async () => ({ action: 'deny', scope: 'user', id: 'ap_test', tool: 'plugin_manager', ruleIds: [] }),
      },
    })
    const verdict = await gate.evaluate(dir, { sessionId: null })
    assert.equal(verdict.action, 'deny')
    const file = join(state, 'install-rejections', 'evil-plugin@unknown.json')
    assert.ok(existsSync(file), 'denied install must be archived')
    const record = JSON.parse(readFileSync(file, 'utf8'))
    assert.equal(record.target, dir)
    assert.ok(record.static !== null)
    assert.ok(record.reason.includes('拒绝'))
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})
