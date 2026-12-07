/**
 * Content fingerprint, tamper-evident audit cache and fingerprint-bound AI
 * result tests.
 */

import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { createAiAudit } from '../src/ai-audit.js'
import { createAiAuditRoute } from '../src/ai-audit-route.js'
import { buildAuditFeed } from '../src/audit-feed.js'
import { createAuditCache } from '../src/audit-cache.js'
import { fingerprintDirectory } from '../src/audit/fingerprint.js'
import { createInstallWatcher } from '../src/install-watch.js'

function tempDir() {
  const dir = join(tmpdir(), `dsh-vigil-cache-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`)
  mkdirSync(dir, { recursive: true })
  return dir
}

function cachePayload(overrides = {}) {
  return {
    schema: 1,
    plugin: { name: 'demo', version: '1.0.0' },
    fingerprint: { algorithm: 'sha256', hash: 'a'.repeat(64), files: 1, bytes: 2 },
    static: { blockers: 0 },
    ai: null,
    savedAt: '2026-01-01T00:00:00.000Z',
    ...overrides,
  }
}

test('fingerprint: deterministic across order/mtime, skips dependency dirs and follows content', async () => {
  const root = tempDir()
  try {
    const first = join(root, 'first')
    const second = join(root, 'second')
    mkdirSync(join(first, 'src'), { recursive: true })
    mkdirSync(join(second, 'src'), { recursive: true })
    const manifest = JSON.stringify({ name: 'fp-demo', version: '1.0.0' })
    const source = 'export const value = 1\n'
    // Opposite creation order plus a different mtime: only content may matter.
    writeFileSync(join(first, 'package.json'), manifest)
    writeFileSync(join(first, 'src', 'index.js'), source)
    writeFileSync(join(second, 'src', 'index.js'), source)
    writeFileSync(join(second, 'package.json'), manifest)
    utimesSync(join(second, 'package.json'), new Date(0), new Date(0))

    const left = await fingerprintDirectory(first)
    const right = await fingerprintDirectory(second)
    assert.equal(left.algorithm, 'sha256')
    assert.equal(left.files, 2)
    assert.equal(left.bytes, Buffer.byteLength(manifest) + Buffer.byteLength(source))
    assert.equal(left.truncated, false)
    assert.equal(left.hash, right.hash, 'same content and paths must produce the same hash')

    // Dependency/VCS trees are outside the audible content.
    mkdirSync(join(first, 'node_modules', 'dep'), { recursive: true })
    writeFileSync(join(first, 'node_modules', 'dep', 'index.js'), 'console.log("ignored")\n')
    mkdirSync(join(first, '.git'), { recursive: true })
    writeFileSync(join(first, '.git', 'HEAD'), 'ref: refs/heads/main\n')
    const unchanged = await fingerprintDirectory(first)
    assert.equal(unchanged.hash, left.hash)

    // Build output IS content: a rebuilt bundle must invalidate the verdict.
    mkdirSync(join(first, 'dist'), { recursive: true })
    writeFileSync(join(first, 'dist', 'bundle.js'), 'ignored')
    const rebuilt = await fingerprintDirectory(first)
    assert.notEqual(rebuilt.hash, left.hash, 'build output must be part of the fingerprint')
    assert.equal(rebuilt.files, left.files + 1)

    // `lib` is the common payload directory: a one-byte change must be visible.
    mkdirSync(join(first, 'lib'), { recursive: true })
    writeFileSync(join(first, 'lib', 'index.js'), 'export const v = 1\n')
    const withLib = await fingerprintDirectory(first)
    writeFileSync(join(first, 'lib', 'index.js'), 'export const v = 2\n')
    const libChanged = await fingerprintDirectory(first)
    assert.equal(withLib.files, rebuilt.files + 1)
    assert.notEqual(libChanged.hash, withLib.hash, 'lib changes must change the fingerprint')

    // One changed byte changes the fingerprint.
    writeFileSync(join(first, 'src', 'index.js'), 'export const value = 2\n')
    const changed = await fingerprintDirectory(first)
    assert.notEqual(changed.hash, left.hash)

    assert.equal(await fingerprintDirectory(join(root, 'missing')), null, 'a missing directory has no fingerprint')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('fingerprint: truncation is a deterministic sorted prefix and cannot go empty', async () => {
  const root = tempDir()
  try {
    for (const name of ['c.js', 'a.js', 'b.js']) writeFileSync(join(root, name), `// ${name} `.padEnd(64, 'x'))
    writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'fp-limit', version: '1.0.0' }))
    const limited = await fingerprintDirectory(root, { maxFiles: 2, maxBytes: 1024 * 1024 })
    assert.equal(limited.files, 2)
    assert.equal(limited.truncated, true)
    const limitedAgain = await fingerprintDirectory(root, { maxFiles: 2, maxBytes: 1024 * 1024 })
    assert.equal(limitedAgain.hash, limited.hash, 'the truncated prefix must be stable')
    // Sorted order decides which files make the cut (a.js, b.js before others).
    const oneFile = await fingerprintDirectory(root, { maxFiles: 1, maxBytes: 1024 * 1024 })
    assert.equal(oneFile.files, 1)
    // The first file alone exceeds the byte budget: refuse rather than hash nothing.
    assert.equal(await fingerprintDirectory(root, { maxBytes: 4 }), null)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('audit cache: signed payloads round-trip, tampering is a miss and remove drops the entry', () => {
  const state = tempDir()
  try {
    const dir = join(state, 'audit-cache')
    const cache = createAuditCache({ dir, secretFile: join(dir, '.secret'), logger: { warn() {} } })
    assert.equal(cache.enabled, true)
    assert.match(readFileSync(join(dir, '.secret'), 'utf8'), /^[0-9a-f]{64}$/)

    const payload = cachePayload()
    assert.equal(cache.write('desktop', 'demo', '1.0.0', payload), true)
    assert.deepEqual(cache.read('desktop', 'demo', '1.0.0'), payload)
    assert.equal(cache.read('desktop', 'missing', '1.0.0'), null)

    const file = join(dir, 'desktop', 'demo@1.0.0.json')
    const document = JSON.parse(readFileSync(file, 'utf8'))
    assert.equal(typeof document.sig, 'string')
    assert.equal(document.payload.schema, 1)

    // A rewritten payload keeps the old signature: rejected.
    document.payload.static.blockers = 99
    writeFileSync(file, JSON.stringify(document))
    assert.equal(cache.read('desktop', 'demo', '1.0.0'), null)

    // A bogus signature is equally rejected.
    assert.equal(cache.write('desktop', 'demo', '1.0.0', payload), true)
    const resigned = JSON.parse(readFileSync(file, 'utf8'))
    resigned.sig = '0'.repeat(64)
    writeFileSync(file, JSON.stringify(resigned))
    assert.equal(cache.read('desktop', 'demo', '1.0.0'), null)

    // Removing drops the entry; malformed payloads are never written.
    assert.equal(cache.write('desktop', 'demo', '1.0.0', payload), true)
    assert.equal(cache.remove('desktop', 'demo', '1.0.0'), true)
    assert.equal(cache.read('desktop', 'demo', '1.0.0'), null)
    assert.equal(cache.write('desktop', 'bad', '1.0.0', { schema: 1 }), false)

    const disabled = createAuditCache({ dir: '', secretFile: '' })
    assert.equal(disabled.enabled, false)
    assert.equal(disabled.write('p', 'n', 'v', payload), false)
    assert.equal(disabled.read('p', 'n', 'v'), null)
  } finally {
    rmSync(state, { recursive: true, force: true })
  }
})

test('install watcher: a verified cache hit skips the scanner while manual scans always re-scan', async () => {
  const root = tempDir()
  try {
    const dshHome = join(root, '.dsh')
    const profileDir = join(dshHome, 'profiles', 'desktop')
    mkdirSync(join(profileDir, 'node_modules'), { recursive: true })
    writeFileSync(join(profileDir, 'package.json'), JSON.stringify({ dependencies: {} }))
    const pluginDir = join(profileDir, 'node_modules', 'cached-plugin')
    mkdirSync(pluginDir, { recursive: true })
    writeFileSync(join(pluginDir, 'package.json'), JSON.stringify({ name: 'cached-plugin', version: '1.2.3' }))
    writeFileSync(join(pluginDir, 'index.js'), 'export const x = 1\n')

    const cacheDir = join(root, 'state', 'audit-cache')
    const cache = createAuditCache({ dir: cacheDir, secretFile: join(cacheDir, '.secret'), logger: { warn() {} } })
    const scans = []
    const records = []
    const watcher = createInstallWatcher({
      dshHome,
      cache,
      scan: async dir => {
        scans.push(dir)
        return { findings: [], summary: { blocker: 0, review: 1, notice: 0 } }
      },
      record: entry => records.push(entry),
    })

    assert.deepEqual(await watcher.check(), [], 'the first pass takes a baseline')

    const manifest = join(profileDir, 'package.json')
    writeFileSync(manifest, JSON.stringify({ dependencies: { 'cached-plugin': '1.2.3' } }))
    const installed = await watcher.check()
    assert.equal(scans.length, 1)
    assert.equal(installed.length, 1)
    assert.equal(installed[0].cacheHit, false)
    assert.ok(typeof installed[0].fingerprint?.hash === 'string')
    const cached = cache.read('desktop', 'cached-plugin', '1.2.3')
    assert.equal(cached.static.review, 1)
    assert.equal(cached.fingerprint.hash, installed[0].fingerprint.hash)

    // A range-only change is an `update` of identical content: reuse the verdict.
    writeFileSync(manifest, JSON.stringify({ dependencies: { 'cached-plugin': '^1.2.3' } }))
    const updated = await watcher.check()
    assert.equal(scans.length, 1, 'the cached update must not call the scanner')
    assert.equal(updated.length, 1)
    assert.equal(updated[0].scanReason, 'update')
    assert.equal(updated[0].cacheHit, true)
    assert.equal(updated[0].review, 1)
    assert.ok(records.some(entry => /缓存复用/.test(entry.reason)), 'the audit log must say the verdict was reused')
    assert.ok(records.some(entry => entry.extra?.cacheHit === true && entry.extra?.fingerprint === cached.fingerprint.hash))

    // Manual re-scans bypass the cache and refresh it.
    const manual = await watcher.rescan({ target: 'cached-plugin' })
    assert.equal(scans.length, 2)
    assert.equal(manual[0].scanReason, 'manual')
    assert.equal(manual[0].cacheHit, false)

    // Changed content invalidates the entry even at the same version.
    writeFileSync(join(pluginDir, 'index.js'), 'export const x = 2\n')
    writeFileSync(manifest, JSON.stringify({ dependencies: { 'cached-plugin': '~1.2.3' } }))
    const rescanned = await watcher.check()
    assert.equal(scans.length, 3, 'a content change must force a scan')
    assert.equal(rescanned[0].cacheHit, false)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('ai audit: fingerprint-bound full result, detail, locale override and cache payload', async () => {
  const root = tempDir()
  const state = tempDir()
  try {
    const dir = join(root, 'demo')
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'locale-demo', version: '2.0.0' }))
    writeFileSync(join(dir, 'index.js'), 'export const x = 1\n')

    /** @type {string[]} */
    const systems = []
    const answer = JSON.stringify({
      risk: 'medium',
      summary: 's',
      findings: [{ severity: 'review', file: 'index.js', line: 1, title: 't', why: 'w', evidence: 'e' }],
      limitations: 'l',
    })
    const fakeLlm = {
      listProviders: async () => [{ id: 'p', models: [{ id: 'm' }] }],
      listModels: async () => [{ id: 'm' }],
      resolveModelInfo: async () => ({ reasoning: { efforts: [] } }),
      prepareCall: async route => ({
        config: { provider: route.provider, model: route.model },
        stream: options => (async function* () {
          systems.push(options.system)
          yield { type: 'text-delta', text: answer }
          yield { type: 'usage', usage: { inputTokens: 1000, outputTokens: 500 } }
          yield { type: 'finish', reason: { kind: 'stop' } }
        })(),
      }),
    }
    /** @type {any[]} */
    const saved = []
    const service = createAiAudit({
      config: { aiAudit: { enabled: true, when: 'always', pricing: { mode: 'custom' }, prices: { input: 2, output: 8 }, maxFiles: 10, maxBytes: 100000 }, locale: 'zh' },
      paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
      getLlm: () => fakeLlm,
      locale: 'zh',
      saveCache: payload => saved.push(payload),
    })

    const result = await service.run({ dir, locale: 'en' })
    const expectedFingerprint = await fingerprintDirectory(dir)
    assert.match(systems[0], /You are a plugin supply-chain security auditor/)
    assert.equal(result.result.risk, 'medium')
    assert.equal(result.fingerprint.hash, expectedFingerprint.hash)

    const recent = service.summary().recent[0]
    assert.equal(recent.fingerprint.hash, expectedFingerprint.hash)
    assert.equal(recent.findings, 1)
    assert.equal(recent.detail.risk, 'medium')
    assert.deepEqual(recent.detail.findings[0], {
      severity: 'review',
      title: 't',
      file: 'index.js',
      line: 1,
      why: 'w',
      evidence: 'e',
    })
    assert.equal(recent.detail.limitations, 'l')

    const persisted = JSON.parse(readFileSync(join(state, 'ai-audit', 'locale-demo@2.0.0.json'), 'utf8'))
    assert.equal(persisted.fingerprint.hash, expectedFingerprint.hash)
    assert.equal(persisted.model.provider, 'p')
    assert.equal(persisted.result.summary, 's')
    assert.equal(service.readResult('locale-demo', '2.0.0').result.risk, 'medium')
    assert.equal(service.readResult('locale-demo', '9.9.9'), null)

    assert.equal(saved.length, 1)
    assert.equal(saved[0].fingerprint.hash, expectedFingerprint.hash)
    assert.equal(saved[0].ai.findings[0].why, 'w')
    assert.equal(saved[0].ai.limitations, 'l')
    assert.deepEqual(saved[0].ai.model, { provider: 'p', model: 'm', effort: '' })
    assert.equal(saved[0].plugin.dir, dir)

    // No override keeps the configured default language.
    await service.run({ dir })
    assert.match(systems[1], /插件供应链安全审计员/)

    // The feed carries the legacy count plus the expandable detail.
    const watcherList = () => [{ name: 'locale-demo', version: '2.0.0', profile: 'desktop', dir, fingerprint: result.fingerprint, cacheHit: false }]
    const feed = buildAuditFeed({
      config: { mode: 'enforce', locale: 'zh', notify: {}, killSwitch: {}, auditLog: {} },
      audit: { read: () => [] },
      aiAudit: service,
    }, {}, { limit: 10, installWatcher: { list: watcherList } })
    assert.equal(feed.installAudits[0].ai.findings, 1)
    assert.equal(feed.installAudits[0].ai.risk, 'medium')
    assert.equal(feed.installAudits[0].ai.prices.source, 'custom')
    assert.equal(feed.installAudits[0].ai.prices.currency, 'CNY')
    assert.equal(typeof feed.installAudits[0].ai.prices.peak, 'boolean')
    assert.equal(feed.installAudits[0].ai.detail.findings[0].why, 'w')
    assert.equal(feed.installAudits[0].fingerprint.hash, expectedFingerprint.hash)
    assert.equal(feed.installAudits[0].cacheHit, false)
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})

test('ai audit route: forwards a supported UI locale and ignores unsupported tags', async () => {
  /** @type {any[]} */
  const calls = []
  const service = {
    summary: () => ({}),
    readResult: (name, version) => ({ name, version, result: { risk: 'low' } }),
    run: async input => {
      calls.push(input)
      return { ok: true }
    },
    estimate: (dir, _limits, locale) => {
      calls.push({ dir, locale })
      return { inputTokens: 1, locale }
    },
  }
  const route = createAiAuditRoute({ getAiAudit: () => service })
  const call = body => route.fetch(new Request('http://dsh.invalid/api/dsh-vigil/ai-audit', {
    method: 'POST',
    body: JSON.stringify(body),
  }))
  await (await call({ action: 'run', dir: 'D:/plugin', locale: 'en' })).json()
  assert.equal(calls[0].locale, 'en')
  await (await call({ action: 'run', dir: 'D:/plugin', locale: 'fr' })).json()
  assert.equal(calls[1].locale, undefined, 'an unsupported tag must fall back to the service default')
  const estimate = await (await call({ action: 'estimate', dir: 'D:/plugin', locale: 'zh' })).json()
  assert.equal(estimate.estimate.locale, 'zh')
  assert.equal(calls[2].locale, 'zh')
  const detail = await (await call({ action: 'result', name: 'demo', version: '1.0.0' })).json()
  assert.equal(detail.ok, true)
  assert.equal(detail.result.result.risk, 'low')
  const missing = await (await call({ action: 'result', name: 'demo' })).json()
  assert.equal(missing.error, 'name-version-required')
})

test('audit cache: pruning keeps only the current version of a plugin', () => {
  const state = tempDir()
  try {
    const cache = createAuditCache({ dir: state, secretFile: join(state, '.secret') })
    assert.equal(cache.write('desktop', 'demo', '1.0.0', cachePayload({ plugin: { name: 'demo', version: '1.0.0' } })), true)
    assert.equal(cache.write('desktop', 'demo', '2.0.0', cachePayload({ plugin: { name: 'demo', version: '2.0.0' } })), true)
    assert.equal(cache.write('desktop', 'other', '1.0.0', cachePayload({ plugin: { name: 'other', version: '1.0.0' } })), true)
    assert.equal(cache.pruneVersions('desktop', 'demo', '2.0.0'), true)
    assert.equal(cache.read('desktop', 'demo', '1.0.0'), null)
    assert.ok(cache.read('desktop', 'demo', '2.0.0'))
    assert.ok(cache.read('desktop', 'other', '1.0.0'))
    assert.equal(cache.pruneVersions('desktop', 'demo', '2.0.0'), false)
  } finally {
    rmSync(state, { recursive: true, force: true })
  }
})
