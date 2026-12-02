/**
 * AI dynamic audit unit tests.
 */

import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import {
  buildPrompts,
  collectSources,
  createAiAudit,
  estimateCost,
  estimateTokens,
  isOffpeak,
  parseAnswer,
  usageTokens,
} from '../src/ai-audit.js'
import { createAiAuditRoute } from '../src/ai-audit-route.js'
import { buildAuditFeed } from '../src/audit-feed.js'
import { resolveConfig } from '../src/config.js'

function tempDir() {
  const dir = join(tmpdir(), `dsh-vigil-ai-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`)
  mkdirSync(dir, { recursive: true })
  return dir
}

test('ai audit: off-peak window and cost helpers', () => {
  const at = (hour, minute) => new Date(2026, 0, 1, hour, minute)
  assert.equal(isOffpeak(at(2, 0), { start: '00:30', end: '08:30' }), true)
  assert.equal(isOffpeak(at(12, 0), { start: '00:30', end: '08:30' }), false)
  assert.equal(isOffpeak(at(23, 30), { start: '23:00', end: '01:00' }), true)
  assert.equal(isOffpeak(at(0, 30), { start: '23:00', end: '01:00' }), true)
  assert.equal(isOffpeak(at(12, 0), { start: '23:00', end: '01:00' }), false)
  assert.equal(estimateTokens(320), 107)
  assert.equal(estimateCost(1_000_000, 1_000_000, { input: 2, output: 8 }), 10)
  assert.equal(estimateCost(100, 100, { input: 0, output: 0 }), null)
  assert.deepEqual(usageTokens({ inputTokens: 3, outputTokens: 4 }), { input: 3, output: 4 })
  assert.deepEqual(usageTokens({ prompt_tokens: 5, completion_tokens: 6 }), { input: 0, output: 0 })
})

test('ai audit: source collection is bounded and skips binaries/node_modules', () => {
  const dir = tempDir()
  try {
    writeFileSync(join(dir, 'index.js'), 'console.log(1)')
    writeFileSync(join(dir, 'extra.js'), 'console.log(2)')
    mkdirSync(join(dir, 'node_modules', 'dep'), { recursive: true })
    writeFileSync(join(dir, 'node_modules', 'dep', 'index.js'), 'ignored')
    writeFileSync(join(dir, 'logo.png'), Buffer.from([0, 1, 2]))
    const sources = collectSources(dir, { maxFiles: 10, maxBytes: 100000 })
    assert.deepEqual(sources.files.map(file => file.path).sort(), ['extra.js', 'index.js'])
    const limited = collectSources(dir, { maxFiles: 1, maxBytes: 100000 })
    assert.equal(limited.truncated, true)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('ai audit: prompts and answer parsing', () => {
  const prompts = buildPrompts({ name: 'demo', version: '1.0.0' }, { files: [{ path: 'a.js', text: 'x' }], filesSeen: 1, bytes: 1, truncated: false }, 'static ok', 'zh')
  assert.match(prompts.system, /JSON/)
  assert.match(prompts.user, /demo@1\.0\.0/)
  const answer = parseAnswer('```json\n{"risk":"high","summary":"s","findings":[{"severity":"blocker","file":"a.js","line":2,"title":"t","why":"w","evidence":"e"}],"limitations":"l"}\n```')
  assert.equal(answer.risk, 'high')
  assert.equal(answer.findings.length, 1)
  assert.equal(parseAnswer('not json'), null)
  assert.equal(parseAnswer('{}').risk, 'low')
})

test('ai audit: run uses the llm service, records usage/cost and persists the result', async () => {
  const dir = tempDir()
  const state = tempDir()
  try {
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'demo-plugin', version: '2.1.0' }))
    writeFileSync(join(dir, 'index.js'), 'export const x = 1')
    const calls = []
    const fakeLlm = {
      listProviders: async () => [{ id: 'p', name: 'P', models: [{ id: 'm' }] }],
      listModels: async () => [{ id: 'm', name: 'M' }],
      resolveModelInfo: async () => ({ reasoning: { efforts: [] } }),
      prepareCall: async (route, signal) => {
        calls.push({ route, aborted: signal?.aborted === true })
        return {
          config: { provider: route.provider, model: route.model },
          stream: async function* () {
            yield { type: 'text-delta', text: JSON.stringify({ risk: 'medium', summary: 's', findings: [{ severity: 'review', file: 'index.js', line: 1, title: 't', why: 'w', evidence: 'e' }], limitations: 'l' }) }
            yield { type: 'usage', usage: { inputTokens: 1000, outputTokens: 500 } }
            yield { type: 'finish', reason: { kind: 'stop' } }
          },
        }
      },
    }
    const service = createAiAudit({
      config: { aiAudit: { enabled: true, when: 'always', prices: { input: 2, output: 8 }, maxFiles: 10, maxBytes: 100000 }, locale: 'zh' },
      paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
      getLlm: () => fakeLlm,
      locale: 'zh',
    })
    const result = await service.run({ dir, reason: 'test' })
    assert.equal(result.result.risk, 'medium')
    assert.deepEqual(result.tokens, { input: 1000, output: 500 })
    assert.equal(result.cost, 0.006)
    assert.equal(calls.length, 1)
    assert.equal(calls[0].route.provider, 'p')
    const persisted = JSON.parse(readFileSync(join(state, 'ai-audit', 'demo-plugin@2.1.0.json'), 'utf8'))
    assert.equal(persisted.result.risk, 'medium')
    assert.equal(service.summary().last.cost, 0.006)
    assert.equal(service.summary().recent[0].risk, 'medium')
    assert.equal(service.recent()[0].findings, 1)
    assert.equal(service.shouldAutoRun().run, true)
  } finally {
    rmSync(dir, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})

test('ai audit: discovers a model through listModels when no route is configured', async () => {
  const root = tempDir()
  const state = tempDir()
  try {
    const dir = join(root, 'demo')
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }))
    writeFileSync(join(dir, 'index.js'), 'export function apply() {}')
    const service = createAiAudit({
      config: { aiAudit: { enabled: true, when: 'always' } },
      paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
      locale: 'zh',
      getLlm: () => ({
        listProviders: async () => [{ id: 'deepseek-account', name: 'DeepSeek' }],
        listModels: async provider => (provider === 'deepseek-account' ? [{ id: 'deepseek-v4-flash', name: 'Flash' }] : []),
        resolveModelInfo: async () => ({ reasoning: { efforts: [] } }),
        prepareCall: async () => ({
          config: {},
          stream: async function* () {
            yield { type: 'text-delta', text: '{"risk":"low","summary":"ok","findings":[],"limitations":""}' }
            yield { type: 'usage', usage: { inputTokens: 10, outputTokens: 5 } }
            yield { type: 'finish', reason: { kind: 'stop' } }
          },
        }),
      }),
    })
    const result = await service.run({ dir })
    assert.equal(result.model.provider, 'deepseek-account')
    assert.equal(result.model.model, 'deepseek-v4-flash')
    assert.equal(result.result.risk, 'low')
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})

test('ai audit: auto-run decision, deferred queue and config defaults', () => {
  const state = tempDir()
  try {
    const service = createAiAudit({
      config: { aiAudit: { enabled: true, when: 'offpeak', offpeak: { start: '00:30', end: '08:30' } }, locale: 'zh' },
      paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
      getLlm: () => null,
      locale: 'zh',
    })
    assert.equal(service.shouldAutoRun(new Date(2026, 0, 1, 2, 0)).run, true)
    assert.equal(service.shouldAutoRun(new Date(2026, 0, 1, 12, 0)).run, false)
    service.defer('D:/pending', 'outside-window')
    const pending = service.takeDeferred()
    assert.equal(pending.length, 1)
    assert.equal(pending[0].dir, 'D:/pending')
    assert.equal(service.takeDeferred().length, 0)
  } finally {
    rmSync(state, { recursive: true, force: true })
  }
  const { config, warnings } = resolveConfig({ aiAudit: { when: 'sometimes' } })
  assert.equal(config.aiAudit.enabled, false)
  assert.equal(config.aiAudit.when, 'offpeak')
  assert.ok(warnings.some(warning => String(warning).includes('aiAudit.when')))
  assert.equal(config.oobe.completedAt, '')
  assert.match(config.paths.aiAuditDir.replace(/\\/g, '/'), /vigil\/ai-audit$/)
})

test('feed: install audits carry the matching AI audit result', () => {
  const runtime = {
    config: { mode: 'enforce', locale: 'zh', notify: {}, killSwitch: {}, auditLog: {} },
    audit: { read: () => [] },
    aiAudit: {
      summary: () => ({
        enabled: true,
        recent: [{ plugin: { name: 'demo', version: '1.0.0' }, risk: 'high', findings: 2, summary: 's', cost: 0.01, at: 'x' }],
      }),
    },
  }
  const deps = {
    installWatcher: {
      list: () => [
        { name: 'demo', version: '1.0.0', at: 'x' },
        { name: 'other', version: '2.0.0', at: 'y' },
      ],
    },
  }
  const feed = buildAuditFeed(runtime, deps, { limit: 10, installWatcher: deps.installWatcher })
  // OOBE visibility is driven by the same feed snapshot the modal reads.
  assert.equal(feed.oobeDone, false)
  const doneFeed = buildAuditFeed({
    ...runtime,
    config: { ...runtime.config, oobe: { completedAt: '2026-01-01T00:00:00.000Z' } },
  }, deps, { limit: 10, installWatcher: deps.installWatcher })
  assert.equal(doneFeed.oobeDone, true)
  assert.equal(feed.installAudits[0].ai.risk, 'high')
  assert.equal(feed.installAudits[1].ai, undefined)
})

test('ai audit: route exposes status/catalog/estimate/run', async () => {
  const dir = tempDir()
  const state = tempDir()
  try {
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }))
    writeFileSync(join(dir, 'index.js'), 'x')
    const service = createAiAudit({
      config: { aiAudit: { enabled: true, when: 'always', maxFiles: 5, maxBytes: 100000 }, locale: 'en' },
      paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
      getLlm: () => ({ listProviders: async () => [], prepareCall: async () => ({ config: {}, stream: async function* () { yield { type: 'finish', reason: { kind: 'stop' } } } }) }),
      locale: 'en',
    })
    const route = createAiAuditRoute({ getAiAudit: () => service })
    const call = body => route.fetch(new Request('http://x', { method: 'POST', body: JSON.stringify(body) }))
    const status = await (await call({ action: 'status' })).json()
    assert.equal(status.ok, true)
    const catalog = await (await call({ action: 'catalog' })).json()
    assert.equal(catalog.ok, true)
    const estimate = await (await call({ action: 'estimate', dir })).json()
    assert.equal(estimate.ok, true)
    assert.ok(estimate.estimate.inputTokens > 0)
    const missing = await (await call({ action: 'run' })).json()
    assert.equal(missing.error, 'dir-required')
    assert.equal(existsSync(join(state, 'ai-audit')), false)
  } finally {
    rmSync(dir, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})
