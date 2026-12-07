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
import { isPeakAt } from '../src/pricing.js'

function tempDir() {
  const dir = join(tmpdir(), `dsh-vigil-ai-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`)
  mkdirSync(dir, { recursive: true })
  return dir
}

/** Minimal llm service that answers with one valid low-risk JSON audit. */
function fakeAuditLlm(usage = { inputTokens: 1000, outputTokens: 500 }) {
  return {
    listProviders: async () => [{ id: 'p', name: 'P', models: [{ id: 'm' }] }],
    listModels: async () => [{ id: 'm', name: 'M' }],
    resolveModelInfo: async () => ({ reasoning: { efforts: [] } }),
    prepareCall: async route => ({
      config: { provider: route.provider, model: route.model },
      stream: async function* () {
        yield { type: 'text-delta', text: JSON.stringify({ risk: 'low', summary: 'ok', findings: [], limitations: '' }) }
        yield { type: 'usage', usage }
        yield { type: 'finish', reason: { kind: 'stop' } }
      },
    }),
  }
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

test('ai audit: collects lib payload, truncates entries head+tail and reports skipped files', () => {
  const dir = tempDir()
  try {
    mkdirSync(join(dir, 'lib'), { recursive: true })
    mkdirSync(join(dir, 'big'), { recursive: true })
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'entry-demo', version: '1.0.0', main: './lib/index.js' }))
    const head = '// head-marker\n'
    const tail = '\n// tail-marker\n'
    writeFileSync(join(dir, 'lib', 'index.js'), head + 'A'.repeat(200000) + tail)
    writeFileSync(join(dir, 'lib', 'extra.js'), 'export const extra = 1\n')
    writeFileSync(join(dir, 'big', 'skip.js'), 'export const skipped = 1\n')
    writeFileSync(join(dir, 'logo.png'), Buffer.from([0, 1, 2]))

    const sources = collectSources(dir, { maxFiles: 10, maxBytes: 1000000 })
    const paths = sources.files.map(file => file.path)
    assert.ok(paths.includes('lib/index.js'))
    assert.ok(paths.includes('lib/extra.js'), 'lib/ must be collected: it is the code that runs')
    const entry = sources.files.find(file => file.path === 'lib/index.js')
    assert.equal(entry.entry, true)
    assert.equal(entry.truncated, true)
    assert.match(entry.text, /head-marker/)
    assert.match(entry.text, /tail-marker/)
    assert.match(entry.text, /…\[truncated \d+ chars\]…/)
    assert.ok(sources.entries.includes('lib/index.js'))
    assert.ok(sources.skipped.some(item => item.path === 'logo.png' && item.reason === 'binary'), 'binary files are reported, not silently dropped')

    // A tight byte budget must surface in `skipped` instead of a silently empty audit.
    const budgeted = collectSources(dir, { maxFiles: 10, maxBytes: 50 })
    assert.equal(budgeted.truncated, true)
    assert.ok(budgeted.skipped.some(item => item.path === 'lib/index.js' && item.reason === 'budget'))
    assert.ok(budgeted.skipped.length <= 20)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('ai audit: prompts carry the audit-scope coverage contract in Chinese and English', () => {
  const sources = {
    files: [
      { path: 'lib/index.js', text: 'export const x = 1', truncated: true, entry: true, size: 10 },
      { path: 'src/a.js', text: 'export const y = 2', truncated: false, entry: false, size: 10 },
    ],
    entries: ['lib/index.js'],
    skipped: [
      { path: 'big.js', size: 999, reason: 'budget' },
      { path: 'blob.bin', size: 3, reason: 'binary' },
    ],
    filesSeen: 2,
    bytes: 20,
    truncated: true,
  }
  const coverage = { static: { filesScanned: 12, oversized: ['lib/huge.js'], skipped: 1, truncated: false, ignoredDirectories: ['dist'] } }
  const zh = buildPrompts({ name: 'demo', version: '1.0.0' }, sources, '安装前静态审计：0 个高危', 'zh', coverage)
  assert.match(zh.user, /审计范围/)
  assert.match(zh.user, /静态扫描/)
  assert.match(zh.user, /静态审计/)
  assert.match(zh.user, /lib\/huge\.js/)
  assert.match(zh.user, /未纳入/)
  assert.match(zh.user, /limitations/)
  // Plugin source is untrusted input: the prompt must say so and fence it.
  assert.match(zh.system, /不可信数据/)
  assert.match(zh.user, /<plugin-source path="lib\/index\.js（已截断）">/)
  assert.match(zh.user, /<\/plugin-source>/)
  const en = buildPrompts({ name: 'demo', version: '1.0.0' }, sources, 'install scan: 0 blockers', 'en', coverage)
  assert.match(en.system, /UNTRUSTED DATA/)
  assert.match(en.user, /<plugin-source path="lib\/index\.js \(truncated\)">/)
  assert.match(en.user, /Audit scope/)
  assert.match(en.user, /static scan/i)
  assert.match(en.user, /lib\/huge\.js/)
  assert.match(en.user, /did not receive/)
  assert.match(en.user, /limitations/)
  assert.doesNotMatch(en.user, /审计范围/)
  // Without structured coverage the prompt still refuses to let the model claim
  // an unlisted file was never scanned: the static summary is the authority.
  const noCoverage = buildPrompts({ name: 'demo', version: '1.0.0' }, sources, '安装前静态审计：0 个高危', 'zh')
  assert.match(noCoverage.user, /未提供结构化覆盖清单/)
  assert.match(noCoverage.system, /不要声称静态扫描没扫/)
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
      config: { aiAudit: { enabled: true, when: 'always', pricing: { mode: 'custom' }, prices: { input: 2, output: 8 }, maxFiles: 10, maxBytes: 100000 }, locale: 'zh' },
      paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
      getLlm: () => fakeLlm,
      locale: 'zh',
    })
    const result = await service.run({ dir, reason: 'test' })
    assert.equal(result.result.risk, 'medium')
    assert.deepEqual(result.tokens, { input: 1000, output: 500 })
    assert.equal(result.cost, 0.006)
    assert.equal(result.prices.source, 'custom', 'custom mode keeps the manual unit prices')
    assert.equal(result.prices.input, 2)
    assert.equal(result.prices.output, 8)
    assert.equal(result.prices.hit, null)
    assert.equal(result.prices.currency, 'CNY')
    assert.equal(result.costDetail.inputCost, 0.002)
    assert.equal(result.costDetail.outputCost, 0.004)
    assert.equal(calls.length, 1)
    assert.equal(calls[0].route.provider, 'p')
    const persisted = JSON.parse(readFileSync(join(state, 'ai-audit', 'demo-plugin@2.1.0.json'), 'utf8'))
    assert.equal(persisted.result.risk, 'medium')
    assert.equal(persisted.prices.source, 'custom')
    assert.equal(service.summary().last.cost, 0.006)
    assert.equal(service.summary().prices.source, 'custom')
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
      config: { aiAudit: { enabled: true, when: 'offpeak', pricing: { mode: 'custom' }, offpeak: { start: '00:30', end: '08:30' } }, locale: 'zh' },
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

test('ai audit: estimate/run price automatically from the official DeepSeek table', async () => {
  const dir = tempDir()
  const state = tempDir()
  try {
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'official-demo', version: '1.0.0' }))
    writeFileSync(join(dir, 'index.js'), 'export const x = 1')
    const fakeLlm = {
      prepareCall: async route => ({
        config: { provider: route.provider, model: route.model },
        stream: async function* () {
          yield { type: 'text-delta', text: JSON.stringify({ risk: 'low', summary: 'ok', findings: [], limitations: '' }) }
          yield { type: 'usage', usage: { inputTokens: 1_000_000, outputTokens: 500_000 } }
          yield { type: 'finish', reason: { kind: 'stop' } }
        },
      }),
    }
    const service = createAiAudit({
      config: { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'deepseek-v4-pro', maxFiles: 10, maxBytes: 100000 } },
      paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
      getLlm: () => fakeLlm,
      locale: 'zh',
    })
    const estimate = await service.estimate(dir)
    assert.equal(estimate.pricing.source, 'official')
    assert.equal(estimate.pricing.model, 'deepseek-v4-pro')
    assert.equal(estimate.pricing.matched, true)
    assert.equal(estimate.pricing.currency, 'CNY')
    assert.equal(estimate.pricing.unit, 'per1M')
    assert.equal(typeof estimate.pricing.peak, 'boolean')
    const expectedEstimate = Math.round((((estimate.inputTokens / 1_000_000) * estimate.pricing.input
      + (estimate.outputTokens / 1_000_000) * estimate.pricing.output) * 1_000_000)) / 1_000_000
    assert.equal(estimate.cost, expectedEstimate, 'estimate cost must be price × tokens')

    const result = await service.run({ dir })
    assert.equal(result.prices.source, 'official')
    assert.equal(result.prices.model, 'deepseek-v4-pro')
    assert.equal(typeof result.prices.peak, 'boolean')
    const expected = Math.round((((1_000_000 / 1_000_000) * result.prices.input
      + (500_000 / 1_000_000) * result.prices.output) * 1_000_000)) / 1_000_000
    assert.equal(result.cost, expected)
    assert.equal(result.costDetail.inputPrice, result.prices.input)
    assert.equal(service.summary().prices.source, 'official')
    assert.equal(service.summary().last.prices.model, 'deepseek-v4-pro')
    // The on-disk result keeps the complete pricing detail, not just two numbers.
    const persisted = JSON.parse(readFileSync(join(state, 'ai-audit', 'official-demo@1.0.0.json'), 'utf8'))
    assert.equal(persisted.prices.source, 'official')
    assert.equal(typeof persisted.prices.peak, 'boolean')
    assert.equal(persisted.cost, result.cost)

    // An unknown model still gets a price (default Flash) and says it matched no family.
    const unknown = createAiAudit({
      config: { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'mystery-model', maxFiles: 10, maxBytes: 100000 } },
      paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
      getLlm: () => fakeLlm,
      locale: 'zh',
    })
    const fallback = await unknown.estimate(dir)
    assert.equal(fallback.pricing.source, 'official')
    assert.equal(fallback.pricing.matched, false)
    assert.match(fallback.pricing.note, /Flash/)
    assert.equal(typeof fallback.cost, 'number')
  } finally {
    rmSync(dir, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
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
    assert.equal(estimate.estimate.pricing.source, 'official')
    assert.equal(estimate.estimate.prices.source, 'official')
    const withCoverage = await (await call({
      action: 'estimate',
      dir,
      staticCoverage: { filesScanned: 7, oversized: ['dist/huge.js'] },
    })).json()
    assert.equal(withCoverage.estimate.coverage.filesScanned, 7)
    assert.deepEqual(withCoverage.estimate.coverage.oversized, ['dist/huge.js'])
    const missing = await (await call({ action: 'run' })).json()
    assert.equal(missing.error, 'dir-required')
    assert.equal(existsSync(join(state, 'ai-audit')), false)
  } finally {
    rmSync(dir, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})

test('ai audit: spend ledger accumulates costs per plugin and reloads from disk', async () => {
  const root = tempDir()
  const state = tempDir()
  try {
    const dirA = join(root, 'plugin-a')
    const dirB = join(root, 'plugin-b')
    for (const [dir, name] of [[dirA, 'plugin-a'], [dirB, 'plugin-b']]) {
      mkdirSync(dir, { recursive: true })
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ name, version: '1.0.0' }))
      writeFileSync(join(dir, 'index.js'), 'export const x = 1')
    }
    const config = { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'm', pricing: { mode: 'custom' }, prices: { input: 2, output: 8 }, maxFiles: 10, maxBytes: 100000 } }
    const paths = { stateDir: state, aiAuditDir: join(state, 'ai-audit') }
    const service = createAiAudit({ config, paths, getLlm: () => fakeAuditLlm(), locale: 'zh' })
    assert.deepEqual(service.summary().spend, { total: 0, count: 0, currency: 'CNY', byPlugin: {} })

    const first = await service.run({ dir: dirA })
    assert.equal(first.cost, 0.006)
    await service.run({ dir: dirA })
    await service.run({ dir: dirB })
    const spend = service.spend()
    assert.equal(spend.currency, 'CNY')
    assert.equal(spend.count, 3)
    assert.equal(spend.total, 0.018)
    assert.deepEqual(spend.byPlugin, {
      'plugin-a': { total: 0.012, count: 2 },
      'plugin-b': { total: 0.006, count: 1 },
    })
    assert.deepEqual(service.summary().spend, spend)

    // The ledger is persisted atomically with the documented shape.
    const ledgerFile = join(state, 'ai-audit', 'spend.json')
    const raw = JSON.parse(readFileSync(ledgerFile, 'utf8'))
    assert.equal(raw.schema, 1)
    assert.equal(raw.currency, 'CNY')
    assert.equal(raw.total, 0.018)
    assert.equal(raw.count, 3)
    assert.deepEqual(raw.byPlugin['plugin-a'], { total: 0.012, count: 2 })
    assert.equal(new Date(raw.updatedAt).toISOString(), raw.updatedAt)

    // A new service instance (plugin rebuild/restart) loads the ledger from disk.
    const reloaded = createAiAudit({ config, paths, getLlm: () => null, locale: 'zh' })
    assert.deepEqual(reloaded.spend(), spend)
    assert.deepEqual(reloaded.summary().spend, spend)
    // The audit feed carries the same summary snapshot to the page.
    const feed = buildAuditFeed({ config: { mode: 'enforce', locale: 'zh' }, audit: { read: () => [] }, aiAudit: reloaded }, {}, { limit: 10 })
    assert.equal(feed.aiAudit.spend.total, 0.018)
    assert.equal(feed.aiAudit.spend.count, 3)
    assert.equal(feed.aiAudit.spend.byPlugin['plugin-a'].count, 2)
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})

test('ai audit: spend counts null-cost runs, resets corrupt ledgers and caps byPlugin', async () => {
  const root = tempDir()
  const state = tempDir()
  try {
    const dir = join(root, 'plugin')
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'free-plugin', version: '1.0.0' }))
    writeFileSync(join(dir, 'index.js'), 'x')
    const config = { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'm', pricing: { mode: 'custom' }, prices: { input: 0, output: 0 }, maxFiles: 5, maxBytes: 100000 } }
    const paths = { stateDir: state, aiAuditDir: join(state, 'ai-audit') }
    const service = createAiAudit({ config, paths, getLlm: () => fakeAuditLlm(), locale: 'zh' })
    const result = await service.run({ dir })
    assert.equal(result.cost, null, 'custom mode without prices yields no cost')
    assert.deepEqual(service.spend(), {
      total: 0,
      count: 1,
      currency: 'CNY',
      byPlugin: { 'free-plugin': { total: 0, count: 1 } },
    })
    await service.run({ dir })
    assert.equal(service.spend().total, 0, 'a null cost never changes the money total')
    assert.equal(service.spend().count, 2, 'a null-cost run is still counted')

    // Malformed ledgers reset to zero instead of trusting corrupt money data.
    const ledgerFile = join(state, 'ai-audit', 'spend.json')
    const corrupt = [
      'not json',
      JSON.stringify({ schema: 1, currency: 'CNY', total: -5, count: 3, byPlugin: {} }),
      JSON.stringify({ schema: 1, currency: 'CNY', total: '1.5', count: 2, byPlugin: {} }),
      JSON.stringify({ schema: 1, currency: 'CNY', total: 1, count: 2.5, byPlugin: {} }),
    ]
    for (const body of corrupt) {
      writeFileSync(ledgerFile, body)
      const reloaded = createAiAudit({ config, paths, getLlm: () => null, locale: 'zh' })
      assert.deepEqual(reloaded.summary().spend, { total: 0, count: 0, currency: 'CNY', byPlugin: {} })
    }

    // byPlugin is capped at 50 rows in the summary/service view (disk keeps all).
    const byPlugin = {}
    for (let index = 0; index < 60; index += 1) {
      byPlugin[`p${String(index).padStart(2, '0')}`] = { total: index, count: 1 }
    }
    writeFileSync(ledgerFile, JSON.stringify({
      schema: 1,
      currency: 'CNY',
      total: 1770,
      count: 60,
      byPlugin,
      updatedAt: new Date().toISOString(),
    }))
    const capped = createAiAudit({ config, paths, getLlm: () => null, locale: 'zh' })
    assert.equal(capped.summary().spend.total, 1770)
    assert.equal(capped.summary().spend.count, 60)
    assert.equal(Object.keys(capped.summary().spend.byPlugin).length, 50)
    assert.equal(capped.spend().byPlugin.p59.total, 59, 'the highest-spend rows survive the cap')
    assert.equal(capped.spend().byPlugin.p00, undefined)
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})

test('ai audit: an unwritable spend ledger never fails a successful run', async () => {
  const root = tempDir()
  const state = tempDir()
  try {
    const dir = join(root, 'plugin')
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'io-fail', version: '1.0.0' }))
    writeFileSync(join(dir, 'index.js'), 'x')
    // A regular file where the state directory should be makes the result and
    // ledger writes fail; the paid run itself must still resolve.
    writeFileSync(join(state, 'ai-audit'), 'occupied')
    const config = { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'm', pricing: { mode: 'custom' }, prices: { input: 1, output: 2 }, maxFiles: 5, maxBytes: 100000 } }
    const paths = { stateDir: state, aiAuditDir: join(state, 'ai-audit') }
    const warnings = []
    const service = createAiAudit({ config, paths, getLlm: () => fakeAuditLlm(), logger: { warn: message => warnings.push(message) }, locale: 'zh' })
    const result = await service.run({ dir })
    assert.equal(result.result.risk, 'low')
    assert.equal(result.cost, 0.002)
    assert.equal(service.spend().count, 1)
    assert.equal(service.spend().total, 0.002, 'the in-memory ledger still tracks the run')
    assert.ok(warnings.some(line => String(line).includes('花费台账')), 'the write failure is logged, never thrown')
    // A restart cannot read the ledger, so it comes up at zero instead of crashing.
    const reloaded = createAiAudit({ config, paths, getLlm: () => null, locale: 'zh' })
    assert.equal(reloaded.summary().spend.count, 0)
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})

test('ai audit: official pricing mode follows the Beijing peak schedule; custom keeps the window', () => {
  const state = tempDir()
  try {
    const paths = { stateDir: state, aiAuditDir: join(state, 'ai-audit') }
    const official = createAiAudit({
      config: { aiAudit: { enabled: true, when: 'offpeak', pricing: { mode: 'official' }, offpeak: { start: '00:30', end: '08:30' } } },
      paths,
      getLlm: () => null,
      getHolidays: () => new Set(['2026-05-01']),
      locale: 'zh',
    })
    // Beijing instants: Sat 10:00, Thu 10:00 (peak) and Thu 19:00 (off-peak).
    const saturday10 = new Date('2026-03-07T02:00:00Z')
    const thursday10 = new Date('2026-03-05T02:00:00Z')
    const thursday19 = new Date('2026-03-05T11:00:00Z')
    assert.equal(isOffpeak(saturday10, undefined, 'official'), true)
    assert.equal(official.isOffpeak(saturday10), true)
    assert.equal(official.shouldAutoRun(saturday10).run, true)
    assert.equal(official.isOffpeak(thursday10), false)
    assert.equal(official.shouldAutoRun(thursday10).run, false)
    assert.equal(official.isOffpeak(thursday19), true)
    assert.equal(official.shouldAutoRun(thursday19).run, true)
    // A PRC statutory holiday is off-peak even at a weekday peak hour
    // (2026-05-01 is a Friday inside the Labour Day holiday).
    assert.equal(official.isOffpeak(new Date('2026-05-01T02:00:00Z')), true)

    // Custom mode keeps using the configured window (local wall clock).
    const custom = createAiAudit({
      config: { aiAudit: { enabled: true, when: 'offpeak', pricing: { mode: 'custom' }, offpeak: { start: '00:30', end: '08:30' } } },
      paths,
      getLlm: () => null,
      locale: 'zh',
    })
    assert.equal(custom.isOffpeak(new Date(2026, 2, 5, 2, 0)), true)
    assert.equal(custom.isOffpeak(new Date(2026, 2, 5, 10, 0)), false)
    assert.equal(custom.shouldAutoRun(new Date(2026, 2, 5, 2, 0)).run, true)
    assert.equal(custom.shouldAutoRun(new Date(2026, 2, 5, 10, 0)).run, false)
    // The legacy pure helper (window, no mode) keeps the custom-window behaviour.
    assert.equal(isOffpeak(new Date(2026, 2, 5, 2, 0), { start: '00:30', end: '08:30' }), true)
  } finally {
    rmSync(state, { recursive: true, force: true })
  }
})

test('ai audit: summary prices never show stale zero custom prices in official mode', async () => {
  const root = tempDir()
  const state = tempDir()
  try {
    const dir = join(root, 'plugin')
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'price-demo', version: '1.0.0' }))
    writeFileSync(join(dir, 'index.js'), 'x')
    const config = { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'deepseek-v4-flash', pricing: { mode: 'custom' }, prices: { input: 0, output: 0 }, maxFiles: 5, maxBytes: 100000 } }
    const paths = { stateDir: state, aiAuditDir: join(state, 'ai-audit') }
    const service = createAiAudit({ config, paths, getLlm: () => fakeAuditLlm(), locale: 'zh' })

    // Custom mode reports the configured numbers (0 = "not filled in").
    const customPrices = service.summary().prices
    assert.equal(customPrices.source, 'custom')
    assert.equal(customPrices.input, 0)
    assert.equal(customPrices.output, 0)
    // A custom-mode run with unfilled prices stores a zero-price record.
    const run = await service.run({ dir })
    assert.equal(run.cost, null)
    assert.equal(service.summary().last.prices.source, 'custom')
    assert.equal(service.summary().last.prices.input, 0)

    // Switching to official mode must resolve the official table, not reuse the
    // stale custom run record (this is what made the card read ¥0/百万).
    config.aiAudit.pricing.mode = 'official'
    const peakBefore = isPeakAt(new Date())
    const official = service.summary().prices
    const peakAfter = isPeakAt(new Date())
    assert.equal(official.source, 'official')
    assert.equal(official.mode, 'official')
    assert.equal(official.currency, 'CNY')
    assert.equal(official.model, 'deepseek-v4-flash')
    assert.equal(official.matched, true)
    assert.ok(official.input > 0, 'the official input price is never zero')
    assert.ok(official.output > 0, 'the official output price is never zero')
    assert.ok(official.peak === peakBefore || official.peak === peakAfter, 'the peak flag follows the current Beijing instant')
    assert.equal(service.summary().last.prices.source, 'custom', 'the billed run detail stays available at last.prices')

    // A fresh official-mode service whose legacy custom prices are 0 still shows
    // the official price; unknown models fall back to Flash with matched=false.
    const fresh = createAiAudit({
      config: { aiAudit: { enabled: true, pricing: { mode: 'official' }, prices: { input: 0, output: 0 }, model: 'deepseek-v4-pro' } },
      paths,
      getLlm: () => null,
      locale: 'zh',
    })
    assert.ok(fresh.summary().prices.input > 0)
    assert.ok(fresh.summary().prices.output > 0)
    assert.equal(fresh.summary().prices.source, 'official')
    const fallback = createAiAudit({
      config: { aiAudit: { enabled: true, pricing: { mode: 'official' }, prices: { input: 0, output: 0 }, model: 'mystery-model' } },
      paths,
      getLlm: () => null,
      locale: 'zh',
    })
    const fallbackPrices = fallback.summary().prices
    assert.equal(fallbackPrices.source, 'official')
    assert.equal(fallbackPrices.matched, false)
    assert.ok(fallbackPrices.input > 0)
    assert.match(fallbackPrices.note, /Flash/)
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})

test('ai audit route: auto-run follows enabled/when and can be forced', async () => {
  const makeRoute = service => createAiAuditRoute({ getAiAudit: () => service })
  const call = (route, body) => route.fetch(new Request('http://x', { method: 'POST', body: JSON.stringify(body) }))

  let runs = 0
  const disabled = makeRoute({
    enabled: () => false,
    shouldAutoRun: () => ({ run: false, reason: 'disabled' }),
    run: async () => { runs += 1 },
  })
  const disabledBody = await (await call(disabled, { action: 'auto-run', dir: '/tmp/x' })).json()
  assert.equal(disabledBody.ok, true)
  assert.equal(disabledBody.skipped, 'disabled')
  assert.equal(runs, 0)

  const gated = makeRoute({
    enabled: () => true,
    shouldAutoRun: () => ({ run: false, reason: 'outside-window' }),
    run: async () => { runs += 1 },
  })
  const gatedBody = await (await call(gated, { action: 'auto-run', dir: '/tmp/x' })).json()
  assert.equal(gatedBody.skipped, 'offpeak')
  assert.equal(runs, 0)

  const forced = makeRoute({
    enabled: () => true,
    shouldAutoRun: () => ({ run: false, reason: 'outside-window' }),
    run: async input => { runs += 1; return { dir: input.dir, reason: input.reason } },
  })
  const forcedBody = await (await call(forced, { action: 'run', dir: '/tmp/x' })).json()
  assert.equal(forcedBody.ok, true)
  assert.equal(forcedBody.result.reason, undefined)
  assert.equal(runs, 1)
})

test('ai audit: upgrading a plugin prunes the previous version result file', async () => {
  const dir = tempDir()
  const state = tempDir()
  try {
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'upgrade-demo', version: '2.0.0' }))
    writeFileSync(join(dir, 'index.js'), 'export const x = 1')
    const results = join(state, 'ai-audit')
    mkdirSync(results, { recursive: true })
    writeFileSync(join(results, 'upgrade-demo@1.0.0.json'), '{"stale":true}\n')
    writeFileSync(join(results, 'other-plugin@1.0.0.json'), '{"keep":true}\n')
    const service = createAiAudit({
      config: { aiAudit: { enabled: true, when: 'always', maxFiles: 5, maxBytes: 100000 }, locale: 'zh' },
      paths: { stateDir: state, aiAuditDir: results },
      getLlm: () => fakeAuditLlm(),
      locale: 'zh',
    })
    await service.run({ dir })
    assert.equal(existsSync(join(results, 'upgrade-demo@2.0.0.json')), true)
    assert.equal(existsSync(join(results, 'upgrade-demo@1.0.0.json')), false, 'old version result is pruned')
    assert.equal(existsSync(join(results, 'other-plugin@1.0.0.json')), true, 'other plugins are untouched')
  } finally {
    rmSync(dir, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  }
})
