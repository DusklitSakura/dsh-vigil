/**
 * Online DeepSeek price table: Markdown parsing, disk cache/TTL, single-flight
 * refresh, fallbacks, and the AI-audit/route wiring that consumes the snapshot.
 *
 * The fixture rows are the real `pricing.md` a few lines (see
 * https://api-docs.deepseek.com/zh-cn/quick_start/pricing.md); the English page
 * quotes USD, which must never be silently billed as CNY.
 */

import assert from 'node:assert/strict'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { tempDir } from '../test-utils/temp.js'

import { createAiAudit } from '../src/ai-audit.js'
import { createAiAuditRoute } from '../src/ai-audit-route.js'
import { buildAuditFeed } from '../src/audit-feed.js'
import { resolveConfig } from '../src/config.js'
import { OFFICIAL_PRICES, resolvePricing } from '../src/pricing.js'
import { PRICING_URLS, createPricingSync, parsePricingMarkdown } from '../src/pricing-sync.js'
import { buildRuntime } from '../src/runtime.js'

/** The Chinese docs price rows (Flash then Pro columns; 元 per 1M tokens). */
const ZH_ROWS = [
  '| 价格(2) | 百万tokens输入 / （缓存命中） | 空闲时段 | 0.02元 | 0.15元 |',
  '| 价格(2) | 百万tokens输入 / （缓存命中） | 高峰时段 | 0.04元 | 0.30元 |',
  '| 价格(2) | 百万tokens输入 / （缓存未命中） | 空闲时段 | 1元 | 4.5元 |',
  '| 价格(2) | 百万tokens输入 / （缓存未命中） | 高峰时段 | 2元 | 9.0元 |',
  '| 价格(2) | 百万tokens输出 | 空闲时段 | 4元 | 13.5元 |',
  '| 价格(2) | 百万tokens输出 | 高峰时段 | 8元 | 27.0元 |',
]

const ZH_FOOTNOTE = '空闲时段价格为高峰时段价格的一半。北京时间周一至周五（不含中国法定节假日）9:00 - 12:00、14:00 - 18:00 为高峰时段；其余时段，包括周末及中国法定节假日全天均为空闲时段。'

/** Build a docs-shaped Markdown document around the given table rows. */
function zhDoc(rows = ZH_ROWS, footnote = ZH_FOOTNOTE) {
  return [
    '# 模型 & 价格',
    '',
    '下表所列模型价格以“百万 tokens”为单位。',
    '',
    '| 模型 | 模型 | 模型 | deepseek-flash(1) | deepseek-v4-pro |',
    '| --- | --- | --- | --- | --- |',
    ...rows,
    '| 并发限制(3) | 并发限制(3) | 并发限制(3) | 2500 | 500 |',
    '',
    footnote,
    '',
  ].join('\n')
}

/** English row labels (still CNY cells, as the parser would accept). */
const EN_ROWS = [
  '| PRICING(2) | 1M INPUT TOKENS / (CACHE HIT) | OFF-PEAK | 0.02元 | 0.15元 |',
  '| PRICING(2) | 1M INPUT TOKENS / (CACHE HIT) | PEAK | 0.04元 | 0.30元 |',
  '| PRICING(2) | 1M INPUT TOKENS / (CACHE MISS) | OFF-PEAK | 1元 | 4.5元 |',
  '| PRICING(2) | 1M INPUT TOKENS / (CACHE MISS) | PEAK | 2元 | 9.0元 |',
  '| PRICING(2) | 1M OUTPUT TOKENS | OFF-PEAK | 4元 | 13.5元 |',
  '| PRICING(2) | 1M OUTPUT TOKENS | PEAK | 8元 | 27.0元 |',
]

/** The same rows as the live English page: USD, which is not our currency. */
const USD_ROWS = [
  '| PRICING(2) | 1M INPUT TOKENS / (CACHE HIT) | OFF-PEAK | $0.003 | $0.022 |',
  '| PRICING(2) | 1M INPUT TOKENS / (CACHE HIT) | PEAK | $0.006 | $0.044 |',
  '| PRICING(2) | 1M INPUT TOKENS / (CACHE MISS) | OFF-PEAK | $0.15 | $0.66 |',
  '| PRICING(2) | 1M INPUT TOKENS / (CACHE MISS) | PEAK | $0.3 | $1.32 |',
  '| PRICING(2) | 1M OUTPUT TOKENS | OFF-PEAK | $0.6 | $1.98 |',
  '| PRICING(2) | 1M OUTPUT TOKENS | PEAK | $1.2 | $3.96 |',
]

/** A fetch Response stand-in: only `ok`/`status`/`text()` are used. */
function textResponse(text, status = 200) {
  return { ok: status >= 200 && status < 300, status, text: async () => text }
}

/** Fake fetch that returns a fixed markdown and records every URL. */
function okFetch(doc) {
  const calls = []
  const impl = async url => {
    calls.push(url)
    return textResponse(doc)
  }
  impl.calls = calls
  return impl
}

/** Replace one table row, keeping the document shape. */
function withRow(index, row) {
  return ZH_ROWS.map((line, position) => (position === index ? row : line))
}

test('pricing sync: parses the real Chinese price table and its peak-hours footnote', () => {
  const parsed = parsePricingMarkdown(zhDoc())
  assert.ok(parsed)
  assert.deepEqual(parsed.flash, {
    cachedInput: [0.02, 0.04],
    input: [1, 2],
    output: [4, 8],
  })
  assert.deepEqual(parsed.pro, {
    cachedInput: [0.15, 0.3],
    input: [4.5, 9],
    output: [13.5, 27],
  })
  assert.deepEqual(parsed.peakHours, [[9, 12], [14, 18]])
  // The same shape as the built-in table.
  assert.deepEqual(Object.keys(parsed.flash), Object.keys(OFFICIAL_PRICES.flash))

  // A missing footnote only drops the optional peak hours.
  const noFootnote = parsePricingMarkdown(zhDoc(ZH_ROWS, ''))
  assert.ok(noFootnote)
  assert.equal('peakHours' in noFootnote, false)
  // A malformed window is omitted rather than half-trusted.
  const badFootnote = parsePricingMarkdown(zhDoc(ZH_ROWS, '高峰时段 9:00 - 25:00。'))
  assert.ok(badFootnote)
  assert.equal('peakHours' in badFootnote, false)
})

test('pricing sync: accepts English labels when the cells are CNY', () => {
  const parsed = parsePricingMarkdown(zhDoc(EN_ROWS))
  assert.ok(parsed)
  assert.deepEqual(parsed.flash.input, [1, 2])
  assert.deepEqual(parsed.pro.output, [13.5, 27])
})

test('pricing sync: a USD table is rejected instead of being billed as CNY', () => {
  assert.equal(parsePricingMarkdown(zhDoc(USD_ROWS)), null)
})

test('pricing sync: incomplete or out-of-range tables parse to null', () => {
  assert.equal(parsePricingMarkdown(''), null)
  assert.equal(parsePricingMarkdown('no table here'), null)
  // Missing one of the six required rows.
  assert.equal(parsePricingMarkdown(zhDoc(ZH_ROWS.slice(0, 5))), null)
  // A zero / negative off-peak price.
  assert.equal(parsePricingMarkdown(zhDoc(withRow(0, '| 价格(2) | 百万tokens输入 / （缓存命中） | 空闲时段 | 0元 | 0元 |'))), null)
  // Peak cheaper than off-peak (inverted columns).
  assert.equal(parsePricingMarkdown(zhDoc(withRow(0, '| 价格(2) | 百万tokens输入 / （缓存命中） | 空闲时段 | 0.04元 | 0.02元 |'))), null)
  // Off-peak no longer "about half" of peak.
  assert.equal(parsePricingMarkdown(zhDoc(withRow(4, '| 价格(2) | 百万tokens输出 | 空闲时段 | 7元 | 8元 |'))), null)
  // Pro cheaper than Flash.
  assert.equal(parsePricingMarkdown(zhDoc(withRow(4, '| 价格(2) | 百万tokens输出 | 空闲时段 | 4元 | 3元 |'))), null)
  // Beyond the sanity ceiling.
  assert.equal(parsePricingMarkdown(zhDoc(withRow(4, '| 价格(2) | 百万tokens输出 | 空闲时段 | 600元 | 1200元 |'))), null)
})

test('pricing sync: refresh downloads, caches on disk and honours the TTL', async () => {
  const dir = tempDir()
  const file = join(dir, 'pricing-snapshot.json')
  const fetchImpl = okFetch(zhDoc())
  const sync = createPricingSync({ file, intervalHours: 24, fetchImpl, logger: { warn() {} } })

  const status = await sync.refresh()
  assert.equal(status.enabled, true)
  assert.equal(status.source, 'remote')
  assert.equal(status.fetchedAt !== null, true)
  assert.equal(status.url, PRICING_URLS.zh)
  assert.equal(status.error, null)
  assert.equal(status.stale, false)
  assert.equal(fetchImpl.calls.length, 1)
  assert.deepEqual(sync.current().snapshot.flash.input, [1, 2])
  assert.deepEqual(sync.current().snapshot.pro.cachedInput, [0.15, 0.3])

  const disk = JSON.parse(readFileSync(file, 'utf8'))
  assert.equal(disk.schema, 1)
  assert.equal(disk.url, PRICING_URLS.zh)
  assert.equal(typeof disk.fetchedAt, 'string')
  assert.deepEqual(disk.snapshot.flash.output, [4, 8])

  // Inside the TTL a plain refresh does not touch the network.
  const cached = await sync.refresh()
  assert.equal(fetchImpl.calls.length, 1)
  assert.equal(cached.source, 'remote')

  // Force always downloads (the manual settings button).
  await sync.refresh({ force: true })
  assert.equal(fetchImpl.calls.length, 2)

  // A second instance reuses the disk cache without fetching.
  const reloaded = createPricingSync({ file, fetchImpl: okFetch(zhDoc()), logger: { warn() {} } })
  assert.deepEqual(reloaded.current().snapshot.flash.input, [1, 2])
  await reloaded.refresh()
  assert.equal(reloaded.status().source, 'remote')
})

test('pricing sync: English source is tried when Chinese fails', async () => {
  const file = join(tempDir(), 'pricing.json')
  const calls = []
  const sync = createPricingSync({
    file,
    logger: { warn() {} },
    fetchImpl: async url => {
      calls.push(url)
      if (url === PRICING_URLS.zh) return textResponse('missing', 500)
      return textResponse(zhDoc())
    },
  })
  const status = await sync.refresh()
  assert.deepEqual(calls, [PRICING_URLS.zh, PRICING_URLS.en])
  assert.equal(status.source, 'remote')
  assert.equal(status.url, PRICING_URLS.en)
  assert.equal(status.error, null)
  assert.deepEqual(sync.current().snapshot.flash.input, [1, 2])
})

test('pricing sync: failures keep the previous snapshot, record the error and never throw', async () => {
  const dir = tempDir()
  const file = join(dir, 'pricing.json')
  const first = createPricingSync({ file, fetchImpl: okFetch(zhDoc()), logger: { warn() {} } })
  await first.refresh()
  assert.equal(existsSync(file), true)

  // Network failure: the disk snapshot is loaded, then kept when the refresh fails.
  const warnings = []
  const offline = createPricingSync({
    file,
    fetchImpl: async () => textResponse('server error', 500),
    logger: { warn: message => warnings.push(message) },
  })
  assert.deepEqual(offline.current().snapshot.flash.input, [1, 2], 'disk cache was loaded')
  const failed = await offline.refresh({ force: true })
  assert.equal(failed.source, 'remote', 'the previous good snapshot survives')
  assert.match(failed.error, /HTTP 500/)
  assert.deepEqual(offline.current().snapshot.flash.input, [1, 2])
  assert.equal(warnings.length, 1, 'a failure episode warns once, not once per URL')

  // Unparsable document: same degradation, with a parse error.
  const broken = createPricingSync({ file, fetchImpl: async () => textResponse('<html>not a table</html>'), logger: { warn() {} } })
  const brokenStatus = await broken.refresh({ force: true })
  assert.equal(brokenStatus.source, 'remote')
  assert.match(brokenStatus.error, /解析失败/)
})

test('pricing sync: a corrupt disk cache is ignored, and disabled sync never fetches', async () => {
  const dir = tempDir()
  const file = join(dir, 'pricing.json')
  const goodSnapshot = {
    schema: 1,
    fetchedAt: '2026-05-01T00:00:00.000Z',
    url: PRICING_URLS.zh,
    snapshot: {
      flash: { cachedInput: [0.02, 0.04], input: [1, 2], output: [4, 8] },
      pro: { cachedInput: [0.15, 0.3], input: [4.5, 9], output: [13.5, 27] },
    },
  }
  const variants = [
    'not json at all',
    JSON.stringify({ ...goodSnapshot, schema: 2 }),
    JSON.stringify({ ...goodSnapshot, fetchedAt: 'not-a-timestamp' }),
    JSON.stringify({ ...goodSnapshot, fetchedAt: new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString() }),
    JSON.stringify({ ...goodSnapshot, snapshot: { flash: { cachedInput: [0, 0], input: [1, 2], output: [4, 8] }, pro: goodSnapshot.snapshot.pro } }),
    JSON.stringify({ ...goodSnapshot, snapshot: { flash: goodSnapshot.snapshot.pro } }),
  ]
  for (const content of variants) {
    writeFileSync(file, content)
    const sync = createPricingSync({ file, fetchImpl: okFetch(zhDoc()), logger: { warn() {} } })
    assert.equal(sync.current().snapshot, null, `corrupt cache must be ignored: ${content.slice(0, 60)}`)
    assert.equal(sync.status().source, 'bundled')
  }

  // A valid cache is read even when syncing is disabled.
  writeFileSync(file, JSON.stringify(goodSnapshot))
  let fetches = 0
  const disabled = createPricingSync({
    file,
    enabled: false,
    fetchImpl: async () => {
      fetches += 1
      return textResponse(zhDoc())
    },
    logger: { warn() {} },
  })
  assert.deepEqual(disabled.current().snapshot.flash.input, [1, 2])
  const status = await disabled.refresh({ force: true })
  assert.equal(status.enabled, false)
  assert.equal(status.source, 'remote')
  assert.equal(fetches, 0, 'sync disabled means no network call')
})

test('pricing sync: concurrent refreshes are single-flight', async () => {
  let release
  const gate = new Promise(resolve => { release = resolve })
  let calls = 0
  const sync = createPricingSync({
    file: '',
    logger: { warn() {} },
    fetchImpl: async () => {
      calls += 1
      await gate
      return textResponse(zhDoc())
    },
  })
  const first = sync.refresh()
  const second = sync.refresh()
  assert.equal(calls, 1, 'the second caller shares the in-flight download')
  release()
  const [a, b] = await Promise.all([first, second])
  assert.equal(a.source, 'remote')
  assert.equal(b.source, 'remote')
  assert.equal(calls, 1)
})

test('pricing: resolvePricing prefers the remote snapshot and reports its source', () => {
  const peak = '2026-05-06T10:00:00+08:00'
  const snapshot = {
    flash: { cachedInput: [0.03, 0.06], input: [3, 6], output: [9, 18] },
    pro: { cachedInput: [0.2, 0.4], input: [5, 10], output: [15, 30] },
  }
  const remote = resolvePricing({ aiAudit: {} }, 'deepseek-v4-flash', peak, snapshot)
  assert.equal(remote.source, 'official')
  assert.equal(remote.input, 6, 'peak column from the remote snapshot')
  assert.equal(remote.output, 18)
  assert.equal(remote.hit, 0.06)
  assert.deepEqual(remote.snapshot, { source: 'remote', fetchedAt: null, url: null })

  // Bundle form carries the provenance into the price detail.
  const bundled = resolvePricing({ aiAudit: {} }, 'deepseek-v4-pro', peak, {
    snapshot,
    fetchedAt: '2026-05-01T00:00:00.000Z',
    url: PRICING_URLS.zh,
  })
  assert.equal(bundled.input, 10)
  assert.deepEqual(bundled.snapshot, {
    source: 'remote',
    fetchedAt: '2026-05-01T00:00:00.000Z',
    url: PRICING_URLS.zh,
  })

  // No snapshot (or a bad one) uses OFFICIAL_PRICES and says so.
  const fallback = resolvePricing({ aiAudit: {} }, 'deepseek-v4-flash', peak)
  assert.equal(fallback.input, OFFICIAL_PRICES.flash.input[1])
  assert.deepEqual(fallback.snapshot, { source: 'bundled', fetchedAt: null, url: null })
  const bad = resolvePricing({ aiAudit: {} }, 'deepseek-v4-flash', peak, { flash: { input: [0, 2] } })
  assert.equal(bad.input, OFFICIAL_PRICES.flash.input[1])
  assert.equal(bad.snapshot.source, 'bundled')

  // Custom mode never uses the official snapshot.
  const custom = resolvePricing(
    { aiAudit: { pricing: { mode: 'custom' }, prices: { input: 1, output: 2 } } },
    'deepseek-v4-flash',
    peak,
    snapshot,
  )
  assert.equal(custom.source, 'custom')
  assert.equal(custom.input, 1)
  assert.equal(custom.snapshot.source, 'bundled')
})

test('config: pricing sync defaults, validation and the snapshot path', () => {
  const defaults = resolveConfig({})
  assert.equal(defaults.config.aiAudit.pricing.sync, true)
  assert.equal(defaults.config.aiAudit.pricing.syncIntervalHours, 24)
  assert.match(defaults.config.paths.pricingSnapshotFile.replace(/\\/g, '/'), /vigil\/pricing-snapshot\.json$/)

  const custom = resolveConfig({ aiAudit: { pricing: { sync: false, syncIntervalHours: 6 } } })
  assert.equal(custom.config.aiAudit.pricing.sync, false)
  assert.equal(custom.config.aiAudit.pricing.syncIntervalHours, 6)
  assert.equal(custom.warnings.some(warning => warning.includes('aiAudit.pricing')), false)

  const invalid = resolveConfig({ aiAudit: { pricing: { sync: 'yes', syncIntervalHours: -1 } } })
  assert.equal(invalid.config.aiAudit.pricing.sync, true)
  assert.equal(invalid.config.aiAudit.pricing.syncIntervalHours, 24)
  assert.ok(invalid.warnings.some(warning => warning.includes('aiAudit.pricing.sync')))
  assert.ok(invalid.warnings.some(warning => warning.includes('syncIntervalHours')))
})

test('ai audit: estimate/prices carry the remote snapshot, summary exposes the sync status', async () => {
  const dir = tempDir()
  const state = tempDir()
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'remote-price-demo', version: '1.0.0' }))
  writeFileSync(join(dir, 'index.js'), 'export const x = 1')
  const snapshot = {
    flash: { cachedInput: [0.02, 0.04], input: [3, 6], output: [9, 18] },
    pro: { cachedInput: [0.15, 0.3], input: [4.5, 9], output: [13.5, 27] },
  }
  const service = createAiAudit({
    config: { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'deepseek-v4-flash', maxFiles: 5, maxBytes: 100000 } },
    paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
    getLlm: () => ({ prepareCall: async () => ({ config: {}, stream: async function* () {} }) }),
    getPricingSnapshot: () => snapshot,
    getPricingSync: () => ({
      enabled: true,
      source: 'remote',
      fetchedAt: '2026-05-01T00:00:00.000Z',
      url: PRICING_URLS.zh,
      error: null,
      stale: false,
    }),
    locale: 'zh',
  })
  const estimate = await service.estimate(dir)
  assert.equal(estimate.pricing.snapshot.source, 'remote')
  assert.equal(estimate.prices.snapshot.fetchedAt, '2026-05-01T00:00:00.000Z')
  assert.equal(estimate.prices.snapshot.url, PRICING_URLS.zh)
  assert.equal(estimate.pricing.input, snapshot.flash.input[estimate.pricing.peak === true ? 1 : 0], 'the estimate is priced from the synced table')
  const summary = service.summary()
  assert.deepEqual(summary.pricingSync, {
    enabled: true,
    source: 'remote',
    fetchedAt: '2026-05-01T00:00:00.000Z',
    url: PRICING_URLS.zh,
    error: null,
    stale: false,
  })

  // A sync error is surfaced but still priced from the bundled table.
  const errored = createAiAudit({
    config: { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'deepseek-v4-flash', maxFiles: 5, maxBytes: 100000 } },
    paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
    getLlm: () => ({ prepareCall: async () => ({ config: {}, stream: async function* () {} }) }),
    getPricingSnapshot: () => null,
    getPricingSync: () => ({ enabled: true, source: 'bundled', fetchedAt: null, url: null, error: 'HTTP 500', stale: true }),
    locale: 'zh',
  })
  const fallbackEstimate = await errored.estimate(dir)
  assert.equal(fallbackEstimate.pricing.snapshot.source, 'bundled')
  assert.equal(fallbackEstimate.cost > 0, true)
  assert.equal(errored.summary().pricingSync.error, 'HTTP 500')

  // The audit feed carries the same sync state inside its aiAudit snapshot.
  const feed = buildAuditFeed({
    config: { mode: 'enforce', locale: 'zh', notify: {}, killSwitch: {}, auditLog: {} },
    audit: { read: () => [] },
    aiAudit: service,
  }, {}, { limit: 10 })
  assert.equal(feed.aiAudit.pricingSync.source, 'remote')
  assert.equal(feed.aiAudit.pricingSync.fetchedAt, '2026-05-01T00:00:00.000Z')
})

test('ai audit route: pricing-sync action returns ok with the sync status and needs no dir', async () => {
  const status = {
    enabled: true,
    source: 'remote',
    fetchedAt: '2026-05-01T00:00:00.000Z',
    url: PRICING_URLS.zh,
    error: null,
    stale: false,
    intervalHours: 24,
    file: null,
  }
  const service = { summary: () => ({ pricingSync: status }), readResult: () => null, estimate: () => ({}) }
  const route = createAiAuditRoute({ getAiAudit: () => service, refreshPricingSync: async () => status })
  const call = body => route.fetch(new Request('http://dsh.invalid/api/dsh-vigil/ai-audit', {
    method: 'POST',
    body: JSON.stringify(body),
  }))
  const synced = await (await call({ action: 'pricing-sync' })).json()
  assert.equal(synced.ok, true)
  assert.equal(synced.action, 'pricing-sync')
  assert.equal(synced.pricing.source, 'remote')
  assert.equal(synced.pricing.fetchedAt, '2026-05-01T00:00:00.000Z')

  // A network failure is non-fatal: ok stays true and pricing.error explains it.
  const failing = createAiAuditRoute({
    getAiAudit: () => service,
    refreshPricingSync: async () => ({ enabled: true, source: 'bundled', fetchedAt: null, url: null, error: 'HTTP 500', stale: true }),
  })
  const failed = await (await failing.fetch(new Request('http://dsh.invalid/api/dsh-vigil/ai-audit', {
    method: 'POST',
    body: JSON.stringify({ action: 'pricing-sync' }),
  }))).json()
  assert.equal(failed.ok, true)
  assert.equal(failed.pricing.source, 'bundled')
  assert.match(failed.pricing.error, /HTTP 500/)

  // The existing status action carries the same state through summary().
  const statusAction = await (await call({ action: 'status' })).json()
  assert.equal(statusAction.summary.pricingSync.source, 'remote')

  // Without the injected refresher the action still answers ok, with an error.
  const detached = createAiAuditRoute({ getAiAudit: () => service })
  const unavailable = await (await detached.fetch(new Request('http://dsh.invalid/api/dsh-vigil/ai-audit', {
    method: 'POST',
    body: JSON.stringify({ action: 'pricing-sync' }),
  }))).json()
  assert.equal(unavailable.ok, true)
  assert.equal(unavailable.pricing.error, 'pricing-sync-unavailable')
})

test('ai audit: run persists the snapshot field in its prices detail', async () => {
  const dir = tempDir()
  const state = tempDir()
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'run-price-demo', version: '1.0.0' }))
  writeFileSync(join(dir, 'index.js'), 'export const x = 1')
  const snapshot = {
    flash: { cachedInput: [0.02, 0.04], input: [3, 6], output: [9, 18] },
    pro: { cachedInput: [0.15, 0.3], input: [4.5, 9], output: [13.5, 27] },
  }
  const service = createAiAudit({
    config: { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'deepseek-v4-flash', maxFiles: 5, maxBytes: 100000 } },
    paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
    getLlm: () => ({
      prepareCall: async () => ({
        config: {},
        stream: async function* () {
          yield { type: 'text-delta', text: '{"risk":"low","summary":"ok","findings":[],"limitations":""}' }
          yield { type: 'usage', usage: { inputTokens: 1000, outputTokens: 500 } }
          yield { type: 'finish', reason: { kind: 'stop' } }
        },
      }),
    }),
    getPricingSnapshot: () => snapshot,
    getPricingSync: () => ({ enabled: true, source: 'remote', fetchedAt: '2026-05-01T00:00:00.000Z', url: PRICING_URLS.zh, error: null, stale: false }),
    locale: 'zh',
  })
  const result = await service.run({ dir })
  assert.equal(result.prices.snapshot.source, 'remote')
  assert.equal(result.prices.snapshot.url, PRICING_URLS.zh)
  const persisted = JSON.parse(readFileSync(join(state, 'ai-audit', 'run-price-demo@1.0.0.json'), 'utf8'))
  assert.equal(persisted.prices.snapshot.source, 'remote')
  assert.equal(persisted.prices.snapshot.fetchedAt, '2026-05-01T00:00:00.000Z')
})

test('runtime: buildRuntime forwards the online snapshot to the AI audit', async () => {
  const home = tempDir()
  const pluginDir = tempDir()
  const cwd = tempDir()
  const previousHome = process.env.DSH_HOME
  process.env.DSH_HOME = home
  try {
    const snapshot = {
      flash: { cachedInput: [0.02, 0.04], input: [3, 6], output: [9, 18] },
      pro: { cachedInput: [0.15, 0.3], input: [4.5, 9], output: [13.5, 27] },
    }
    const runtime = await buildRuntime(
      { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'deepseek-v4-flash', maxFiles: 5, maxBytes: 100000 } },
      {
        logger: { warn() {}, info() {} },
        version: '0.0.0-test',
        isDisabled: () => false,
        pluginDir,
        hostCwd: cwd,
        getLlm: () => ({ prepareCall: async () => ({ config: {}, stream: async function* () {} }) }),
        getPricingSnapshot: () => snapshot,
        getPricingSync: () => ({ enabled: true, source: 'remote', fetchedAt: '2026-05-01T00:00:00.000Z', url: PRICING_URLS.zh, error: null, stale: false }),
      },
    )
    const estimate = await runtime.aiAudit.estimate(pluginDir)
    assert.equal(estimate.pricing.snapshot.source, 'remote')
    assert.equal(estimate.pricing.input, snapshot.flash.input[estimate.pricing.peak === true ? 1 : 0])
    assert.equal(runtime.aiAudit.summary().pricingSync.source, 'remote')
  } finally {
    if (previousHome === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = previousHome
  }
})
