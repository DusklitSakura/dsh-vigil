/**
 * Online PRC holiday calendar: yearly-JSON parsing, disk cache/TTL, mirror and
 * failure fallbacks, and the pricing/AI-audit/route wiring that consumes the
 * date set.
 *
 * The 2027 payload mirrors the published `chinese-days` shape
 * (`https://cdn.jsdelivr.net/npm/chinese-days/dist/years/2027.json`): only the
 * `holidays` keys matter for pricing, while `workdays` (make-up workdays) and
 * `inLieuDays` must not add peak-price days.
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
import { createHolidaySync, parseHolidayYear } from '../src/holiday-sync.js'
import { isHolidayDate, isPeakAt, officialPriceFor, resolvePricing } from '../src/pricing.js'
import { buildRuntime } from '../src/runtime.js'

/** Statutory days off in 2026, as the online feed returns them. */
const HOLIDAYS_2026 = [
  '2026-01-01', '2026-01-02', '2026-01-03',
  '2026-02-15', '2026-02-16', '2026-02-17', '2026-02-18', '2026-02-19',
  '2026-02-20', '2026-02-21', '2026-02-22', '2026-02-23',
  '2026-04-04', '2026-04-05', '2026-04-06',
  '2026-05-01', '2026-05-02', '2026-05-03', '2026-05-04', '2026-05-05',
  '2026-06-19', '2026-06-20', '2026-06-21',
  '2026-09-25', '2026-09-26', '2026-09-27',
  '2026-10-01', '2026-10-02', '2026-10-03', '2026-10-04', '2026-10-05',
  '2026-10-06', '2026-10-07',
]

/** Statutory days off in 2027 (32 dates: the yearly sample used by the tests). */
const HOLIDAYS_2027 = [
  '2027-01-01', '2027-01-02', '2027-01-03',
  '2027-02-05', '2027-02-06', '2027-02-07', '2027-02-08', '2027-02-09',
  '2027-02-10', '2027-02-11', '2027-02-12', '2027-02-13',
  '2027-04-03', '2027-04-04', '2027-04-05',
  '2027-05-01', '2027-05-02', '2027-05-03', '2027-05-04', '2027-05-05',
  '2027-06-09', '2027-06-10', '2027-06-11',
  '2027-09-15', '2027-09-16',
  '2027-10-01', '2027-10-02', '2027-10-03', '2027-10-04', '2027-10-05',
  '2027-10-06', '2027-10-07',
]

/** A `chinese-days` yearly document for an arbitrary date list. */
function yearPayload(year, dates) {
  return JSON.stringify({
    holidays: Object.fromEntries(dates.map(date => [date, '法定节假日,假日,1'])),
    workdays: {},
    inLieuDays: {},
  })
}

/**
 * The 2027 sample plus the junk a real payload may contain: dates of another
 * year, an impossible date and a make-up workday that must never become a
 * holiday.
 */
const HOLIDAY_2027_JSON = JSON.stringify({
  holidays: {
    ...Object.fromEntries(HOLIDAYS_2027.map(date => [date, '法定节假日,假日,1'])),
    '2026-12-31': 'New Year\'s Day,元旦,1',
    '2027-02-30': 'Spring Festival,春节,4',
  },
  workdays: {
    '2027-01-31': 'Spring Festival,春节,4',
    '2027-02-14': 'Spring Festival,春节,4',
  },
  inLieuDays: {
    '2027-02-11': 'Spring Festival,春节,4',
    '2027-10-06': 'National Day,国庆节,3',
  },
})

/** A fetch Response stand-in: only `ok`/`status`/`text()` are used. */
function jsonResponse(text, status = 200) {
  return { ok: status >= 200 && status < 300, status, text: async () => text }
}

/**
 * Fake fetch serving one yearly payload per year. `options.jsdelivr` /
 * `options.unpkg` set the mirror behaviour: `'ok'` (default), `'fail'` (HTTP
 * 500) or `'missing'` (HTTP 404); a function receives the year for per-year
 * control. Unknown years 404 like a not-yet-published year does.
 */
function yearFetch(payloads, options = {}) {
  const calls = []
  const behaviorFor = (value, year) => (typeof value === 'function' ? value(year) : value)
  const impl = async url => {
    calls.push(url)
    const match = /\/(\d{4})\.json$/.exec(url)
    const year = match ? Number(match[1]) : 0
    const behavior = behaviorFor(url.includes('unpkg.com') ? options.unpkg : options.jsdelivr, year)
    if (behavior === 'fail') return jsonResponse('server error', 500)
    if (behavior === 'missing') return jsonResponse('not found', 404)
    const payload = payloads[year]
    return payload === undefined ? jsonResponse('not found', 404) : jsonResponse(payload)
  }
  impl.calls = calls
  return impl
}

/** A holiday-sync status as the Host exposes it. */
const HOLIDAY_STATUS = {
  enabled: true,
  source: 'remote',
  fetchedAt: '2026-11-01T00:00:00.000Z',
  years: [2026, 2027],
  error: null,
  stale: false,
}

/**
 * Run `fn` with `new Date()` pinned to `iso`. The AI audit prices "now" through
 * its own `new Date()` calls, so a fixed clock is the only way to assert that an
 * injected holiday reaches estimate/run pricing.
 */
async function withNow(iso, fn) {
  const RealDate = globalThis.Date
  class PinnedDate extends RealDate {
    constructor(...args) {
      if (args.length === 0) super(iso)
      else super(...args)
    }

    static now() {
      return RealDate.parse(iso)
    }
  }
  globalThis.Date = PinnedDate
  try {
    return await fn()
  } finally {
    globalThis.Date = RealDate
  }
}

test('holiday sync: parses a chinese-days yearly payload into sorted unique dates', () => {
  const parsed = parseHolidayYear(HOLIDAY_2027_JSON, 2027)
  assert.ok(parsed)
  assert.equal(parsed.year, 2027)
  assert.equal(parsed.dates.length, 32)
  assert.deepEqual(parsed.dates, [...parsed.dates].sort(), 'dates are sorted')
  assert.equal(new Set(parsed.dates).size, 32, 'no duplicate dates')
  assert.ok(parsed.dates.includes('2027-10-01'))
  assert.equal(parsed.dates.includes('2027-01-31'), false, 'a make-up workday is not a holiday')
  assert.equal(parsed.dates.includes('2026-12-31'), false, 'dates outside the requested year are dropped')
  assert.equal(parsed.dates.includes('2027-02-30'), false, 'impossible dates are dropped')

  // An already-parsed object is accepted as well.
  assert.deepEqual(parseHolidayYear(JSON.parse(HOLIDAY_2027_JSON), 2027).dates, parsed.dates)

  // Malformed, empty or wrong-year documents must not be trusted.
  assert.equal(parseHolidayYear(HOLIDAY_2027_JSON, 2028), null)
  assert.equal(parseHolidayYear('not json at all', 2027), null)
  assert.equal(parseHolidayYear('{}', 2027), null)
  assert.equal(parseHolidayYear({ holidays: {} }, 2027), null)
  assert.equal(parseHolidayYear({ holidays: { '2027-02-30': 'x' } }, 2027), null)
  assert.equal(parseHolidayYear({ holidays: { '2026-12-31': 'x' } }, 2027), null)
  assert.equal(parseHolidayYear(HOLIDAY_2027_JSON, 'not-a-year'), null)
})

test('holiday sync: a fetch stand-in that only exposes json() is accepted', async () => {
  const sync = createHolidaySync({
    file: '',
    years: [2027],
    logger: { warn() {} },
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => JSON.parse(HOLIDAY_2027_JSON) }),
  })
  const status = await sync.refresh()
  assert.equal(status.source, 'remote')
  assert.deepEqual(status.years, [2027])
  assert.ok(sync.current().holidays.has('2027-10-01'))
})

test('holiday sync: refresh downloads the configured years, caches on disk and honours the TTL', async () => {
  const file = join(tempDir(), 'holiday-snapshot.json')
  const fetchImpl = yearFetch({
    2026: yearPayload(2026, HOLIDAYS_2026),
    2027: HOLIDAY_2027_JSON,
  })
  const sync = createHolidaySync({ file, years: [2026, 2027], fetchImpl, logger: { warn() {} } })

  const status = await sync.refresh()
  assert.equal(status.enabled, true)
  assert.equal(status.source, 'remote')
  assert.deepEqual(status.years, [2026, 2027])
  assert.equal(typeof status.fetchedAt, 'string')
  assert.equal(status.error, null)
  assert.equal(status.stale, false)
  assert.equal(fetchImpl.calls.length, 2, 'one request per year')

  const current = sync.current()
  assert.ok(current.holidays instanceof Set)
  assert.ok(current.holidays.has('2027-10-01'))
  assert.ok(current.holidays.has('2026-10-01'))
  assert.equal(current.holidays.size, HOLIDAYS_2026.length + 32)
  assert.deepEqual(current.years, [2026, 2027])

  const disk = JSON.parse(readFileSync(file, 'utf8'))
  assert.equal(disk.schema, 1)
  assert.equal(typeof disk.fetchedAt, 'string')
  assert.deepEqual(disk.coverage, [2026, 2027])
  assert.ok(disk.years['2027'].includes('2027-10-01'))
  assert.ok(disk.years['2026'].includes('2026-10-01'))

  // Inside the TTL a plain refresh does not touch the network.
  await sync.refresh()
  assert.equal(fetchImpl.calls.length, 2)
  // Force always downloads (the manual settings button).
  await sync.refresh({ force: true })
  assert.equal(fetchImpl.calls.length, 4)

  // A second instance reuses the disk cache without fetching.
  const reloadFetch = yearFetch({ 2026: yearPayload(2026, HOLIDAYS_2026), 2027: HOLIDAY_2027_JSON })
  const reloaded = createHolidaySync({ file, years: [2026, 2027], fetchImpl: reloadFetch, logger: { warn() {} } })
  assert.ok(reloaded.current().holidays.has('2027-10-01'))
  await reloaded.refresh()
  assert.equal(reloadFetch.calls.length, 0, 'the persisted calendar is fresh')
  assert.equal(reloaded.status().source, 'remote')
})

test('holiday sync: a failed mirror falls back to the next source and an unpublished year is skipped', async () => {
  // jsDelivr is down: unpkg still serves the year.
  const mirrored = createHolidaySync({
    file: '',
    years: [2027],
    fetchImpl: yearFetch({ 2027: HOLIDAY_2027_JSON }, { jsdelivr: 'fail' }),
    logger: { warn() {} },
  })
  const mirroredStatus = await mirrored.refresh()
  assert.equal(mirroredStatus.source, 'remote')
  assert.deepEqual(mirroredStatus.years, [2027])
  assert.equal(mirroredStatus.error, null)
  assert.ok(mirrored.current().holidays.has('2027-10-01'))

  // The next year is published only in the autumn: a 404 is not an error and
  // must not discard the year that did download.
  const fetchImpl = yearFetch({ 2026: yearPayload(2026, HOLIDAYS_2026) })
  const sync = createHolidaySync({ file: '', years: [2026, 2027], fetchImpl, logger: { warn() {} } })
  const status = await sync.refresh()
  assert.deepEqual(status.years, [2026])
  assert.equal(status.error, null)
  assert.ok(sync.current().holidays.has('2026-10-01'))
  assert.equal(fetchImpl.calls.length, 3, '2026 succeeded on the first mirror, 2027 was tried on both')
  assert.equal(fetchImpl.calls.filter(url => url.includes('/2027.json')).length, 2)

  // A hard failure for one year while another succeeds is reported, but the
  // usable year stays available.
  const partial = createHolidaySync({
    file: '',
    years: [2026, 2027],
    fetchImpl: yearFetch(
      { 2026: yearPayload(2026, HOLIDAYS_2026) },
      {
        jsdelivr: year => (year === 2027 ? 'missing' : 'ok'),
        unpkg: year => (year === 2027 ? 'fail' : 'ok'),
      },
    ),
    logger: { warn() {} },
  })
  const partialStatus = await partial.refresh()
  assert.deepEqual(partialStatus.years, [2026])
  assert.match(partialStatus.error, /2027/)
  assert.ok(partial.current().holidays.has('2026-10-01'))
})

test('holiday sync: a failed refresh keeps the previous years and records the error', async () => {
  const file = join(tempDir(), 'holiday-snapshot.json')
  const first = createHolidaySync({
    file,
    years: [2027],
    fetchImpl: yearFetch({ 2027: HOLIDAY_2027_JSON }),
    logger: { warn() {} },
  })
  await first.refresh()
  assert.equal(existsSync(file), true)

  // The disk cache is loaded, then kept when the network fails.
  const warnings = []
  const offline = createHolidaySync({
    file,
    years: [2027],
    fetchImpl: yearFetch({}, { jsdelivr: 'fail', unpkg: 'fail' }),
    logger: { warn: message => warnings.push(message) },
  })
  assert.ok(offline.current().holidays.has('2027-10-01'), 'disk cache was loaded')
  const failed = await offline.refresh({ force: true })
  assert.equal(failed.source, 'remote', 'the previous calendar survives')
  assert.match(failed.error, /HTTP 500/)
  assert.deepEqual(failed.years, [2027])
  assert.ok(offline.current().holidays.has('2027-10-01'))
  assert.equal(warnings.length, 1, 'a failure episode warns once, not once per mirror')

  // With no cache at all there is no holiday data: the weekend rule applies.
  const cold = createHolidaySync({
    file: '',
    years: [2027],
    fetchImpl: async () => jsonResponse('down', 500),
    logger: { warn() {} },
  })
  const coldStatus = await cold.refresh()
  assert.equal(coldStatus.source, 'bundled')
  assert.deepEqual(coldStatus.years, [])
  assert.match(coldStatus.error, /HTTP 500/)
  assert.equal(cold.current().holidays, null, 'no data means "weekend rule only"')
})

test('holiday sync: a corrupt disk cache is ignored and disabled sync never fetches', async () => {
  const file = join(tempDir(), 'holiday-snapshot.json')
  const goodSnapshot = {
    schema: 1,
    fetchedAt: '2026-11-01T00:00:00.000Z',
    years: {
      2027: ['2027-10-02', '2027-10-01', '2027-10-01', 'not-a-date', '2026-01-01', '2027-02-30'],
    },
    coverage: [2027],
  }
  // A valid cache is read even when syncing is disabled, duplicate dates are
  // collapsed and malformed entries are dropped.
  writeFileSync(file, JSON.stringify(goodSnapshot))
  let fetches = 0
  const disabled = createHolidaySync({
    file,
    enabled: false,
    years: [2027],
    fetchImpl: async () => {
      fetches += 1
      return jsonResponse(HOLIDAY_2027_JSON)
    },
    logger: { warn() {} },
  })
  assert.deepEqual([...disabled.current().holidays].sort(), ['2027-10-01', '2027-10-02'])
  const status = await disabled.refresh({ force: true })
  assert.equal(status.enabled, false)
  assert.equal(fetches, 0, 'sync disabled means no network call')

  const variants = [
    'not json at all',
    JSON.stringify({ ...goodSnapshot, schema: 2 }),
    JSON.stringify({ ...goodSnapshot, fetchedAt: 'not-a-timestamp' }),
    JSON.stringify({ ...goodSnapshot, fetchedAt: new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString() }),
    JSON.stringify({ ...goodSnapshot, years: 'nope' }),
    JSON.stringify({ ...goodSnapshot, years: {} }),
    JSON.stringify({ ...goodSnapshot, years: { 1999: ['1999-01-01'] } }),
    JSON.stringify({ ...goodSnapshot, years: { 2027: ['2027-02-30', 'bad'] } }),
  ]
  for (const content of variants) {
    writeFileSync(file, content)
    const sync = createHolidaySync({ file, years: [2027], fetchImpl: yearFetch({}), logger: { warn() {} } })
    assert.equal(sync.current().holidays, null, `corrupt cache must be ignored: ${content.slice(0, 60)}`)
    assert.equal(sync.status().source, 'bundled')
  }
})

test('holiday sync: concurrent refreshes are single-flight', async () => {
  let release
  const gate = new Promise(resolve => { release = resolve })
  let calls = 0
  const sync = createHolidaySync({
    file: '',
    years: [2027],
    logger: { warn() {} },
    fetchImpl: async () => {
      calls += 1
      await gate
      return jsonResponse(HOLIDAY_2027_JSON)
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

test('pricing: an injected holiday set decides peak/off-peak and invalid lists fall back', () => {
  const holidays = new Set(['2027-10-01'])
  // 2027-10-01 is a Friday, 2027-03-01 a Monday, 2027-03-06 a Saturday.
  assert.equal(isHolidayDate('2027-10-01', holidays), true)
  assert.equal(isHolidayDate('2027-10-02', holidays), false)
  assert.equal(isPeakAt('2027-10-01T10:00:00+08:00', holidays), false, 'an injected holiday is off-peak')
  assert.equal(isPeakAt('2027-03-01T10:00:00+08:00', holidays), true, 'a plain workday stays peak')
  assert.equal(isPeakAt('2027-03-06T10:00:00+08:00', holidays), false, 'weekends stay off-peak')

  // Arrays and object maps are accepted as well.
  assert.equal(isHolidayDate('2027-10-01', ['2027-10-01']), true)
  assert.equal(isHolidayDate('2027-10-01', { '2027-10-01': '国庆节,3' }), true)

  // Without synced holiday data only weekends are off-peak; a weekday holiday
  // prices as peak (a conservative upper bound, never an undercount).
  assert.equal(isPeakAt('2026-10-01T10:00:00+08:00'), true, 'no holiday data => weekday holiday prices as peak')
  assert.equal(isPeakAt('2027-10-01T10:00:00+08:00'), true, 'no holiday data => weekday holiday prices as peak')

  // An invalid list is ignored as a whole, so the same weekend-only rule applies.
  assert.equal(isPeakAt('2026-10-01T10:00:00+08:00', ['not-a-date']), true)
  assert.equal(isPeakAt('2026-10-01T10:00:00+08:00', ['1999-10-01']), true, 'out-of-range year')
  assert.equal(isPeakAt('2027-10-01T10:00:00+08:00', ['1999-10-01']), true, 'no fallback year for 2027')
  assert.equal(isPeakAt('2027-10-01T10:00:00+08:00', ['2027-02-30']), true, 'impossible date invalidates the list')
  const oversized = Array.from({ length: 401 }, () => '2027-10-01')
  assert.equal(isPeakAt('2027-10-01T10:00:00+08:00', oversized), true, 'more than 400 dates is rejected')

  // officialPriceFor/resolvePricing pass the same set through.
  const offpeak = officialPriceFor('deepseek-v4-flash', '2027-10-01T10:00:00+08:00', null, holidays)
  assert.equal(offpeak.peak, false)
  assert.equal(offpeak.input, 1)
  const priced = resolvePricing({ aiAudit: {} }, 'deepseek-v4-flash', '2027-10-01T10:00:00+08:00', null, holidays)
  assert.equal(priced.peak, false)
  assert.equal(priced.input, 1)
  const peak = resolvePricing({ aiAudit: {} }, 'deepseek-v4-flash', '2027-03-01T10:00:00+08:00', null, holidays)
  assert.equal(peak.peak, true)
  assert.equal(peak.input, 2)
  // Custom mode reports the same peak flag (it prices from the manual fields).
  const custom = resolvePricing(
    { aiAudit: { pricing: { mode: 'custom' }, prices: { input: 1, output: 2 } } },
    '',
    '2027-10-01T10:00:00+08:00',
    null,
    holidays,
  )
  assert.equal(custom.peak, false)
  assert.equal(custom.input, 1)
})

test('config: holiday sync defaults, validation and the snapshot path', () => {
  const defaults = resolveConfig({})
  assert.equal(defaults.config.aiAudit.pricing.holidaySync, true)
  assert.equal(defaults.config.aiAudit.pricing.holidayIntervalHours, 168)
  assert.match(defaults.config.paths.holidaySnapshotFile.replace(/\\/g, '/'), /vigil\/holiday-snapshot\.json$/)

  const custom = resolveConfig({ aiAudit: { pricing: { holidaySync: false, holidayIntervalHours: 6 } } })
  assert.equal(custom.config.aiAudit.pricing.holidaySync, false)
  assert.equal(custom.config.aiAudit.pricing.holidayIntervalHours, 6)

  const invalid = resolveConfig({ aiAudit: { pricing: { holidaySync: 'yes', holidayIntervalHours: -1 } } })
  assert.equal(invalid.config.aiAudit.pricing.holidaySync, true)
  assert.equal(invalid.config.aiAudit.pricing.holidayIntervalHours, 168)
  assert.ok(invalid.warnings.some(warning => warning.includes('aiAudit.pricing.holidaySync')))
  assert.ok(invalid.warnings.some(warning => warning.includes('holidayIntervalHours')))
})

test('ai audit: estimate/run pricing, summary and the feed carry the holiday state', async () => {
  const dir = tempDir()
  const state = tempDir()
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'holiday-demo', version: '1.0.0' }))
  writeFileSync(join(dir, 'index.js'), 'export const x = 1')
  let holidayCalls = 0
  const holidays = new Set(['2027-10-01'])
  const service = createAiAudit({
    config: {
      aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'deepseek-v4-flash', maxFiles: 5, maxBytes: 100000 },
    },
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
    getHolidays: () => {
      holidayCalls += 1
      return holidays
    },
    getHolidayStatus: () => HOLIDAY_STATUS,
    locale: 'zh',
  })

  // 2027-10-01 is a Friday inside the injected holiday: estimate and run must
  // price it as off-peak (input 1 instead of the peak 2).
  const estimate = await withNow('2027-10-01T10:00:00+08:00', () => service.estimate(dir))
  assert.equal(estimate.pricing.peak, false)
  assert.equal(estimate.pricing.input, 1)
  assert.ok(holidayCalls >= 1, 'the holiday getter is consulted while pricing')

  const result = await withNow('2027-10-01T10:00:00+08:00', () => service.run({ dir }))
  assert.equal(result.prices.peak, false)
  assert.equal(result.prices.input, 1)
  const persisted = JSON.parse(readFileSync(join(state, 'ai-audit', 'holiday-demo@1.0.0.json'), 'utf8'))
  assert.equal(persisted.prices.peak, false)

  const summary = await withNow('2027-10-01T10:00:00+08:00', () => service.summary())
  assert.equal(summary.prices.peak, false, 'the settings card price uses the holiday schedule')
  assert.deepEqual(summary.holidaySync, HOLIDAY_STATUS)

  // The feed carries the same state inside its aiAudit snapshot.
  const feed = buildAuditFeed({
    config: { mode: 'enforce', locale: 'zh', notify: {}, killSwitch: {}, auditLog: {} },
    audit: { read: () => [] },
    aiAudit: service,
  }, {}, { limit: 10 })
  assert.deepEqual(feed.aiAudit.holidaySync, HOLIDAY_STATUS)
  assert.equal(feed.aiAudit.pricingSync, null, 'no price-table getter was injected')

  // A throwing getter degrades to the weekend-only rule instead of failing a call.
  const broken = createAiAudit({
    config: {
      aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'deepseek-v4-flash', maxFiles: 5, maxBytes: 100000 },
    },
    paths: { stateDir: state, aiAuditDir: join(state, 'ai-audit') },
    getHolidays: () => {
      throw new Error('holiday-sync boom')
    },
    getHolidayStatus: () => {
      throw new Error('holiday-sync boom')
    },
    locale: 'zh',
  })
  const fallback = await broken.estimate(dir)
  assert.equal(fallback.pricing.source, 'official')
  assert.equal(fallback.cost > 0, true)
  assert.equal(broken.summary().holidaySync, null)
})

test('ai audit route: pricing-sync refreshes the price table and the holiday calendar', async () => {
  const pricingStatus = {
    enabled: true,
    source: 'remote',
    fetchedAt: '2026-11-01T00:00:00.000Z',
    url: 'https://api-docs.deepseek.com/zh-cn/quick_start/pricing.md',
    error: null,
    stale: false,
    intervalHours: 24,
    file: null,
  }
  let pricingCalls = 0
  let holidayCalls = 0
  const service = { summary: () => ({}), readResult: () => null, estimate: () => ({}) }
  const route = createAiAuditRoute({
    getAiAudit: () => service,
    refreshPricingSync: async () => {
      pricingCalls += 1
      return pricingStatus
    },
    refreshHolidaySync: async () => {
      holidayCalls += 1
      return HOLIDAY_STATUS
    },
  })
  const call = body => route.fetch(new Request('http://dsh.invalid/api/dsh-vigil/ai-audit', {
    method: 'POST',
    body: JSON.stringify(body),
  }))

  const synced = await (await call({ action: 'pricing-sync' })).json()
  assert.equal(synced.ok, true)
  assert.equal(synced.action, 'pricing-sync')
  assert.equal(synced.pricing.source, 'remote')
  assert.equal(synced.pricing.fetchedAt, '2026-11-01T00:00:00.000Z')
  assert.deepEqual(synced.holidays, HOLIDAY_STATUS)
  assert.equal(pricingCalls, 1)
  assert.equal(holidayCalls, 1)

  // A failing holiday refresh is non-fatal and reported on its own field.
  const failing = createAiAuditRoute({
    getAiAudit: () => service,
    refreshHolidaySync: async () => {
      throw new Error('HTTP 500')
    },
  })
  const failed = await (await failing.fetch(new Request('http://dsh.invalid/api/dsh-vigil/ai-audit', {
    method: 'POST',
    body: JSON.stringify({ action: 'pricing-sync' }),
  }))).json()
  assert.equal(failed.ok, true)
  assert.equal(failed.holidays.source, 'bundled')
  assert.match(failed.holidays.error, /HTTP 500/)

  // Without the injected refresher each source reports itself as unavailable.
  const detached = createAiAuditRoute({ getAiAudit: () => service })
  const unavailable = await (await detached.fetch(new Request('http://dsh.invalid/api/dsh-vigil/ai-audit', {
    method: 'POST',
    body: JSON.stringify({ action: 'pricing-sync' }),
  }))).json()
  assert.equal(unavailable.ok, true)
  assert.equal(unavailable.pricing.error, 'pricing-sync-unavailable')
  assert.equal(unavailable.holidays.error, 'holiday-sync-unavailable')
})

test('runtime: buildRuntime forwards the holiday sync to the AI audit', async () => {
  const home = tempDir()
  const pluginDir = tempDir()
  const cwd = tempDir()
  const previousHome = process.env.DSH_HOME
  process.env.DSH_HOME = home
  try {
    const runtime = await buildRuntime(
      { aiAudit: { enabled: true, when: 'always', provider: 'p', model: 'deepseek-v4-flash', maxFiles: 5, maxBytes: 100000 } },
      {
        logger: { warn() {}, info() {} },
        version: '0.0.0-test',
        isDisabled: () => false,
        pluginDir,
        hostCwd: cwd,
        getLlm: () => ({ prepareCall: async () => ({ config: {}, stream: async function* () {} }) }),
        getHolidays: () => new Set(['2027-10-01']),
        getHolidayStatus: () => HOLIDAY_STATUS,
      },
    )
    const estimate = await withNow('2027-10-01T10:00:00+08:00', () => runtime.aiAudit.estimate(pluginDir))
    assert.equal(estimate.pricing.peak, false)
    assert.equal(estimate.pricing.input, 1)
    assert.deepEqual(runtime.aiAudit.summary().holidaySync, HOLIDAY_STATUS)
  } finally {
    if (previousHome === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = previousHome
  }
})
