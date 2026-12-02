/**
 * Built-in DeepSeek official price list and Beijing-time peak/off-peak pricing.
 *
 * The AI audit no longer requires the user to type a per-million-token price:
 * by default it resolves the model family (Flash / Pro) and the current
 * Beijing wall-clock time against the official CNY price table, which has a
 * discounted off-peak column and a full peak column. A user can still override
 * both numbers with `aiAudit.pricing.mode = 'custom'` and
 * `aiAudit.prices.input/output` (the legacy manual fields).
 *
 * Peak windows (Beijing time, UTC+8):
 *   - Monday through Friday 09:00–12:00 and 14:00–18:00;
 *   - everything else is off-peak: 18:00–next 09:00, the 12:00–14:00 lunch
 *     break, all Saturday/Sunday, and all PRC statutory holidays;
 *   - a weekend that the State Council designates as a make-up workday is still
 *     treated as a weekend (off-peak): only the weekday windows above can ever
 *     be peak, so no separate make-up-day table is needed.
 *
 * The holiday table is data, not logic: it must be refreshed every year from
 * the State Council holiday arrangement. Only 2026 is shipped as a fallback;
 * `./holiday-sync.js` downloads the current and next year at runtime and the
 * consumer injects that set into {@link isPeakAt}/{@link resolvePricing}. Dates
 * outside any known table fall back to the weekday/weekend rule.
 *
 * @module dsh-vigil/pricing
 */

/** Currency of the official table (Chinese yuan). */
export const PRICE_CURRENCY = 'CNY'
/** Official table unit: yuan per one million tokens. */
export const PRICE_UNIT = 'per1M'

/** Beijing is UTC+8 all year (no daylight saving). */
export const BEIJING_UTC_OFFSET_MINUTES = 8 * 60

/** Peak windows in Beijing wall-clock minutes from midnight (end exclusive). */
export const PEAK_WINDOWS_MINUTES = Object.freeze([
  Object.freeze({ start: 9 * 60, end: 12 * 60 }),
  Object.freeze({ start: 14 * 60, end: 18 * 60 }),
])

/**
 * Official DeepSeek prices in CNY per 1M tokens, as `[off-peak, peak]`.
 * `cachedInput` is a cache-hit input token, `input` a cache-miss input token,
 * `output` a generated token.
 */
export const OFFICIAL_PRICES = Object.freeze({
  flash: Object.freeze({
    cachedInput: Object.freeze([0.02, 0.04]),
    input: Object.freeze([1, 2]),
    output: Object.freeze([4, 8]),
  }),
  pro: Object.freeze({
    cachedInput: Object.freeze([0.15, 0.3]),
    input: Object.freeze([4.5, 9]),
    output: Object.freeze([13.5, 27]),
  }),
})

/**
 * Inclusive PRC statutory holiday ranges for 2026, `[firstDay, lastDay]`.
 * Source: the State Council 2026 holiday arrangement. Refresh yearly.
 */
const HOLIDAY_RANGES_2026 = Object.freeze([
  Object.freeze(['2026-01-01', '2026-01-03']), // 元旦
  Object.freeze(['2026-02-15', '2026-02-23']), // 春节
  Object.freeze(['2026-04-04', '2026-04-06']), // 清明
  Object.freeze(['2026-05-01', '2026-05-05']), // 劳动节
  Object.freeze(['2026-06-19', '2026-06-21']), // 端午
  Object.freeze(['2026-09-25', '2026-09-27']), // 中秋
  Object.freeze(['2026-10-01', '2026-10-07']), // 国庆
])

/** @param {string} value @returns {number|null} UTC epoch ms for a YYYY-MM-DD day */
function dayEpoch(value) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value)
  if (!match) return null
  return Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]))
}

/** Expand inclusive day ranges into a sorted holiday list. */
function expandHolidayRanges(ranges) {
  /** @type {string[]} */
  const days = []
  const oneDay = 24 * 60 * 60 * 1000
  for (const [first, last] of ranges) {
    const start = dayEpoch(first)
    const end = dayEpoch(last)
    if (start === null || end === null || end < start) continue
    for (let epoch = start; epoch <= end; epoch += oneDay) {
      days.push(new Date(epoch).toISOString().slice(0, 10))
    }
  }
  return [...new Set(days)].sort()
}

/** PRC statutory holidays in 2026 (`YYYY-MM-DD`, Beijing calendar). */
export const CN_HOLIDAYS_2026 = Object.freeze(expandHolidayRanges(HOLIDAY_RANGES_2026))

/** O(1) holiday lookup for the bundled fallback table. */
const HOLIDAY_SET = new Set(CN_HOLIDAYS_2026)

/** Sanity bound for a holiday set injected by `./holiday-sync.js`. */
const MAX_INJECTED_HOLIDAYS = 400
/** Accepted year span around the current Beijing year: `[current-2, current+2]`. */
const HOLIDAY_YEAR_RADIUS = 2

/**
 * Whether a value is a real `YYYY-MM-DD` calendar day (2026-02-30 is rejected).
 * @param {unknown} value
 * @returns {boolean}
 */
function isRealDay(value) {
  if (typeof value !== 'string') return false
  const epoch = dayEpoch(value)
  if (epoch === null) return false
  return new Date(epoch).toISOString().slice(0, 10) === value
}

/**
 * Normalize an injected holiday collection into a validated set.
 *
 * The whole collection is rejected (returns `null` ⇒ the bundled table wins)
 * when any entry is malformed, out of the accepted year window or when the list
 * is implausibly large: partially trusted data would silently bill some
 * holidays at the peak price.
 * @param {unknown} holidays `Set<string>`, `string[]` or an object map
 * @returns {Set<string>|null}
 */
function normalizeInjectedHolidays(holidays) {
  if (holidays === null || holidays === undefined) return null
  /** @type {unknown[]} */
  let entries
  if (holidays instanceof Set) entries = [...holidays]
  else if (Array.isArray(holidays)) entries = holidays
  else if (typeof holidays === 'object') entries = Object.keys(holidays)
  else return null
  if (entries.length > MAX_INJECTED_HOLIDAYS) return null
  const parts = beijingParts(new Date())
  const currentYear = parts ? Number(parts.date.slice(0, 4)) : new Date().getUTCFullYear()
  if (!Number.isInteger(currentYear)) return null
  /** @type {Set<string>} */
  const out = new Set()
  for (const value of entries) {
    if (!isRealDay(value)) return null
    const year = Number(value.slice(0, 4))
    if (year < currentYear - HOLIDAY_YEAR_RADIUS || year > currentYear + HOLIDAY_YEAR_RADIUS) return null
    out.add(value)
  }
  return out
}

/**
 * Whether a Beijing calendar date is a PRC statutory holiday.
 *
 * An injected list (from `./holiday-sync.js`) wins when it is valid; without
 * one (or when it fails validation) the bundled {@link CN_HOLIDAYS_2026} table
 * is used. An empty collection means "no known holidays", not "use the
 * fallback".
 * @param {string} dateKey `YYYY-MM-DD` (Beijing calendar)
 * @param {unknown} [holidays] `Set<string>`, `string[]` or object map
 * @returns {boolean}
 */
export function isHolidayDate(dateKey, holidays = null) {
  const injected = normalizeInjectedHolidays(holidays)
  if (injected !== null) return injected.has(dateKey)
  return HOLIDAY_SET.has(dateKey)
}

/**
 * Convert a `Date` or an ISO string to Beijing calendar parts.
 * Invalid input returns `null` (callers treat it as off-peak: fail safe/cheap).
 * @param {Date|string|number} [at]
 * @returns {{ date: string, weekday: number, minutes: number, at: string }|null}
 */
export function beijingParts(at = new Date()) {
  let date
  try {
    date = at instanceof Date ? at : new Date(/** @type {any} */ (at))
  } catch {
    return null
  }
  if (!(date instanceof Date) || Number.isNaN(date.getTime())) return null
  // Shift by the fixed offset and read UTC fields: the result is the Beijing
  // calendar date and wall-clock time, independent of the host time zone.
  const shifted = new Date(date.getTime() + BEIJING_UTC_OFFSET_MINUTES * 60 * 1000)
  const year = shifted.getUTCFullYear()
  const month = String(shifted.getUTCMonth() + 1).padStart(2, '0')
  const day = String(shifted.getUTCDate()).padStart(2, '0')
  return {
    date: `${year}-${month}-${day}`,
    weekday: shifted.getUTCDay(),
    minutes: shifted.getUTCHours() * 60 + shifted.getUTCMinutes(),
    at: date.toISOString(),
  }
}

/**
 * Whether `at` falls inside a Beijing-time peak pricing window.
 * @param {Date|string|number} [at]
 * @param {unknown} [holidays] optional online-synced holiday set (see
 *   `./holiday-sync.js`); absent/invalid uses the bundled 2026 table
 * @returns {boolean}
 */
export function isPeakAt(at = new Date(), holidays = null) {
  const parts = beijingParts(at)
  if (!parts) return false
  // Saturday (6) and Sunday (0) are off-peak all day; make-up workdays are
  // deliberately not peak either.
  if (parts.weekday === 0 || parts.weekday === 6) return false
  if (isHolidayDate(parts.date, holidays)) return false
  return PEAK_WINDOWS_MINUTES.some(window => parts.minutes >= window.start && parts.minutes < window.end)
}

/**
 * Pick the official price series for a model id.
 * An unrecognised model falls back to the Flash series with `matched: false`
 * (the cheapest official series), so an estimate is never silently blank.
 * @param {unknown} model
 * @returns {{ series: 'flash'|'pro', matched: boolean }}
 */
export function priceSeriesFor(model) {
  const name = String(model ?? '').toLowerCase()
  // Pro is checked first: its id does not contain a Flash marker today, but a
  // future id like `deepseek-v4-pro-flash` must not be billed as Flash.
  if (name.includes('deepseek-v4-pro')) return { series: 'pro', matched: true }
  if (name.includes('deepseek-flash')
    || name.includes('deepseek-v4-flash')
    || name.includes('deepseek-v4-flash-vision-exp')) {
    return { series: 'flash', matched: true }
  }
  return { series: 'flash', matched: false }
}

/**
 * Validate one series table loaded from a remote snapshot. The accepted shape is
 * exactly the `OFFICIAL_PRICES[series]` shape; anything else is ignored so a
 * stale/corrupt cache cannot silently bill a wrong number.
 * @param {any} table
 * @returns {{ cachedInput: number[], input: number[], output: number[] }|null}
 */
function usableSnapshotTable(table) {
  if (!table || typeof table !== 'object') return null
  /** @type {Record<string, number[]>} */
  const out = {}
  for (const key of ['cachedInput', 'input', 'output']) {
    const pair = table[key]
    if (!Array.isArray(pair) || pair.length < 2) return null
    const offpeak = Number(pair[0])
    const peak = Number(pair[1])
    if (!Number.isFinite(offpeak) || !Number.isFinite(peak)) return null
    if (!(offpeak > 0 && peak > offpeak && peak <= 1000)) return null
    out[key] = [offpeak, peak]
  }
  return /** @type {{ cachedInput: number[], input: number[], output: number[] }} */ (out)
}

/**
 * Normalize the optional fourth {@link resolvePricing} argument. It accepts
 * `createPricingSync().current().snapshot` (the raw price table) or a bundle
 * `{ snapshot, fetchedAt, url }` carrying the provenance for the detail field.
 * @param {any} value
 * @returns {{ table: any, fetchedAt: string|null, url: string|null }|null}
 */
function normalizePricingSnapshot(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const table = value.snapshot && typeof value.snapshot === 'object' ? value.snapshot : value
  if (!table || typeof table !== 'object') return null
  return {
    table,
    fetchedAt: typeof value.fetchedAt === 'string' && value.fetchedAt !== '' ? value.fetchedAt : null,
    url: typeof value.url === 'string' && value.url !== '' ? value.url : null,
  }
}

/**
 * Official price detail for one model at one instant.
 * @param {unknown} model
 * @param {Date|string|number} [at]
 * @param {any} [seriesTable] optional remote snapshot series table (validated by
 *   {@link resolvePricing}); `null`/absent uses {@link OFFICIAL_PRICES}.
 * @param {unknown} [holidays] optional online-synced holiday set
 *   (see `./holiday-sync.js`); absent uses the bundled table.
 * @returns {{
 *   hit: number, input: number, output: number, peak: boolean,
 *   currency: 'CNY', unit: 'per1M', model: string, series: 'flash'|'pro', matched: boolean,
 *   at: string|null,
 * }}
 */
export function officialPriceFor(model, at = new Date(), seriesTable = null, holidays = null) {
  const parts = beijingParts(at)
  const peak = isPeakAt(at, holidays)
  const index = peak ? 1 : 0
  const { series, matched } = priceSeriesFor(model)
  const table = seriesTable ?? OFFICIAL_PRICES[series]
  return {
    hit: table.cachedInput[index],
    input: table.input[index],
    output: table.output[index],
    peak,
    currency: PRICE_CURRENCY,
    unit: PRICE_UNIT,
    model: String(model ?? ''),
    series,
    matched,
    at: parts ? parts.at : null,
  }
}

/** Non-negative finite price; anything invalid means "not configured" (0). */
function priceNumber(value) {
  const number = Number(value)
  return Number.isFinite(number) && number > 0 ? number : 0
}

/**
 * Resolve the effective pricing for one model at one instant.
 *
 * `aiAudit.pricing.mode === 'custom'` uses the legacy manual `aiAudit.prices`
 * fields (0 means "not filled in"); every other value uses the official table.
 * The optional fourth argument is the online-sync snapshot: when it carries a
 * valid series table that table wins over {@link OFFICIAL_PRICES}; the detail
 * says whether the remote snapshot or the bundled fallback was used. The
 * optional fifth argument is the online-synced holiday set (see
 * `./holiday-sync.js`); without it the bundled 2026 table decides peak/off-peak.
 * @param {any} config resolved plugin configuration
 * @param {unknown} model resolved model id ('' when unknown)
 * @param {Date|string|number} [at]
 * @param {any} [snapshot] optional online-sync snapshot (raw table or
 *   `{ snapshot, fetchedAt, url }`; see `./pricing-sync.js`)
 * @param {unknown} [holidays] optional online-synced holiday set
 * @returns {{
 *   source: 'official'|'custom', mode: 'official'|'custom',
 *   input: number, output: number, hit: number|null, peak: boolean,
 *   currency: 'CNY', unit: 'per1M', model: string,
 *   series?: 'flash'|'pro', matched: boolean, at: string|null, note?: string,
 *   snapshot: { source: 'remote'|'bundled', fetchedAt: string|null, url: string|null },
 * }}
 */
export function resolvePricing(config, model, at = new Date(), snapshot = null, holidays = null) {
  const parts = beijingParts(at)
  const configuredMode = config?.aiAudit?.pricing?.mode
  if (configuredMode === 'custom') {
    const input = priceNumber(config?.aiAudit?.prices?.input)
    const output = priceNumber(config?.aiAudit?.prices?.output)
    /** @type {any} */
    const detail = {
      source: 'custom',
      mode: 'custom',
      input,
      output,
      // No cache-hit token price is configured manually: the estimate uses the
      // full input price (an upper bound) and says so in the cost detail.
      hit: null,
      peak: isPeakAt(at, holidays),
      currency: PRICE_CURRENCY,
      unit: PRICE_UNIT,
      model: String(model ?? ''),
      matched: true,
      at: parts ? parts.at : null,
      // Custom pricing never consults the official table (remote or bundled).
      snapshot: { source: 'bundled', fetchedAt: null, url: null },
    }
    if (input === 0 && output === 0) detail.note = '自定义单价未填写（0 表示未填），无法估算金额'
    return detail
  }
  const resolved = normalizePricingSnapshot(snapshot)
  const { series } = priceSeriesFor(model)
  const remoteTable = resolved ? usableSnapshotTable(resolved.table?.[series]) : null
  const official = officialPriceFor(model, at, remoteTable, holidays)
  /** @type {any} */
  const detail = {
    source: 'official',
    mode: 'official',
    ...official,
    /** Which price table was actually used for this estimate. */
    snapshot: remoteTable
      ? { source: 'remote', fetchedAt: resolved?.fetchedAt ?? null, url: resolved?.url ?? null }
      : { source: 'bundled', fetchedAt: null, url: null },
  }
  if (!official.matched) detail.note = '未识别模型，按 DeepSeek Flash 官方价估算'
  return detail
}

/** Round to six decimal places (1e-6 CNY is far below one fen). */
function round6(value) {
  return Math.round(value * 1_000_000) / 1_000_000
}

/**
 * Estimate the money for one call from its token usage and a pricing detail.
 *
 * Cache-hit input tokens are not reported by the adapters we see, so every
 * input token is charged the cache-miss price: the result is an upper bound and
 * `note` says so. A custom mode with both prices at 0 yields `cost: null`
 * instead of a fake zero.
 * @param {{ input?: number, output?: number }} tokens
 * @param {ReturnType<typeof resolvePricing>|any} pricing
 * @returns {{
 *   cost: number|null, inputTokens: number, outputTokens: number,
 *   inputPrice: number, outputPrice: number, hitPrice: number|null,
 *   inputCost: number, outputCost: number,
 *   currency: string, unit: 'per1M', source: 'official'|'custom', peak: boolean,
 *   note: string,
 * }}
 */
export function estimateCostDetail(tokens, pricing) {
  const inputTokens = Math.max(0, Math.round(Number(tokens?.input) || 0))
  const outputTokens = Math.max(0, Math.round(Number(tokens?.output) || 0))
  const inputPrice = priceNumber(pricing?.input)
  const outputPrice = priceNumber(pricing?.output)
  const available = inputPrice > 0 || outputPrice > 0
  const inputCost = (inputTokens / 1_000_000) * inputPrice
  const outputCost = (outputTokens / 1_000_000) * outputPrice
  return {
    cost: available ? round6(inputCost + outputCost) : null,
    inputTokens,
    outputTokens,
    inputPrice,
    outputPrice,
    hitPrice: pricing?.hit === null || pricing?.hit === undefined ? null : priceNumber(pricing.hit),
    inputCost: round6(inputCost),
    outputCost: round6(outputCost),
    currency: typeof pricing?.currency === 'string' && pricing.currency !== '' ? pricing.currency : PRICE_CURRENCY,
    unit: PRICE_UNIT,
    source: pricing?.source === 'custom' ? 'custom' : 'official',
    peak: pricing?.peak === true,
    note: '输入 token 按未命中缓存单价估算（缓存命中 token 数未知，取上界）',
  }
}
