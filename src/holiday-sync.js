/**
 * Online PRC statutory holiday calendar.
 *
 * The State Council publishes the next year's holiday arrangement in the
 * autumn. The `chinese-days` package republishes the result as one JSON file per
 * year:
 *
 *   { "holidays": { "2027-01-01": "New Year's Day,元旦,1", ... },
 *     "workdays": { "2027-01-31": "Spring Festival,春节,4", ... },
 *     "inLieuDays": { ... } }
 *
 * Only the `holidays` keys matter for pricing: a statutory day off is always
 * off-peak. `workdays` (make-up workdays on a weekend) is deliberately ignored
 * because a weekend is off-peak regardless, so the peak rule never needs it —
 * this is what keeps the downloaded file small and the rule simple.
 *
 * This module downloads the configured years (by default the current and next
 * Beijing year), caches the merged date set on disk and reuses it inside a TTL,
 * so a new year needs no plugin release. Every failure (network, HTTP status,
 * timeout, unparsable document, corrupt cache) is non-fatal: the previous good
 * years stay loaded; with nothing available the caller applies the weekend-only
 * rule (weekday holidays then price as peak: a conservative upper bound).
 *
 * Design constraints:
 *   - zero new dependencies; the global `fetch` (Node >= 20) is used;
 *   - one refresh at a time (single-flight), so a manual button, activation and
 *     the TTL path cannot race;
 *   - a failed refresh keeps every previously fetched year and only records
 *     `error`: a transient outage never loses a working calendar;
 *   - the next year's file is published around November, so a 404 for a future
 *     year is a normal state, not an error;
 *   - the cache is advisory data: malformed JSON, a future timestamp, an
 *     impossible date or an out-of-range year is ignored instead of trusted.
 *
 * @module dsh-vigil/holiday-sync
 */

import { beijingParts } from './pricing.js'
import { atomicWriteJson, readJson } from './util.js'

/** Per-year JSON sources; the order is the mirror fallback order. */
export const HOLIDAY_URLS = Object.freeze({
  jsdelivr: 'https://cdn.jsdelivr.net/npm/chinese-days/dist/years/{year}.json',
  unpkg: 'https://unpkg.com/chinese-days/dist/years/{year}.json',
})

/** Cache validity window when the caller does not configure one. */
const DEFAULT_INTERVAL_HOURS = 168
/** Network budget for one URL attempt. */
const FETCH_TIMEOUT_MS = 8000
/** A cache timestamp further in the future than this is treated as corrupt. */
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000
/** Sanity bounds for one year and for the whole cached calendar. */
const MAX_DATES_PER_YEAR = 400
const MAX_YEARS = 8
/** Accepted year window around the current Beijing year. */
const YEAR_RADIUS = 2
/** Cover a huge but still plausible span, so a typo cannot trigger a fetch loop. */
const MIN_YEAR = 1970
const MAX_YEAR = 3000

/** @param {string} value @returns {number|null} UTC epoch ms for a YYYY-MM-DD day */
function dayEpoch(value) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value)
  if (!match) return null
  return Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]))
}

/**
 * Whether a value is a real `YYYY-MM-DD` calendar day (2027-02-30 is rejected).
 * @param {unknown} value
 * @returns {boolean}
 */
function isRealDay(value) {
  if (typeof value !== 'string') return false
  const epoch = dayEpoch(value)
  if (epoch === null) return false
  return new Date(epoch).toISOString().slice(0, 10) === value
}

/** @param {unknown} value @returns {number|null} a plausible calendar year */
function usableYear(value) {
  const year = Number(value)
  return Number.isInteger(year) && year >= MIN_YEAR && year <= MAX_YEAR ? year : null
}

/** The current Beijing calendar year (the calendar the pricing rule uses). */
function currentBeijingYear() {
  const parts = beijingParts(new Date())
  const year = parts ? Number(parts.date.slice(0, 4)) : new Date().getUTCFullYear()
  return Number.isInteger(year) ? year : new Date().getUTCFullYear()
}

/**
 * Parse one `chinese-days` yearly JSON document into the holiday date list.
 *
 * Only keys of `holidays` that belong to `year` and are real calendar days are
 * kept; they are de-duplicated and sorted. A document without any usable date
 * for that year is rejected (`null`), so an empty/corrupt payload can never
 * erase an already-fetched year.
 * @param {string|object} input JSON text or an already-parsed object
 * @param {number|string} year requested calendar year
 * @returns {{ year: number, dates: string[] }|null}
 */
export function parseHolidayYear(input, year) {
  const requestedYear = usableYear(year)
  if (requestedYear === null) return null
  let value = input
  if (typeof input === 'string') {
    try {
      value = JSON.parse(input)
    } catch {
      return null
    }
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const holidays = /** @type {any} */ (value).holidays
  if (!holidays || typeof holidays !== 'object' || Array.isArray(holidays)) return null
  const prefix = `${requestedYear}-`
  /** @type {Set<string>} */
  const dates = new Set()
  for (const key of Object.keys(holidays)) {
    // Only the documented zero-padded `YYYY-MM-DD` keys are accepted, and a
    // date that belongs to another year is ignored rather than re-labelled.
    if (!key.startsWith(prefix) || !isRealDay(key)) continue
    dates.add(key)
  }
  if (dates.size === 0 || dates.size > MAX_DATES_PER_YEAR) return null
  return { year: requestedYear, dates: [...dates].sort() }
}

/**
 * Normalize the `urls` option into an ordered mirror list of URL templates.
 * @param {unknown} value
 * @returns {string[]}
 */
function normalizeSources(value) {
  const fallback = [HOLIDAY_URLS.jsdelivr, HOLIDAY_URLS.unpkg]
  const pick = list => list
    .filter(item => typeof item === 'string' && item.trim() !== '')
    .map(item => /** @type {string} */ (item).trim())
  if (Array.isArray(value)) {
    const list = pick(value)
    return list.length > 0 ? list : fallback
  }
  if (value && typeof value === 'object') {
    const list = pick([/** @type {any} */ (value).jsdelivr, /** @type {any} */ (value).unpkg])
    return list.length > 0 ? list : fallback
  }
  return fallback
}

/**
 * Resolve the years to fetch: `years` may be a getter (read on every refresh, so
 * a config change takes effect without recreating the sync) or a static array.
 * The default is the current Beijing year and the next one. Invalid entries are
 * dropped; an unusable list falls back to that default.
 * @param {unknown} source
 * @returns {number[]}
 */
function requestedYears(source) {
  const fallback = () => [currentBeijingYear(), currentBeijingYear() + 1]
  /** @type {unknown[]} */
  let list
  try {
    const raw = typeof source === 'function' ? /** @type {() => unknown} */ (source)() : source
    list = Array.isArray(raw) ? raw : fallback()
  } catch {
    list = fallback()
  }
  /** @type {number[]} */
  const years = []
  for (const item of list) {
    const year = usableYear(item)
    if (year !== null && !years.includes(year)) years.push(year)
  }
  if (years.length > MAX_YEARS) years.length = MAX_YEARS
  return years.length > 0 ? years : fallback()
}

/**
 * @typedef {{
 *   holidays: Set<string>|null,
 *   fetchedAt: string|null,
 *   years: number[],
 *   error: string|null,
 *   stale: boolean,
 * }} HolidaySyncCurrent
 */

/**
 * Create the online holiday-calendar synchronizer.
 *
 * `enabled`, `intervalHours` and `years` may be plain values or getters. The
 * Host passes getters so a Settings save changes the effective policy without
 * recreating the object (and without losing the good in-memory years).
 *
 * @param {{
 *   file?: string,
 *   enabled?: boolean|(() => boolean),
 *   intervalHours?: number|(() => number),
 *   years?: number[]|(() => number[]),
 *   urls?: string[]|{ jsdelivr?: string, unpkg?: string },
 *   logger?: { warn?: (message: string) => void },
 *   fetchImpl?: typeof fetch,
 * }} [options]
 * @returns {{
 *   current: () => HolidaySyncCurrent,
 *   refresh: (flags?: { force?: boolean, signal?: AbortSignal }) => Promise<object>,
 *   status: () => object,
 *   load: () => void,
 * }}
 */
export function createHolidaySync(options = {}) {
  const file = typeof options.file === 'string' ? options.file : ''
  const sources = normalizeSources(options.urls)
  const logger = options.logger
  const fetchImpl = typeof options.fetchImpl === 'function'
    ? options.fetchImpl
    : (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null)

  /** Accepted dates per calendar year; empty means "weekend rule only". */
  /** @type {Record<number, string[]>} */
  let years = {}
  /** @type {string|null} */ let fetchedAt = null
  /** @type {string|null} */ let error = null
  /** Single-flight guard: concurrent refreshes share one download. */
  /** @type {Promise<any>|null} */ let refreshing = null
  /** One warning per failure episode instead of one per retry. */
  let failureWarned = false
  /** Lazily built union of every accepted year. */
  /** @type {Set<string>|null} */ let union = null
  /** Bumped on every change so the cached union is rebuilt once. */
  let revision = 0
  let unionRevision = -1

  /** @returns {boolean} */
  function enabled() {
    try {
      const value = typeof options.enabled === 'function' ? options.enabled() : options.enabled
      return value !== false
    } catch {
      // An unreadable live config keeps the documented default (on).
      return true
    }
  }

  /** @returns {number} */
  function intervalHours() {
    try {
      const value = typeof options.intervalHours === 'function' ? options.intervalHours() : options.intervalHours
      const hours = Number(value)
      return Number.isFinite(hours) && hours > 0 ? hours : DEFAULT_INTERVAL_HOURS
    } catch {
      return DEFAULT_INTERVAL_HOURS
    }
  }

  /**
   * Whether the cached calendar is outside its TTL (or absent/unreadable).
   * @returns {boolean}
   */
  function stale() {
    if (fetchedAt === null) return true
    const parsedAt = Date.parse(fetchedAt)
    if (!Number.isFinite(parsedAt)) return true
    return Date.now() - parsedAt >= intervalHours() * 3600 * 1000
  }

  /** Sorted calendar years currently covered by the cache. @returns {number[]} */
  function coveredYears() {
    return Object.keys(years).map(Number).sort((a, b) => a - b)
  }

  /** Drop everything outside the newest {@link MAX_YEARS} years. */
  /**
   * @param {Record<number, string[]>} source
   * @returns {Record<number, string[]>}
   */
  function capYears(source) {
    const kept = Object.keys(source).map(Number).filter(Number.isInteger).sort((a, b) => a - b).slice(-MAX_YEARS)
    /** @type {Record<number, string[]>} */
    const out = {}
    for (const year of kept) out[year] = source[year]
    return out
  }

  /** Invalidate the derived union. */
  function bump() {
    revision += 1
  }

  /** Union of all accepted holiday dates, or `null` when nothing is cached. */
  function holidayUnion() {
    const list = coveredYears()
    if (list.length === 0) return null
    if (union !== null && unionRevision === revision) return union
    /** @type {Set<string>} */
    const all = new Set()
    for (const year of list) {
      for (const date of years[year]) all.add(date)
    }
    union = all
    unionRevision = revision
    return all
  }

  /**
   * Load and validate the on-disk cache. A corrupt cache is ignored, never
   * trusted: wrong schema, unparsable/future timestamp, out-of-range year or
   * an impossible date all fall back to "no holiday data" (invalid entries are
   * dropped individually so one bad date does not throw away a whole year).
   * @returns {void}
   */
  function load() {
    if (file === '') return
    const parsed = readJson(file)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return
    if (parsed.schema !== 1) return
    if (typeof parsed.fetchedAt !== 'string') return
    const parsedAt = Date.parse(parsed.fetchedAt)
    if (!Number.isFinite(parsedAt)) return
    if (parsedAt > Date.now() + MAX_CLOCK_SKEW_MS) return
    const rawYears = parsed.years
    if (!rawYears || typeof rawYears !== 'object' || Array.isArray(rawYears)) return
    const currentYear = currentBeijingYear()
    /** @type {Record<number, string[]>} */
    const loaded = {}
    for (const [key, list] of Object.entries(rawYears)) {
      const year = usableYear(key)
      if (year === null) continue
      if (year < currentYear - YEAR_RADIUS || year > currentYear + YEAR_RADIUS) continue
      if (!Array.isArray(list)) continue
      const prefix = `${year}-`
      /** @type {Set<string>} */
      const dates = new Set()
      for (const date of list) {
        if (typeof date !== 'string' || !date.startsWith(prefix) || !isRealDay(date)) continue
        dates.add(date)
      }
      if (dates.size === 0 || dates.size > MAX_DATES_PER_YEAR) continue
      loaded[year] = [...dates].sort()
    }
    if (Object.keys(loaded).length === 0) return
    years = loaded
    fetchedAt = parsed.fetchedAt
    error = null
    bump()
  }

  /** Persist the accepted calendar through a temp file + rename. @returns {void} */
  function persist() {
    if (file === '') return
    try {
      atomicWriteJson(file, {
        schema: 1,
        fetchedAt,
        years,
        coverage: coveredYears(),
        ...(error === null ? {} : { error }),
      })
    } catch {
      // The cache is an optimization; the in-memory calendar still works.
    }
  }

  /**
   * Record one failed refresh without discarding the previously fetched years.
   * @param {string} message
   * @returns {void}
   */
  function recordFailure(message) {
    error = message
    if (failureWarned) return
    failureWarned = true
    try {
      const fallback = coveredYears().length > 0 ? '上次缓存' : '内置节假日表'
      logger?.warn?.(`[dsh-vigil] 中国法定节假日在线同步失败，继续使用${fallback}：${message}`)
    } catch {
      // logging is best-effort
    }
  }

  /** @param {unknown} cause @returns {string} */
  function describeFailure(cause) {
    if (cause && typeof cause === 'object' && cause.name === 'AbortError') return '请求超时'
    return cause instanceof Error ? cause.message : String(cause)
  }

  /** @param {number|undefined} status @returns {Error} */
  function httpError(status) {
    const failure = new Error(`HTTP ${Number(status) || '错误'}`)
    return Object.assign(failure, { status: Number(status) || 0 })
  }

  /**
   * Fetch one URL and return its parsed JSON body (or its text when the caller's
   * fetch stand-in only implements `text()`). Bounded by {@link FETCH_TIMEOUT_MS}
   * and honouring an external abort signal.
   * @param {string} url
   * @param {AbortSignal|undefined} externalSignal
   * @returns {Promise<string|object>}
   */
  async function download(url, externalSignal) {
    if (!fetchImpl) throw new Error('当前运行环境没有 fetch')
    const controller = new AbortController()
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      controller.abort()
    }, FETCH_TIMEOUT_MS)
    const forwardAbort = () => controller.abort()
    if (externalSignal) {
      if (externalSignal.aborted === true) controller.abort()
      else if (typeof externalSignal.addEventListener === 'function') externalSignal.addEventListener('abort', forwardAbort, { once: true })
    }
    try {
      const response = await fetchImpl(url, {
        signal: controller.signal,
        headers: { accept: 'application/json, */*;q=0.5' },
        redirect: 'follow',
      })
      if (!response || response.ok !== true) throw httpError(Number(response?.status))
      // A real `Response` exposes `json()`; the text path keeps simple fetch
      // stand-ins (and the tests) working.
      if (typeof response.json === 'function') {
        try {
          return await response.json()
        } catch {
          // Fall through: a non-JSON body will be rejected by the parser below.
        }
      }
      return typeof response.text === 'function' ? await response.text() : ''
    } catch (cause) {
      if (timedOut) throw new Error('请求超时')
      throw cause
    } finally {
      clearTimeout(timer)
      if (externalSignal && typeof externalSignal.removeEventListener === 'function') {
        externalSignal.removeEventListener('abort', forwardAbort)
      }
    }
  }

  /**
   * Download and parse one calendar year, trying the mirrors in order.
   *
   * A missing file (404 from every mirror) is reported as `notFound` because the
   * next year's arrangement is published only in the autumn; any other failure
   * is reported with a message so the caller can surface it.
   * @param {number} year
   * @param {AbortSignal|undefined} signal
   * @returns {Promise<{ ok: true, dates: string[] } | { ok: false, notFound: boolean, message: string }>}
   */
  async function fetchYear(year, signal) {
    let message = ''
    let notFound = true
    for (const template of sources) {
      const url = template.replaceAll('{year}', String(year))
      try {
        const text = await download(url, signal)
        const parsed = parseHolidayYear(text, year)
        if (!parsed) {
          notFound = false
          message = '节假日数据解析失败'
          continue
        }
        return { ok: true, dates: parsed.dates }
      } catch (cause) {
        if (signal?.aborted === true) return { ok: false, notFound: false, message: '同步已取消' }
        if (Number(/** @type {any} */ (cause)?.status) !== 404) notFound = false
        message = describeFailure(cause)
      }
    }
    return { ok: false, notFound, message: message || '节假日数据同步失败' }
  }

  /**
   * Run one multi-year download. Never throws.
   * @param {AbortSignal|undefined} signal
   * @returns {Promise<object>} fresh status
   */
  async function synchronize(signal) {
    const wanted = requestedYears(options.years)
    /** @type {Record<number, string[]>} */
    const merged = { ...years }
    /** @type {string[]} */
    const failures = []
    let succeeded = 0
    let lastError = ''
    for (const year of wanted) {
      if (signal?.aborted === true) {
        lastError = '同步已取消'
        break
      }
      const result = await fetchYear(year, signal)
      if (result.ok) {
        merged[year] = result.dates
        succeeded += 1
      } else if (result.notFound) {
        // Not published yet (normal for the next year until the autumn).
      } else {
        failures.push(`${year}: ${result.message}`)
        lastError = result.message
      }
    }
    if (succeeded > 0) {
      years = capYears(merged)
      fetchedAt = new Date().toISOString()
      error = failures.length > 0 ? `部分年份同步失败：${failures.join('；')}` : null
      failureWarned = false
      bump()
      persist()
      return status()
    }
    if (failures.length > 0) {
      recordFailure(lastError !== '' ? lastError : '节假日数据同步失败')
      return status()
    }
    // Only 404s: keep the previous years, keep the previous error state. A
    // future year is simply not published yet, which is not a failure.
    return status()
  }

  /** @returns {HolidaySyncCurrent} */
  function current() {
    return {
      holidays: holidayUnion(),
      fetchedAt,
      years: coveredYears(),
      error,
      stale: stale(),
    }
  }

  /**
   * Bounded status for the settings card, the AI-audit summary, the feed and the
   * manual `pricing-sync` action. `source` says whether an online calendar is in
   * use (`remote`) or no holiday data is available (`bundled` = weekend-only).
   * @returns {{
   *   enabled: boolean, source: 'remote'|'bundled', fetchedAt: string|null,
   *   years: number[], error: string|null, stale: boolean,
   * }}
   */
  function status() {
    return {
      enabled: enabled(),
      source: coveredYears().length > 0 ? 'remote' : 'bundled',
      fetchedAt,
      years: coveredYears(),
      error,
      stale: stale(),
    }
  }

  /**
   * Refresh the calendar. Inside the TTL a non-forced call is a no-op; `force`
   * (the manual action) always downloads. Concurrent calls share one download.
   * Network/parse failures resolve with the previous years and an `error`; they
   * never reject, so an audit can price with the fallback and carry on.
   * @param {{ force?: boolean, signal?: AbortSignal }} [flags]
   * @returns {Promise<object>} fresh status
   */
  async function refresh(flags = {}) {
    if (!enabled()) return status()
    if (refreshing) return refreshing
    if (flags?.force !== true && !stale()) return status()
    refreshing = (async () => {
      try {
        return await synchronize(flags?.signal)
      } finally {
        refreshing = null
      }
    })()
    return refreshing
  }

  load()

  return { current, refresh, status, load }
}
