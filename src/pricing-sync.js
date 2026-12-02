/**
 * Online DeepSeek official price table.
 *
 * The docs site publishes the CNY per-1M-token table as a Markdown source
 * (`pricing.md`), which is machine-readable without HTML scraping. This module
 * downloads that file, parses the six price rows (cache-hit/cache-miss input and
 * output, each off-peak/peak, for the Flash and Pro series), caches the parsed
 * table on disk and reuses it inside a TTL. Every failure (network, HTTP status,
 * timeout, unparsable document, corrupt cache) is non-fatal: the caller keeps
 * using the built-in `OFFICIAL_PRICES` table from `./pricing.js`.
 *
 * Design constraints:
 *   - zero new dependencies; the global `fetch` (Node >= 20) is used;
 *   - one refresh at a time (single-flight), so a manual button, activation and
 *     a timer cannot race two downloads;
 *   - a failed refresh keeps the previous good snapshot and only records
 *     `error`, so a transient outage never degrades pricing to "unknown";
 *   - the cache is advisory data: malformed JSON, a future timestamp or
 *     out-of-range prices are ignored instead of trusted.
 *
 * @module dsh-vigil/pricing-sync
 */

import { atomicWriteJson, readJson } from './util.js'

/** Official docs Markdown sources; Chinese first, English as a fallback. */
export const PRICING_URLS = Object.freeze({
  zh: 'https://api-docs.deepseek.com/zh-cn/quick_start/pricing.md',
  en: 'https://api-docs.deepseek.com/quick_start/pricing.md',
})

/** Cache validity window when the caller does not configure one. */
const DEFAULT_INTERVAL_HOURS = 24
/** Network budget for one URL attempt. */
const FETCH_TIMEOUT_MS = 8000
/** A cache timestamp further in the future than this is treated as corrupt. */
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000
/** Price fields of one series, as stored in `OFFICIAL_PRICES`. */
const PRICE_KEYS = Object.freeze(['cachedInput', 'input', 'output'])
/** Upper sanity bound for a per-1M-token price in CNY. */
const MAX_PRICE = 1000
/** Off-peak is documented as roughly half of the peak price. */
const OFFPEAK_RATIO_MIN = 0.4
const OFFPEAK_RATIO_MAX = 0.6

/**
 * Parse one price cell ("0.02元", full-width digits, stray spaces) as a number.
 *
 * Only CNY spellings are accepted: the English docs page quotes USD, and mixing
 * those numbers into a CNY estimate would silently misprice every call. A USD
 * cell therefore makes the row unparsable, so the English source degrades to the
 * bundled CNY table instead of being trusted with the wrong currency.
 * @param {unknown} value
 * @returns {number|null}
 */
function parsePriceCell(value) {
  if (typeof value !== 'string') return null
  const text = value.normalize('NFKC').replace(/[元¥￥]/g, '').replace(/[\s,]/g, '')
  if (!/^[+-]?\d+(?:\.\d+)?$/.test(text)) return null
  const number = Number(text)
  return Number.isFinite(number) ? number : null
}

/**
 * Classify a table row by its label cell(s).
 *
 * Chinese is the primary source; the English labels are accepted as well so a
 * translated table (if it ever quotes CNY) still parses.
 * @param {string[]} cells
 * @returns {'cachedInput'|'input'|'output'|null}
 */
function rowKind(cells) {
  const label = cells.join(' ')
  // "缓存未命中" / "cache miss" must be checked before the "hit" variant.
  if (label.includes('缓存未命中') || /cache\s*miss/i.test(label)) return 'input'
  if (label.includes('缓存命中') || /cache\s*hit/i.test(label)) return 'cachedInput'
  if (label.includes('tokens输出') || label.includes('token 输出') || label.includes('输出')
    || /tokens?\s*output/i.test(label) || /\boutput\b/i.test(label)) return 'output'
  return null
}

/**
 * Locate the off-peak/peak cell of one price row and its index in the split.
 * @param {string[]} cells
 * @returns {{ index: number, period: 'offpeak'|'peak' }|null}
 */
function rowPeriod(cells) {
  for (let index = 0; index < cells.length; index += 1) {
    const cell = cells[index]
    if (cell.includes('空闲时段') || /off[-\s]?peak/i.test(cell)) return { index, period: 'offpeak' }
    if (cell.includes('高峰时段') || /\bpeak\b/i.test(cell)) return { index, period: 'peak' }
  }
  return null
}

/**
 * Normalize one `[off-peak, peak]` series table, or `null` when it is not a
 * sane price list. Shared by the Markdown parser and the disk-cache loader so a
 * corrupt cache and a corrupt document are rejected by the same rule.
 * @param {any} value
 * @returns {Readonly<Record<string, ReadonlyArray<number>>>|null}
 */
function normalizeSeries(value) {
  if (!value || typeof value !== 'object') return null
  /** @type {Record<string, ReadonlyArray<number>>} */
  const out = {}
  for (const key of PRICE_KEYS) {
    const pair = value[key]
    if (!Array.isArray(pair) || pair.length < 2) return null
    const offpeak = Number(pair[0])
    const peak = Number(pair[1])
    if (!Number.isFinite(offpeak) || !Number.isFinite(peak)) return null
    if (!(offpeak > 0 && offpeak < peak && peak <= MAX_PRICE)) return null
    const ratio = offpeak / peak
    if (!(ratio >= OFFPEAK_RATIO_MIN && ratio <= OFFPEAK_RATIO_MAX)) return null
    out[key] = Object.freeze([offpeak, peak])
  }
  return Object.freeze(out)
}

/**
 * Normalize a full `{ flash, pro }` price table.
 * Pro must never be cheaper than Flash: an inverted table is a parse error, not
 * a discount.
 * @param {any} value
 * @returns {Readonly<{ flash: Readonly<Record<string, ReadonlyArray<number>>>, pro: Readonly<Record<string, ReadonlyArray<number>>> }>|null}
 */
function normalizeTable(value) {
  if (!value || typeof value !== 'object') return null
  const flash = normalizeSeries(value.flash)
  const pro = normalizeSeries(value.pro)
  if (!flash || !pro) return null
  for (const key of PRICE_KEYS) {
    const flashPair = /** @type {ReadonlyArray<number>} */ (flash[key])
    const proPair = /** @type {ReadonlyArray<number>} */ (pro[key])
    if (proPair[0] < flashPair[0] || proPair[1] < flashPair[1]) return null
  }
  return Object.freeze({ flash, pro })
}

/**
 * Validate an optional `peakHours` list (`[[9, 12], [14, 18]]`).
 * @param {any} value
 * @returns {ReadonlyArray<ReadonlyArray<number>>|null}
 */
function normalizePeakHours(value) {
  if (!Array.isArray(value) || value.length === 0 || value.length > 8) return null
  const out = []
  for (const item of value) {
    if (!Array.isArray(item) || item.length < 2) return null
    const start = Number(item[0])
    const end = Number(item[1])
    if (!Number.isInteger(start) || !Number.isInteger(end)) return null
    if (start < 0 || end > 24 || start >= end) return null
    out.push(Object.freeze([start, end]))
  }
  return Object.freeze(out)
}

/**
 * Read the optional peak-hour windows out of the docs footnote.
 *
 * The footnote spells them as `9:00 - 12:00、14:00 - 18:00`. A missing or
 * malformed footnote is not an error for the price table: the consumer falls
 * back to its built-in windows. Returns `null` in that case.
 * @param {string} text
 * @returns {ReadonlyArray<ReadonlyArray<number>>|null}
 */
function parsePeakHours(text) {
  const pattern = /(\d{1,2}):(\d{2})\s*(?:-|–|—|~|～|至)\s*(\d{1,2}):(\d{2})/g
  /** @type {Array<[number, number]>} */
  const windows = []
  for (const match of text.matchAll(pattern)) {
    const startHour = Number(match[1])
    const startMinute = Number(match[2])
    const endHour = Number(match[3])
    const endMinute = Number(match[4])
    if (startMinute > 59 || endMinute > 59 || startHour > 23 || endHour > 24) return null
    if (!(startHour * 60 + startMinute < endHour * 60 + endMinute)) return null
    windows.push([startHour, endHour])
  }
  if (windows.length === 0) return null
  /** @type {Array<[number, number]>} */
  const unique = []
  const seen = new Set()
  for (const window of windows) {
    const key = `${window[0]}-${window[1]}`
    if (seen.has(key)) continue
    seen.add(key)
    unique.push(window)
  }
  return Object.freeze(unique.map(window => Object.freeze(window.slice())))
}

/**
 * Parse the official docs Markdown into the same price-table shape as
 * `OFFICIAL_PRICES`: `{ flash, pro, peakHours? }` where each series has
 * `cachedInput` / `input` / `output` as `[off-peak, peak]` CNY per 1M tokens.
 *
 * The table is only accepted when all six rows (three token kinds × two
 * off-peak/peak columns) for both series are present and sane. Anything else
 * returns `null` so the caller keeps the built-in table rather than billing
 * from a half-parsed document.
 * @param {string} text
 * @returns {{ flash: object, pro: object, peakHours?: ReadonlyArray<ReadonlyArray<number>> }|null}
 */
export function parsePricingMarkdown(text) {
  if (typeof text !== 'string') return null
  /** @type {Record<'cachedInput'|'input'|'output', { offpeak?: number[], peak?: number[] }>} */
  const rows = { cachedInput: {}, input: {}, output: {} }
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line.includes('|')) continue
    let cells = line.split('|').map(cell => cell.trim())
    // Table lines normally start and end with '|', which yields empty edge
    // cells after the split; drop only those, never an interior cell.
    if (cells.length > 0 && cells[0] === '') cells = cells.slice(1)
    if (cells.length > 0 && cells[cells.length - 1] === '') cells = cells.slice(0, -1)
    if (cells.length < 4) continue
    const periodInfo = rowPeriod(cells)
    if (!periodInfo) continue
    const kind = rowKind(cells)
    if (kind === null) continue
    const row = rows[kind]
    // The two model columns follow the period column; "价格(2)" and the label
    // are ignored because they never parse as a number.
    const prices = cells.slice(periodInfo.index + 1).map(parsePriceCell).filter(value => value !== null)
    if (prices.length < 2) continue
    row[periodInfo.period] = [prices[0], prices[1]]
  }
  /** @type {Record<string, number[]>} */
  const flash = {}
  /** @type {Record<string, number[]>} */
  const pro = {}
  for (const key of PRICE_KEYS) {
    const offpeak = rows[key].offpeak
    const peak = rows[key].peak
    if (!offpeak || !peak) return null
    flash[key] = [offpeak[0], peak[0]]
    pro[key] = [offpeak[1], peak[1]]
  }
  const table = normalizeTable({ flash, pro })
  if (!table) return null
  const peakHours = parsePeakHours(text)
  return peakHours ? { ...table, peakHours } : table
}

/**
 * Normalize the `urls` option into an ordered list of sources.
 * @param {unknown} value
 * @returns {string[]}
 */
function normalizeSources(value) {
  const fallback = [PRICING_URLS.zh, PRICING_URLS.en]
  const pick = list => list
    .filter(item => typeof item === 'string' && item.trim() !== '')
    .map(item => /** @type {string} */ (item).trim())
  if (Array.isArray(value)) {
    const list = pick(value)
    return list.length > 0 ? list : fallback
  }
  if (value && typeof value === 'object') {
    const list = pick([/** @type {any} */ (value).zh, /** @type {any} */ (value).en])
    return list.length > 0 ? list : fallback
  }
  return fallback
}

/**
 * @typedef {{
 *   snapshot: { flash: object, pro: object, peakHours?: ReadonlyArray<ReadonlyArray<number>> }|null,
 *   fetchedAt: string|null,
 *   url: string|null,
 *   error: string|null,
 *   stale: boolean,
 * }} PricingSyncCurrent
 */

/**
 * Create the online price-table synchronizer.
 *
 * `enabled` and `intervalHours` may be plain values or getters. The Host passes
 * getters so a Settings save changes the effective policy without recreating
 * the object (and without losing the in-memory good snapshot).
 *
 * @param {{
 *   file?: string,
 *   enabled?: boolean|(() => boolean),
 *   intervalHours?: number|(() => number),
 *   urls?: string[]|{ zh?: string, en?: string },
 *   logger?: { warn?: (message: string) => void },
 *   fetchImpl?: typeof fetch,
 * }} [options]
 * @returns {{
 *   current: () => PricingSyncCurrent,
 *   refresh: (flags?: { force?: boolean, signal?: AbortSignal }) => Promise<object>,
 *   status: () => object,
 * }}
 */
export function createPricingSync(options = {}) {
  const file = typeof options.file === 'string' ? options.file : ''
  const urls = normalizeSources(options.urls)
  const logger = options.logger
  const fetchImpl = typeof options.fetchImpl === 'function'
    ? options.fetchImpl
    : (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null)

  /** Last good table; `null` means "use the bundled table". */
  /** @type {ReturnType<typeof normalizeTable>|null} */
  let snapshot = null
  /** @type {string|null} */ let fetchedAt = null
  /** @type {string|null} */ let sourceUrl = null
  /** @type {string|null} */ let error = null
  /** Single-flight guard: concurrent refreshes share one download. */
  /** @type {Promise<any>|null} */ let refreshing = null
  /** One warning per failure episode instead of one per retry. */
  let failureWarned = false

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
   * Whether the cached snapshot is outside its TTL (or absent/unreadable).
   * @returns {boolean}
   */
  function stale() {
    if (!snapshot || fetchedAt === null) return true
    const parsedAt = Date.parse(fetchedAt)
    if (!Number.isFinite(parsedAt)) return true
    return Date.now() - parsedAt >= intervalHours() * 3600 * 1000
  }

  /**
   * Load and validate the on-disk cache. A corrupt cache is ignored, never
   * trusted: wrong schema, unparsable/future timestamps and out-of-range prices
   * all fall back to the built-in table.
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
    const table = normalizeTable(parsed.snapshot)
    if (!table) return
    const peakHours = normalizePeakHours(parsed.snapshot?.peakHours)
    snapshot = peakHours ? Object.freeze({ ...table, peakHours }) : table
    fetchedAt = parsed.fetchedAt
    sourceUrl = typeof parsed.url === 'string' && parsed.url !== '' ? parsed.url : null
    error = null
  }

  /** Persist the accepted snapshot through a temp file + rename. @returns {void} */
  function persist() {
    if (file === '') return
    try {
      atomicWriteJson(file, { schema: 1, fetchedAt, url: sourceUrl, snapshot })
    } catch {
      // The cache is an optimization; an in-memory snapshot still works.
    }
  }

  /**
   * Record one failed refresh without discarding the previous good snapshot.
   * @param {string} message
   * @returns {void}
   */
  function recordFailure(message) {
    error = message
    if (failureWarned) return
    failureWarned = true
    try {
      logger?.warn?.(`[dsh-vigil] 官方价目表在线同步失败，继续使用${snapshot ? '上次缓存' : '内置价目表'}：${message}`)
    } catch {
      // logging is best-effort
    }
  }

  /** @param {unknown} cause @returns {string} */
  function describeFailure(cause) {
    if (cause && typeof cause === 'object' && cause.name === 'AbortError') return '请求超时'
    return cause instanceof Error ? cause.message : String(cause)
  }

  /**
   * Try one URL and parse its Markdown. Returns the parsed table or throws.
   * The attempt is bounded by FETCH_TIMEOUT_MS and honours an external signal.
   * @param {string} url
   * @param {AbortSignal|undefined} externalSignal
   * @returns {Promise<ReturnType<typeof parsePricingMarkdown>>}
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
        headers: { accept: 'text/markdown, text/plain;q=0.9, */*;q=0.5' },
        redirect: 'follow',
      })
      if (!response || response.ok !== true) {
        throw new Error(`HTTP ${Number(response?.status) || '错误'}`)
      }
      const text = typeof response.text === 'function' ? await response.text() : ''
      const parsed = parsePricingMarkdown(text)
      if (!parsed) throw new Error('官方价目表 Markdown 解析失败')
      return parsed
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
   * Run one download (Chinese source first, then English). Never throws.
   * @param {AbortSignal|undefined} signal
   * @returns {Promise<object>} fresh status
   */
  async function synchronize(signal) {
    let lastError = ''
    for (const url of urls) {
      try {
        const parsed = await download(url, signal)
        snapshot = parsed
        fetchedAt = new Date().toISOString()
        sourceUrl = url
        error = null
        failureWarned = false
        persist()
        return status()
      } catch (cause) {
        if (signal?.aborted === true) {
          recordFailure('同步已取消')
          return status()
        }
        lastError = describeFailure(cause)
      }
    }
    recordFailure(lastError !== '' ? lastError : '官方价目表同步失败')
    return status()
  }

  /** @returns {PricingSyncCurrent} */
  function current() {
    return { snapshot, fetchedAt, url: sourceUrl, error, stale: stale() }
  }

  /**
   * Bounded status for the settings page, feed and pricing-sync action.
   * `source` says whether the in-memory table is the remote snapshot or the
   * bundled fallback currently in use by the audit.
   * @returns {{
   *   enabled: boolean, source: 'remote'|'bundled', fetchedAt: string|null,
   *   url: string|null, error: string|null, stale: boolean,
   *   intervalHours: number, file: string|null,
   * }}
   */
  function status() {
    return {
      enabled: enabled(),
      source: snapshot ? 'remote' : 'bundled',
      fetchedAt,
      url: sourceUrl,
      error,
      stale: stale(),
      intervalHours: intervalHours(),
      file: file === '' ? null : file,
    }
  }

  /**
   * Refresh the cache. Inside the TTL a non-forced call is a no-op; `force`
   * (the manual action) always downloads. Concurrent calls share one download.
   * Network/parse failures resolve with the previous state and an `error`;
   * they never reject, so an audit can price with the fallback and carry on.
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

  return { current, refresh, status }
}
