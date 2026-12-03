/**
 * Conversation-facing audit feed.
 *
 * The Chat audit drawer reads the Host's hash-chained log through the Harness
 * browser-native Fetch channel:
 *
 *   GET /api/dsh-vigil/audit?limit=40
 *
 * `ctx.connection.fetch.register()` routes are mounted inside the authenticated
 * `/api` channel, so the browser's same-origin `fetch` carries the normal signed
 * credential and the carrier rejects unauthenticated peers before this handler
 * runs. The route is therefore read-only and does not implement its own trust
 * fence; it must never be mounted on the raw Web server instead.
 *
 * The payload contains only the already-scrubbed audit summary (tool name,
 * decision, reason, rule ids, Sage attribution). Raw tool arguments never leave
 * the Host through this route.
 *
 * @module dsh-vigil/audit-feed
 */

import { DEFAULT_APPROVAL_TIMEOUT_MS, nowIso, sha256 } from './util.js'
import { quarantineView } from './quarantine-view.js'
import { probeAlertWindow } from './alert-route.js'

/** Authenticated browser fetch path for the audit drawer. */
export const AUDIT_FEED_PATH = '/api/dsh-vigil/audit'

/** `installed()` walks every profile; cache it until the watcher checks again. */
const installedCache = new WeakMap()
/** Stable `generatedAt` while the feed content is unchanged (enables 204s). */
const feedCache = new WeakMap()
/** Keep the expanded AI findings bounded, matching the persisted result. */
const MAX_AI_DETAIL_FINDINGS = 40

/**
 * Bounded finding list for the expandable AI explanation.
 * @param {unknown} findings
 * @returns {Array<object>}
 */
function aiDetailFindings(findings) {
  if (!Array.isArray(findings)) return []
  return findings.slice(0, MAX_AI_DETAIL_FINDINGS).map(finding => ({
    severity: typeof finding?.severity === 'string' ? finding.severity : 'notice',
    title: typeof finding?.title === 'string' ? finding.title : '',
    file: typeof finding?.file === 'string' ? finding.file : '',
    line: Number.isInteger(finding?.line) ? finding.line : null,
    why: typeof finding?.why === 'string' ? finding.why : '',
    evidence: typeof finding?.evidence === 'string' ? finding.evidence : '',
  }))
}

/**
 * Bounded price detail for the feed: enough for the UI to label
 * official/custom and peak/off-peak without re-implementing the rule.
 * `snapshot` says whether the number came from the online-synced table
 * (`remote`) or the bundled fallback (`bundled`), plus its provenance.
 * @param {unknown} prices
 * @returns {{ source: 'official'|'custom', peak: boolean, currency: string, input: number, output: number, hit: number|null, note: string|null, snapshot: { source: 'remote'|'bundled', fetchedAt: string|null, url: string|null }|null }|null}
 */
function aiPrices(prices) {
  if (!prices || typeof prices !== 'object') return null
  const number = value => (Number.isFinite(Number(value)) ? Number(value) : 0)
  const snapshot = prices.snapshot && typeof prices.snapshot === 'object'
    ? {
      source: prices.snapshot.source === 'remote' ? 'remote' : 'bundled',
      fetchedAt: typeof prices.snapshot.fetchedAt === 'string' ? prices.snapshot.fetchedAt : null,
      url: typeof prices.snapshot.url === 'string' ? prices.snapshot.url : null,
    }
    : null
  return {
    source: prices.source === 'custom' ? 'custom' : 'official',
    peak: prices.peak === true,
    currency: typeof prices.currency === 'string' && prices.currency !== '' ? prices.currency : 'CNY',
    input: number(prices.input),
    output: number(prices.output),
    hit: prices.hit === null || prices.hit === undefined ? null : number(prices.hit),
    note: typeof prices.note === 'string' && prices.note !== '' ? prices.note : null,
    snapshot,
  }
}

/**
 * Merge one install audit row with its AI result.
 *
 * `findings` stays the legacy *count* the page already renders; `detail` adds
 * the full explanation (bounded to 40 findings) for the expandable drawer. The
 * source is either the live `aiAudit.summary().recent` record or the complete
 * AI answer a cache-hit audit entry carries.
 * @param {any} entry install audit row
 * @param {any} aiRecord lightweight AI history record (may be undefined)
 * @returns {object|null}
 */
function aiView(entry, aiRecord) {
  const cachedAi = entry?.ai && typeof entry.ai === 'object' ? entry.ai : null
  if (!aiRecord && !cachedAi) return null
  const source = aiRecord ?? cachedAi
  const detailSource = aiRecord?.detail && typeof aiRecord.detail === 'object' ? aiRecord.detail : cachedAi
  const detail = detailSource
    ? {
      risk: typeof detailSource.risk === 'string' ? detailSource.risk : 'low',
      summary: typeof detailSource.summary === 'string' ? detailSource.summary : '',
      findings: aiDetailFindings(detailSource.findings),
      limitations: typeof detailSource.limitations === 'string' ? detailSource.limitations : '',
    }
    : null
  return {
    risk: typeof source.risk === 'string' ? source.risk : 'low',
    summary: typeof source.summary === 'string' ? source.summary : '',
    // Legacy contract: a count, not the array (the page renders "N 条").
    findings: Array.isArray(source.findings) ? source.findings.length : Number(source.findings) || 0,
    cost: Number.isFinite(source.cost) ? source.cost : null,
    tokens: source.tokens && typeof source.tokens === 'object' ? source.tokens : null,
    /** Official/custom price detail with the peak flag at billing time. */
    prices: aiPrices(source.prices),
    model: typeof source.model === 'string'
      ? source.model
      : source.model && typeof source.model === 'object'
        ? { provider: source.model.provider ?? null, model: source.model.model ?? null, effort: source.model.effort ?? null }
        : null,
    at: typeof source.at === 'string' ? source.at : null,
    detail,
    fingerprint: source.fingerprint ?? entry.fingerprint ?? null,
  }
}

/**
 * @param {any} watcher
 * @returns {Array<object>}
 */
function installedFor(watcher) {
  if (!watcher || typeof watcher.installed !== 'function') return []
  const key = `${watcher.lastCheckAt ?? ''}\u0000${watcher.lastError ?? ''}`
  const cached = installedCache.get(watcher)
  if (cached && cached.key === key) return cached.value
  const value = watcher.installed()
  const list = Array.isArray(value) ? value : []
  installedCache.set(watcher, { key, value: list })
  return list
}

/**
 * Project the current runtime's audit entries into the feed payload.
 * @param {any} runtime current runtime generation
 * @param {{ isDisabled?: () => boolean }} deps
 * @param {{ limit?: number }} [options]
 * @returns {object}
 */
export function buildAuditFeed(runtime, deps, options = {}) {
  // The client projects this feed to one session. A window that is too small
  // lets other sessions (or a busy subagent tree) push the current session's
  // own blocks out, which read as "本会话还没有拦截记录". Keep a much wider
  // window and let the per-session projection do the trimming.
  const limit = Math.max(1, Math.min(Number(options.limit ?? 300) || 300, 500))
  const windowSize = Math.max(limit * 2, 600)
  const rawRecords = typeof runtime?.audit?.read === 'function'
    ? runtime.audit.read({ limit: windowSize })
    : []
  const records = Array.isArray(rawRecords) ? rawRecords : []
  /** @type {Array<{ ts: string, tool: string|null, decision: string, wouldBe: string|null, ruleIds: string[], reason: string, sage: object|null, session: string|null }>} */
  const decisions = []
  for (const record of records) {
    if (record?.kind !== 'decision') continue
    if (record.event !== 'pre-execute' && record.event !== 'pre-execute-error') continue
    decisions.push({
      ts: typeof record.ts === 'string' ? record.ts : '',
      tool: typeof record.tool === 'string' ? record.tool : null,
      decision: typeof record.decision === 'string' ? record.decision : 'none',
      wouldBe: typeof record.wouldBe === 'string' ? record.wouldBe : null,
      ruleIds: Array.isArray(record.ruleIds) ? record.ruleIds.filter(item => typeof item === 'string') : [],
      reason: typeof record.reason === 'string' ? record.reason : '',
      sage: record.sage && typeof record.sage === 'object'
        ? {
            threatId: typeof record.sage.threatId === 'string' ? record.sage.threatId : null,
            category: typeof record.sage.category === 'string' ? record.sage.category : null,
            severity: typeof record.sage.severity === 'string' ? record.sage.severity : null,
            attribution: typeof record.sage.attribution === 'string' ? record.sage.attribution : 'Sage (@gendigital/sage-core, Apache-2.0)',
          }
        : null,
      session: typeof record.session === 'string' ? record.session : null,
      approval: record.approval && typeof record.approval === 'object'
        ? {
            action: typeof record.approval.action === 'string' ? record.approval.action : null,
            scope: typeof record.approval.scope === 'string' ? record.approval.scope : null,
            remembered: record.approval.remembered === true,
          }
        : null,
    })
  }
  const recent = decisions.slice(-limit)
  const counts = { allow: 0, ask: 0, deny: 0 }
  for (const decision of recent) {
    if (decision.decision === 'allow') counts.allow += 1
    else if (decision.decision === 'ask') counts.ask += 1
    else if (decision.decision === 'deny') counts.deny += 1
  }
  const sage = runtime?.sage?.status ?? {}
  /** One snapshot reused by the feed field and by the install-audit merge. */
  const aiSummary = (() => {
    try {
      return typeof runtime?.aiAudit?.summary === 'function' ? runtime.aiAudit.summary() : null
    } catch {
      return null
    }
  })()
  const feed = {
    schema: 1,
    generatedAt: nowIso(),
    mode: runtime?.config?.mode ?? 'enforce',
    /** Installed plugin version, read from the manifest; never fetched remotely. */
    version: typeof options.version === 'string' ? options.version : null,
    /** Host locale hint for reasons that are still generated in Chinese. */
    locale: typeof runtime?.config?.locale === 'string' ? runtime.config.locale : 'auto',
    killSwitch: deps?.isDisabled?.() === true,
    /** Whether the install OOBE was completed/skipped; the modal hides it then. */
    oobeDone: String(runtime?.config?.oobe?.completedAt ?? '') !== '',
    killSwitchPath: typeof runtime?.config?.killSwitch?.path === 'string' ? runtime.config.killSwitch.path : '',
    killSwitchEnvVar: typeof runtime?.config?.killSwitch?.envVar === 'string' && runtime.config.killSwitch.envVar !== ''
      ? runtime.config.killSwitch.envVar
      : 'DSH_VIGIL_DISABLED',
    notify: {
      enabled: runtime?.config?.notify?.enabled !== false,
      includeAsk: runtime?.config?.notify?.includeAsk !== false,
    },
    approval: {
      /** The page can answer `ask` decisions itself instead of waiting on the host dialog. */
      enabled: runtime?.config?.notify?.inlineApproval !== false,
      timeoutMs: Number(runtime?.config?.notify?.approvalTimeoutMs) || DEFAULT_APPROVAL_TIMEOUT_MS,
      /** Per-session remembered allow state (blanket + per-finding). */
      sessions: (() => {
        try {
          return Array.isArray(options.approval?.sessions?.()) ? options.approval.sessions() : []
        } catch {
          return []
        }
      })(),
    },
    /** Calls currently parked waiting for the page's 允许 / 拒绝 answer. */
    pending: (() => {
      try {
        return Array.isArray(options.approval?.list?.()) ? options.approval.list() : []
      } catch {
        return []
      }
    })(),
    decisions: recent,
    counts,
    /** Read-only status lines for the Settings page card. */
    integrity: {
      describe: typeof runtime?.integrity?.describe === 'function' ? runtime.integrity.describe() : '',
      baseline: runtime?.integrity?.state?.baseline?.state ?? null,
    },
    rules: {
      sources: Array.isArray(runtime?.rulePack?.sources) ? runtime.rulePack.sources.length : 0,
      warnings: Array.isArray(runtime?.rulePack?.warnings) ? runtime.rulePack.warnings : [],
    },
    /** UI language reported by the web client (used for Host-driven prompts). */
    uiLocale: typeof runtime?.config?.uiLocale === 'string' ? runtime.config.uiLocale : 'auto',
    sage: {
      state: typeof sage.state === 'string' ? sage.state : 'unknown',
      version: typeof sage.version === 'string' ? sage.version : null,
      rules: Number(sage.rules) || 0,
      describe: typeof runtime?.sage?.describe === 'function' ? runtime.sage.describe() : '',
    },
    /**
     * Full AI-audit summary, including the online price-table state
     * (`aiAudit.pricingSync`) and the online holiday-calendar state
     * (`aiAudit.holidaySync`), so the page can label remote vs bundled pricing
     * without a second request. Both are advisory; a sync failure never blocks
     * an audit.
     */
    aiAudit: aiSummary,
    /** Runtime system-prompt audit (see `sentinel/prompt-audit.js`). */
    systemPrompt: (() => {
      try {
        return typeof runtime?.systemPromptAudit?.status === 'function' ? runtime.systemPromptAudit.status() : null
      } catch {
        return null
      }
    })(),
    quarantine: quarantineView(runtime?.quarantine),
    installAudits: (() => {
      try {
        const list = options.installWatcher?.list?.()
        const entries = Array.isArray(list) ? list : []
        const recent = Array.isArray(aiSummary?.recent) ? aiSummary.recent : []
        return entries.map(entry => {
          const aiRecord = recent.find(item => item?.plugin?.name === entry?.name
            && String(item?.plugin?.version ?? '') === String(entry?.version ?? ''))
          const ai = aiView(entry, aiRecord)
          return {
            ...entry,
            /** Content fingerprint of the audited directory (null when unavailable). */
            fingerprint: entry?.fingerprint ?? null,
            /** True when the static verdict came from the tamper-evident cache. */
            cacheHit: entry?.cacheHit === true,
            ...(ai ? { ai } : {}),
          }
        })
      } catch {
        return []
      }
    })(),
    installScan: (() => {
      try {
        const watcher = options.installWatcher
        return {
          lastCheckAt: typeof watcher?.lastCheckAt === 'string' ? watcher.lastCheckAt : null,
          lastError: typeof watcher?.lastError === 'string' ? watcher.lastError : null,
          description: typeof watcher?.describe === 'function' ? watcher.describe() : '安装审计：未启用',
          state: watcher?.state && typeof watcher.state === 'object' ? watcher.state : null,
          installed: installedFor(watcher),
        }
      } catch {
        return { lastCheckAt: null, lastError: null, description: '安装审计：不可用' }
      }
    })(),
    audit: {
      count: Number(runtime?.audit?.stats?.()?.total) || 0,
      dir: typeof runtime?.audit?.dir === 'string' ? runtime.audit.dir : '',
    },
    alert: (() => {
      const alert = runtime?.config?.notify?.alert
      if (!alert || typeof alert !== 'object') {
        return { enabled: false, sound: false, windowsNotification: false, raiseWindow: false }
      }
      return {
        enabled: alert.enabled !== false,
        sound: alert.sound !== false,
        windowsNotification: alert.windowsNotification !== false,
        raiseWindow: alert.raiseWindow !== false,
      }
    })(),
    alertWindow: probeAlertWindow(),
  }
  // Keep `generatedAt` stable while the observable content is unchanged: the
  // route hashes the body and can answer 204 instead of resending it on every
  // 2.5s poll. Only a real change refreshes the timestamp.
  const signature = JSON.stringify({ ...feed, generatedAt: null })
  const cached = feedCache.get(runtime)
  if (cached && cached.signature === signature) {
    feed.generatedAt = cached.generatedAt
  } else {
    feed.generatedAt = nowIso()
    feedCache.set(runtime, { signature, generatedAt: feed.generatedAt })
  }
  return feed
}

/**
 * Build one `connection.fetch` route definition for the drawer.
 * @param {{ getRuntime: () => any, isDisabled?: () => boolean, limit?: number, approval?: { list?: () => any[] }, installWatcher?: { list?: () => any[], lastCheckAt?: string|null, lastError?: string|null, describe?: () => string }, version?: string|null }} deps
 * @returns {{ path: string, methods: Array<'GET'|'HEAD'>, requestBody: 'buffered', fetch: (request: Request) => Promise<Response> }}
 */
export function createAuditFeedRoute(deps) {
  return {
    path: AUDIT_FEED_PATH,
    methods: ['GET', 'HEAD'],
    requestBody: 'buffered',
    fetch: async request => {
      let limit = deps.limit
      try {
        const requested = Number(new URL(request.url).searchParams.get('limit'))
        if (Number.isInteger(requested) && requested > 0) limit = requested
      } catch {
        // malformed URL keeps the route default
      }
      let payload
      try {
        payload = {
          ok: true,
          ...buildAuditFeed(deps.getRuntime(), { isDisabled: deps.isDisabled }, {
            limit,
            approval: deps.approval,
            installWatcher: deps.installWatcher,
            version: deps.version,
          }),
        }
      } catch (error) {
        payload = { ok: false, error: error instanceof Error ? error.message : String(error) }
      }
      const body = `${JSON.stringify(payload)}\n`
      const hash = sha256(body)
      const etag = `"${hash}"`
      const headers = {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        etag,
        'x-dsh-vigil-feed-hash': hash,
      }
      const method = String(request?.method ?? 'GET').toUpperCase()
      if (method === 'HEAD') return new Response(null, { status: 200, headers })
      const known = request.headers?.get?.('x-dsh-vigil-feed-hash') ?? request.headers?.get?.('if-none-match')
      // Unchanged feed: answer 204 and let the page keep its current state
      // instead of re-downloading and re-rendering the same 100+ KB payload.
      if (typeof known === 'string' && (known === hash || known === etag)) {
        return new Response(null, { status: 204, headers })
      }
      return new Response(body, { status: 200, headers })
    },
  }
}
