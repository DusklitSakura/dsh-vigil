/**
 * AI dynamic audit route.
 *
 *   POST /api/dsh-vigil/ai-audit  { action: 'status' }
 *   POST /api/dsh-vigil/ai-audit  { action: 'catalog' }
 *   POST /api/dsh-vigil/ai-audit  { action: 'pricing-sync' }
 *   POST /api/dsh-vigil/ai-audit  { action: 'estimate', dir, locale?, staticCoverage? }
 *   POST /api/dsh-vigil/ai-audit  { action: 'run', dir, reason?, staticSummary?, staticCoverage?, locale? }
 *   POST /api/dsh-vigil/ai-audit  { action: 'result', name, version }
 *
 * The route only schedules work; the paid model call happens in the service,
 * under its own timeout and concurrency guard. `locale` follows the page's UI
 * language ('zh'|'en'); `staticCoverage` is the optional structured coverage
 * object from a static install scan (filesScanned/oversized/skipped/…) so the AI
 * prompt can say exactly which files it did and did not see. `result` returns
 * the full on-disk result for a detail view when the bounded `ai.detail` in the
 * feed is not enough. `pricing-sync` forces one online refresh of the official
 * price table and of the PRC holiday calendar (no `dir` needed); a network
 * failure is reported in `pricing.error` / `holidays.error` with `ok: true`,
 * because both features fall back to their built-in tables rather than failing.
 *
 * @module dsh-vigil/ai-audit-route
 */

import { AI_AUDIT_ROUTE_PATH } from './ai-audit.js'

/**
 * @param {{
 *   getAiAudit: () => any,
 *   refreshPricingSync?: () => Promise<any>,
 *   refreshHolidaySync?: () => Promise<any>,
 * }} deps
 * @returns {{ path: string, methods: string[], requestBody: 'buffered', fetch: (request: Request) => Promise<Response> }}
 */
export function createAiAuditRoute(deps) {
  const json = (payload, status = 200) => new Response(`${JSON.stringify(payload)}\n`, {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
    },
  })

  return {
    path: AI_AUDIT_ROUTE_PATH,
    methods: ['POST'],
    requestBody: 'buffered',
    fetch: async request => {
      let body = null
      try {
        body = typeof request?.json === 'function' ? await request.json().catch(() => null) : null
      } catch {
        body = null
      }
      const service = deps.getAiAudit?.()
      if (!service) return json({ ok: false, error: 'unavailable' }, 503)
      const action = typeof body?.action === 'string' ? body.action : 'status'
      if (action === 'status') {
        return json({ ok: true, action, summary: service.summary() })
      }
      if (action === 'catalog') {
        try {
          return json({ ok: true, action, ...(await service.catalog()) })
        } catch (error) {
          return json({ ok: false, action, error: error instanceof Error ? error.message : String(error) }, 501)
        }
      }
      if (action === 'result') {
        const name = typeof body?.name === 'string' ? body.name.trim() : ''
        const version = typeof body?.version === 'string' ? body.version.trim() : ''
        if (name === '' || version === '') return json({ ok: false, action, error: 'name-version-required' }, 400)
        try {
          return json({ ok: true, action, result: service.readResult(name, version) })
        } catch (error) {
          return json({ ok: false, action, error: error instanceof Error ? error.message : String(error) }, 500)
        }
      }
      if (action === 'pricing-sync') {
        // Manual refresh of both advisory online sources. No `dir` is required.
        // A network/parse failure resolves to `ok: true` with the corresponding
        // `error`, because the built-in price table / holiday table is still a
        // valid fallback (the feature is degraded, not broken).
        /**
         * @param {unknown} refresher
         * @param {string} unavailable
         * @returns {Promise<object>}
         */
        const runRefresh = async (refresher, unavailable) => {
          if (typeof refresher !== 'function') return { source: 'bundled', error: unavailable }
          try {
            const value = await refresher()
            return value && typeof value === 'object' ? value : { source: 'bundled', error: unavailable }
          } catch (error) {
            return { source: 'bundled', error: error instanceof Error ? error.message : String(error) }
          }
        }
        const [pricing, holidays] = await Promise.all([
          runRefresh(deps.refreshPricingSync, 'pricing-sync-unavailable'),
          runRefresh(deps.refreshHolidaySync, 'holiday-sync-unavailable'),
        ])
        return json({ ok: true, action, pricing, holidays })
      }
      const dir = typeof body?.dir === 'string' ? body.dir : ''
      if (dir === '') return json({ ok: false, action, error: 'dir-required' }, 400)
      // The page sends its current UI language; only exact supported tags are
      // forwarded, everything else keeps the configured default.
      const locale = body?.locale === 'en' ? 'en' : body?.locale === 'zh' ? 'zh' : undefined
      /** Optional structured static-scan coverage (see summarizeInstallScan). */
      const staticCoverage = body?.staticCoverage && typeof body.staticCoverage === 'object' && !Array.isArray(body.staticCoverage)
        ? body.staticCoverage
        : null
      if (action === 'auto-run') {
        // Used by the install confirmation dialog: follow the same always /
        // off-peak / never decision as the automatic post-install audit.
        try {
          if (typeof service.enabled === 'function' && !service.enabled()) {
            return json({ ok: true, action, skipped: 'disabled' })
          }
          const decision = typeof service.shouldAutoRun === 'function' ? service.shouldAutoRun() : { run: true }
          if (!decision?.run) return json({ ok: true, action, skipped: 'offpeak', reason: decision?.reason ?? null })
          const result = await service.run({
            dir,
            locale,
            reason: 'install-approval',
            staticSummary: typeof body?.staticSummary === 'string' ? body.staticSummary : null,
            staticCoverage,
          })
          return json({ ok: true, action, result })
        } catch (error) {
          return json({ ok: false, action, error: error instanceof Error ? error.message : String(error) }, 502)
        }
      }
      if (action === 'estimate') {
        try {
          return json({ ok: true, action, estimate: await service.estimate(dir, undefined, locale, staticCoverage) })
        } catch (error) {
          return json({ ok: false, action, error: error instanceof Error ? error.message : String(error) }, 400)
        }
      }
      if (action === 'run') {
        try {
          const result = await service.run({
            dir,
            locale,
            reason: typeof body?.reason === 'string' ? body.reason : undefined,
            staticSummary: typeof body?.staticSummary === 'string' ? body.staticSummary : null,
            staticCoverage,
          })
          return json({ ok: true, action, result })
        } catch (error) {
          return json({ ok: false, action, error: error instanceof Error ? error.message : String(error) }, 502)
        }
      }
      return json({ ok: false, error: 'invalid-action' }, 400)
    },
  }
}
