/**
 * AI dynamic audit route.
 *
 *   POST /api/dsh-vigil/ai-audit  { action: 'status' }
 *   POST /api/dsh-vigil/ai-audit  { action: 'catalog' }
 *   POST /api/dsh-vigil/ai-audit  { action: 'estimate', dir }
 *   POST /api/dsh-vigil/ai-audit  { action: 'run', dir, reason?, staticSummary? }
 *
 * The route only schedules work; the paid model call happens in the service,
 * under its own timeout and concurrency guard.
 *
 * @module dsh-vigil/ai-audit-route
 */

import { AI_AUDIT_ROUTE_PATH } from './ai-audit.js'

/**
 * @param {{ getAiAudit: () => any }} deps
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
      const dir = typeof body?.dir === 'string' ? body.dir : ''
      if (dir === '') return json({ ok: false, action, error: 'dir-required' }, 400)
      if (action === 'estimate') {
        try {
          return json({ ok: true, action, estimate: service.estimate(dir) })
        } catch (error) {
          return json({ ok: false, action, error: error instanceof Error ? error.message : String(error) }, 400)
        }
      }
      if (action === 'run') {
        try {
          const result = await service.run({
            dir,
            reason: typeof body?.reason === 'string' ? body.reason : undefined,
            staticSummary: typeof body?.staticSummary === 'string' ? body.staticSummary : null,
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
