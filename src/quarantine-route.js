/**
 * Authenticated endpoint for the quarantine: every action the recovery UI needs.
 *
 *   POST /api/dsh-vigil/quarantine  { action: 'list' }
 *   POST /api/dsh-vigil/quarantine  { action: 'restore', id, force? }
 *   POST /api/dsh-vigil/quarantine  { action: 'purge', id, confirm: true }
 *   POST /api/dsh-vigil/quarantine  { action: 'expire' }
 *   POST /api/dsh-vigil/quarantine  { action: 'purge-all', confirm: true }
 *
 * `restore` is the recovery path for a blocked deletion: it must be reachable
 * from the page that just listed the entry, not only from the conversation.
 * `force` makes room by renaming an occupying original path and reports the new
 * name; `purge` / `purge-all` destroy the backup copy and require an explicit
 * `confirm: true`.
 *
 * Every answer carries a fresh entry list plus `quarantineView()`, so the page
 * updates its rows and size in one round trip. Restore failures are mapped to
 * HTTP status by `result.code`; `path-occupied` answers 409 so the page can
 * offer the explicit `force` re-run without parsing the message.
 *
 * @module dsh-vigil/quarantine-route
 */

import { quarantineEntriesView, quarantineView } from './quarantine-view.js'

/** Authenticated browser Fetch path for quarantine management. */
export const QUARANTINE_ROUTE_PATH = '/api/dsh-vigil/quarantine'

/** Actions that can change the store; `list` is read-only. */
const WRITE_ACTIONS = new Set(['restore', 'purge', 'expire', 'purge-all'])

/**
 * Map a store failure code onto an HTTP status. Unknown failures are 500: they
 * mean the action was understood but could not complete.
 * @param {string|undefined} code
 * @returns {number}
 */
function statusForCode(code) {
  if (code === 'path-occupied' || code === 'disabled') return 409
  if (code === 'not-found') return 404
  if (code === 'invalid-id') return 400
  return 500
}

/**
 * @param {{ getQuarantine: () => any }} deps
 * @returns {{ path: string, methods: Array<'POST'>, requestBody: 'buffered', fetch: (request: Request) => Promise<Response> }}
 */
export function createQuarantineRoute(deps) {
  const headers = {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  }
  const reply = (status, payload) => new Response(JSON.stringify(payload), { status, headers })
  /** Fresh rows + summary after an action, so the page needs one request. */
  const snapshot = quarantine => ({
    entries: quarantineEntriesView(quarantine),
    quarantine: quarantineView(quarantine),
  })
  return {
    path: QUARANTINE_ROUTE_PATH,
    methods: ['POST'],
    requestBody: 'buffered',
    fetch: async request => {
      let body
      try {
        body = await request.json()
      } catch {
        return reply(400, { ok: false, error: 'invalid-json' })
      }
      const quarantine = deps.getQuarantine?.()
      if (!quarantine) return reply(503, { ok: false, error: 'unavailable' })
      const action = typeof body?.action === 'string' ? body.action : ''
      if (!WRITE_ACTIONS.has(action) && action !== 'list') {
        return reply(400, { ok: false, error: 'invalid-action' })
      }
      try {
        if (action === 'list') {
          return reply(200, { ok: true, action, ...snapshot(quarantine) })
        }
        if (action === 'expire') {
          const result = typeof quarantine.expire === 'function' ? quarantine.expire() : { expired: [] }
          const expired = Array.isArray(result?.expired) ? result.expired.length : 0
          return reply(200, { ok: true, action, expired, ...snapshot(quarantine) })
        }
        if (action === 'restore') {
          const id = typeof body?.id === 'string' ? body.id : ''
          if (id === '') return reply(400, { ok: false, error: 'id-required' })
          const result = typeof quarantine.restore === 'function'
            ? quarantine.restore(id, { force: body?.force === true })
            : { ok: false, code: 'unsupported', error: '隔离区不支持恢复' }
          if (!result?.ok) {
            return reply(statusForCode(result?.code), {
              ok: false,
              action,
              code: result?.code ?? 'failed',
              error: result?.error ?? '恢复失败',
              ...snapshot(quarantine),
            })
          }
          return reply(200, {
            ok: true,
            action,
            restoredTo: result.restoredTo,
            ...(result.conflictPath ? { conflictPath: result.conflictPath } : {}),
            ...snapshot(quarantine),
          })
        }
        if (action === 'purge') {
          const id = typeof body?.id === 'string' ? body.id : ''
          if (id === '') return reply(400, { ok: false, error: 'id-required' })
          if (body?.confirm !== true) return reply(400, { ok: false, error: 'confirm-required' })
          const result = typeof quarantine.purge === 'function'
            ? quarantine.purge(id, { confirm: true })
            : { ok: false, code: 'unsupported', error: '隔离区不支持永久删除' }
          if (!result?.ok) {
            return reply(statusForCode(result?.code), {
              ok: false,
              action,
              code: result?.code ?? 'failed',
              error: result?.error ?? '永久删除失败',
              ...snapshot(quarantine),
            })
          }
          return reply(200, { ok: true, action, id, ...snapshot(quarantine) })
        }
        // purge-all: the surviving action after both confirmations above.
        if (body?.confirm !== true) return reply(400, { ok: false, error: 'confirm-required' })
        const entries = typeof quarantine.entries === 'function' ? quarantine.entries() : []
        let removed = 0
        let failed = 0
        for (const entry of Array.isArray(entries) ? entries : []) {
          try {
            const result = quarantine.purge(entry.id, { confirm: true })
            if (result?.ok) removed += 1
            else failed += 1
          } catch {
            // One unreadable entry must not stop the rest of the cleanup.
            failed += 1
          }
        }
        return reply(200, { ok: true, action, removed, failed, ...snapshot(quarantine) })
      } catch (error) {
        return reply(500, { ok: false, action, error: error instanceof Error ? error.message : String(error) })
      }
    },
  }
}
