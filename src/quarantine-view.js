/**
 * Quarantine snapshots shared by the audit feed, the status tool, the manager
 * route and the client dialog: current size, retention, and entry projections.
 *
 * Entries are scrubbed down to what a page renders (id, kind, original path,
 * size, creation time). Payload hashes, deny reasons and session ids stay on the
 * Host, matching the audit feed's redaction rule.
 *
 * @module dsh-vigil/quarantine-view
 */

import { formatBytes } from './util.js'

/**
 * Project one manifest entry onto the browser-safe fields.
 * @param {any} entry
 * @returns {{ id: string|null, kind: string|null, mode: 'blocked'|'backup', originalPath: string|null, bytes: number, createdAt: string|null }}
 */
export function quarantineEntryView(entry) {
  return {
    id: typeof entry?.id === 'string' ? entry.id : null,
    kind: typeof entry?.kind === 'string' ? entry.kind : null,
    mode: entry?.mode === 'backup' ? 'backup' : 'blocked',
    originalPath: typeof entry?.originalPath === 'string' ? entry.originalPath : null,
    bytes: Number(entry?.bytes) || 0,
    createdAt: typeof entry?.createdAt === 'string' ? entry.createdAt : null,
  }
}

/**
 * Project every entry the store currently holds, oldest first (manifest order).
 * @param {any} quarantine quarantine facade
 * @returns {Array<ReturnType<typeof quarantineEntryView>>}
 */
export function quarantineEntriesView(quarantine) {
  const entries = typeof quarantine?.entries === 'function' ? quarantine.entries() : []
  return (Array.isArray(entries) ? entries : []).map(quarantineEntryView)
}

/**
 * @param {any} quarantine quarantine facade
 * @returns {{ count: number, bytes: number, ttlDays: number, maxEntries: number, dir: string, entries: Array<ReturnType<typeof quarantineEntryView>> }}
 */
export function quarantineView(quarantine) {
  try {
    const stats = quarantine?.stats?.() ?? {}
    return {
      count: Number(stats.count) || 0,
      bytes: Number(stats.bytes) || 0,
      ttlDays: Number(stats.ttlDays) || 7,
      maxEntries: Number(stats.maxEntries) || 0,
      dir: typeof stats.dir === 'string' ? stats.dir : '',
      // The feed only needs a recent sample; the manager route sends all rows.
      entries: quarantineEntriesView(quarantine).slice(-8),
    }
  } catch {
    return { count: 0, bytes: 0, ttlDays: 7, maxEntries: 0, dir: '', entries: [] }
  }
}

/**
 * @param {ReturnType<typeof quarantineView>} view
 * @returns {string}
 */
export function describeQuarantineView(view) {
  if (view.count === 0) return '隔离区：空'
  return `隔离区：${view.count} 项，${formatBytes(view.bytes)}，保留 ${view.ttlDays} 天`
}
