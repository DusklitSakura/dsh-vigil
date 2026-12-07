/**
 * Structured archive for installs the user rejected.
 *
 * A denied install never reaches the install watcher, so its static conclusion
 * would otherwise live only as a one-line audit event. Keep the scan summary in
 * `<stateDir>/install-rejections/<name>@<version>.json` so the decision can be
 * reviewed later (and the AI audit run in the confirmation dialog, if any,
 * remains next to it under `ai-audit/`).
 *
 * Best-effort: never throws and never changes the decision.
 *
 * @module dsh-vigil/install-archive
 */

import { readdirSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'

import { atomicWriteJson } from './util.js'

const MAX_TOP = 20
const MAX_TEXT_CHARS = 4000

/** @param {unknown} value */
function safeName(value) {
  const name = String(value ?? '').replace(/[^A-Za-z0-9._@-]+/g, '_').slice(0, 120)
  return name === '' ? 'unknown' : name
}

/**
 * Persist one rejected-install record.
 * @param {{
 *   stateDir?: string|null,
 *   name?: string|null,
 *   version?: string|null,
 *   target?: string|null,
 *   dir?: string|null,
 *   reason?: string|null,
 *   summary?: { blockers?: number, review?: number, notice?: number, ruleIds?: string[], top?: any[], total?: number, truncated?: boolean, text?: string, coverage?: any } | null,
 * }} input
 * @returns {string|null} the written path, or null when archiving is unavailable
 */
export function archiveRejectedInstall(input = {}) {
  const stateDir = typeof input.stateDir === 'string' ? input.stateDir : ''
  if (stateDir === '') return null
  try {
    const summary = input.summary && typeof input.summary === 'object' ? input.summary : null
    const record = {
      schema: 1,
      at: new Date().toISOString(),
      name: typeof input.name === 'string' ? input.name : null,
      version: typeof input.version === 'string' ? input.version : null,
      target: typeof input.target === 'string' ? input.target : null,
      dir: typeof input.dir === 'string' ? input.dir : null,
      reason: typeof input.reason === 'string' ? input.reason.slice(0, 2000) : null,
      static: summary
        ? {
          blockers: Number(summary.blockers) || 0,
          review: Number(summary.review) || 0,
          notice: Number(summary.notice) || 0,
          ruleIds: Array.isArray(summary.ruleIds) ? summary.ruleIds.slice(0, 30) : [],
          total: Number(summary.total) || 0,
          truncated: summary.truncated === true,
          text: typeof summary.text === 'string' ? summary.text.slice(0, MAX_TEXT_CHARS) : '',
          coverage: summary.coverage ?? null,
          top: Array.isArray(summary.top) ? summary.top.slice(0, MAX_TOP) : [],
        }
        : null,
    }
    const file = join(stateDir, 'install-rejections', `${safeName(record.name ?? record.target)}@${safeName(record.version ?? 'unknown')}.json`)
    atomicWriteJson(file, record)
    // Rejected upgrades of the same plugin should not pile up: keep the newest.
    try {
      const dir = join(stateDir, 'install-rejections')
      const prefix = `${safeName(record.name ?? record.target)}@`
      const keep = `${prefix}${safeName(record.version ?? 'unknown')}.json`
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (!entry.isFile() || entry.name === keep) continue
        if (!entry.name.startsWith(prefix) || !entry.name.endsWith('.json')) continue
        try {
          unlinkSync(join(dir, entry.name))
        } catch {
          // a locked file only leaves one stale entry behind
        }
      }
    } catch {
      // cleanup only
    }
    return file
  } catch {
    return null
  }
}
