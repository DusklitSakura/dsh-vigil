/**
 * Tamper-evident cache for install audit results.
 *
 * A cache hit skips the static scanner, so the cache must not be forgeable by
 * anything that can write to the state directory: every entry is signed with
 * HMAC-SHA256 over the whole payload (static findings *and* AI explanation) and
 * verified with `timingSafeEqual` before use. Editing either the payload or the
 * signature turns the entry into a miss, and the watcher scans normally.
 *
 * Layout:
 *   `<dir>/.secret`                         32 random bytes, hex, mode 0600
 *   `<dir>/<profile>/<name>@<version>.json`  `{ payload, sig }`
 *
 * Every operation degrades instead of throwing: a missing/unreadable key or a
 * malformed entry disables that one read/write and the caller falls back to a
 * real scan.
 *
 * @module dsh-vigil/audit-cache
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { atomicWriteJson } from './util.js'

/** Cache payload schema version; bump when the shape changes. */
export const AUDIT_CACHE_SCHEMA = 1

/** Length of the random HMAC key. */
const SECRET_BYTES = 32
const SECRET_PATTERN = /^[0-9a-f]{64}$/

/** @param {unknown} value */
function safeName(value) {
  return String(value ?? '').replace(/[^\w.@-]+/g, '_').slice(0, 120) || 'plugin'
}

/** @param {unknown} value */
function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Whether a payload has the minimum shape the cache contract requires.
 * @param {unknown} payload
 * @returns {boolean}
 */
export function isValidAuditCachePayload(payload) {
  if (!isPlainObject(payload)) return false
  if (payload.schema !== AUDIT_CACHE_SCHEMA) return false
  if (!isPlainObject(payload.fingerprint) || typeof payload.fingerprint.hash !== 'string' || payload.fingerprint.hash === '') return false
  if (!isPlainObject(payload.plugin) || typeof payload.plugin.name !== 'string' || typeof payload.plugin.version !== 'string') return false
  return true
}

/**
 * Create the audit cache facade.
 * @param {{ dir?: string, secretFile?: string, logger?: { warn?: (message: string) => void } }} [options]
 * @returns {{
 *   read: (profile: string, name: string, version: string) => object|null,
 *   write: (profile: string, name: string, version: string, payload: object) => boolean,
 *   remove: (profile: string, name: string, version: string) => boolean,
 *   enabled: boolean,
 * }}
 */
export function createAuditCache(options = {}) {
  const dir = typeof options.dir === 'string' ? options.dir : ''
  const secretFile = typeof options.secretFile === 'string' ? options.secretFile : ''
  const logger = options.logger
  const usable = dir !== '' && secretFile !== ''
  /** @type {string|null} */
  let secret = null
  /** Sticky failure: retrying a broken key on every scan would just spam the log. */
  let failed = false
  /** Verification failures are reported once; a stale cache file is normal after an upgrade. */
  let warnedVerify = false
  let warnedKey = false

  function warnKey(error) {
    if (warnedKey) return
    warnedKey = true
    try {
      logger?.warn?.(`[dsh-vigil] 审计缓存密钥不可用，缓存已停用：${error instanceof Error ? error.message : String(error)}`)
    } catch {
      // a logger failure must not disable the fallback scan
    }
  }

  function warnVerify() {
    if (warnedVerify) return
    warnedVerify = true
    try {
      logger?.warn?.('[dsh-vigil] 审计缓存签名校验失败，已忽略该条目')
    } catch {
      // ignore
    }
  }

  /** @param {string} target */
  function ensureDir(target) {
    try {
      mkdirSync(target, { recursive: true, mode: 0o700 })
      return true
    } catch {
      return false
    }
  }

  /** Load or create the HMAC key; returns null when the cache is unusable. */
  function loadSecret() {
    if (secret !== null) return secret
    if (!usable || failed) return null
    try {
      if (existsSync(secretFile)) {
        const existing = readFileSync(secretFile, 'utf8').trim()
        if (SECRET_PATTERN.test(existing)) {
          secret = existing
          return secret
        }
      }
      if (!ensureDir(dirname(secretFile))) throw new Error('无法创建缓存目录')
      const created = randomBytes(SECRET_BYTES).toString('hex')
      // Write the key through a sibling temp file so a crash never leaves a
      // truncated key behind; mode 0600 keeps it out of other users' reach.
      const tmp = `${secretFile}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
      writeFileSync(tmp, created, { mode: 0o600 })
      try {
        chmodSync(tmp, 0o600)
      } catch {
        // best effort: Windows ignores POSIX modes
      }
      renameSync(tmp, secretFile)
      try {
        chmodSync(secretFile, 0o600)
      } catch {
        // best effort
      }
      secret = created
      return secret
    } catch (error) {
      failed = true
      warnKey(error)
      return null
    }
  }

  /** @param {unknown} payload */
  function sign(payload) {
    const key = loadSecret()
    if (key === null) return null
    return createHmac('sha256', key).update(JSON.stringify(payload)).digest('hex')
  }

  /**
   * @param {unknown} payload
   * @param {string} signature
   * @returns {boolean}
   */
  function verify(payload, signature) {
    if (!SECRET_PATTERN.test(signature)) return false
    const expected = sign(payload)
    if (expected === null) return false
    const actualBuffer = Buffer.from(signature, 'hex')
    const expectedBuffer = Buffer.from(expected, 'hex')
    return actualBuffer.length === expectedBuffer.length && timingSafeEqual(actualBuffer, expectedBuffer)
  }

  /** @param {string} profile @param {string} name @param {string} version */
  function cachePath(profile, name, version) {
    if (!usable) return null
    return join(dir, safeName(profile), `${safeName(name)}@${safeName(version)}.json`)
  }

  /** @type {any} */
  const service = {
    get enabled() {
      if (!usable || failed) return false
      return loadSecret() !== null
    },

    /**
     * Read and verify one cached payload.
     * @param {string} profile
     * @param {string} name
     * @param {string} version
     * @returns {object|null} the payload when the signature and shape are valid
     */
    read(profile, name, version) {
      try {
        if (!service.enabled) return null
        const file = cachePath(profile, name, version)
        if (!file || !existsSync(file)) return null
        const document = JSON.parse(readFileSync(file, 'utf8'))
        const payload = document?.payload
        const signature = document?.sig
        if (!isValidAuditCachePayload(payload) || typeof signature !== 'string') {
          warnVerify()
          return null
        }
        if (!verify(payload, signature)) {
          warnVerify()
          return null
        }
        return payload
      } catch {
        return null
      }
    },

    /**
     * Sign and persist one payload atomically.
     * @param {string} profile
     * @param {string} name
     * @param {string} version
     * @param {object} payload
     * @returns {boolean}
     */
    write(profile, name, version, payload) {
      try {
        if (!service.enabled) return false
        if (!isValidAuditCachePayload(payload)) return false
        const file = cachePath(profile, name, version)
        if (!file) return false
        if (!ensureDir(dirname(file))) return false
        const signature = sign(payload)
        if (signature === null) return false
        return atomicWriteJson(file, { payload, sig: signature })
      } catch {
        return false
      }
    },

    /**
     * Drop cached results of the same plugin at other versions in one profile.
     * An upgrade keeps one entry; best-effort and never throws.
     * @param {string} profile
     * @param {string} name
     * @param {string} keepVersion
     * @returns {boolean} whether any stale entry was removed
     */
    pruneVersions(profile, name, keepVersion) {
      try {
        if (!service.enabled) return false
        const profileDir = join(dir, safeName(profile))
        const prefix = `${safeName(name)}@`
        const keep = `${prefix}${safeName(keepVersion)}.json`
        let removed = false
        for (const entry of readdirSync(profileDir, { withFileTypes: true })) {
          if (!entry.isFile() || entry.name === keep) continue
          if (!entry.name.startsWith(prefix) || !entry.name.endsWith('.json')) continue
          try {
            unlinkSync(join(profileDir, entry.name))
            removed = true
          } catch {
            // a locked/removed file only leaves one stale entry behind
          }
        }
        return removed
      } catch {
        return false
      }
    },

    /**
     * Drop one cached entry (ignores a missing entry).
     * @param {string} profile
     * @param {string} name
     * @param {string} version
     * @returns {boolean}
     */
    remove(profile, name, version) {
      try {
        const file = cachePath(profile, name, version)
        if (!file || !existsSync(file)) return false
        unlinkSync(file)
        return true
      } catch {
        return false
      }
    },
  }
  return service
}
