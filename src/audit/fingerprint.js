/**
 * Deterministic content fingerprint for an installed plugin directory.
 *
 * The install watcher uses this to decide whether a cached audit still
 * describes the package on disk, and the AI audit binds its result to the same
 * value. A fingerprint must therefore depend only on file contents and relative
 * paths — never on timestamps, directory order, or machine state:
 *
 *   - every regular file under the directory is hashed with SHA-256;
 *   - paths are POSIX relative paths, sorted by code unit;
 *   - the fingerprint hash is a SHA-256 over one line per included file:
 *     `relativePath \0 size \0 sha256(fileBytes)`;
 *   - dependency and VCS directories are skipped, but build output (`dist`,
 *     `lib`, `build`) is payload: it is fingerprinted exactly like `src`, so a
 *     change to the bytes that actually run invalidates the cached verdict;
 *   - symbolic links are never followed (a package cannot smuggle content from
 *     outside its own tree into the fingerprint).
 *
 * Resource use is bounded by a file-count and a byte budget. Truncation is a
 * deterministic prefix of the sorted list, so two runs over the same tree agree;
 * a directory whose first file already exceeds the byte budget cannot be
 * fingerprinted meaningfully and returns `null` rather than the hash of nothing.
 *
 * All failures degrade to `null`: callers treat "no fingerprint" as "do not
 * cache", never as a match.
 *
 * @module dsh-vigil/audit/fingerprint
 */

import { createHash } from 'node:crypto'
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative, sep } from 'node:path'

/** Fingerprint hash algorithm (the only one currently produced). */
export const FINGERPRINT_ALGORITHM = 'sha256'
/** Default cap on included files. */
export const FINGERPRINT_MAX_FILES = 4000
/** Default cap on included bytes (64 MiB). */
export const FINGERPRINT_MAX_BYTES = 64 * 1024 * 1024
/**
 * Directories never traversed: only dependency and VCS trees.
 * `dist` / `lib` / `build` are deliberately NOT skipped — the bytes that
 * actually run must be part of the fingerprint, otherwise a rebuilt bundle
 * could reuse a cached "clean" verdict for different content.
 */
export const FINGERPRINT_SKIPPED_DIRECTORIES = Object.freeze(['node_modules', '.git', '.svn'])

/**
 * @typedef {{ algorithm: 'sha256', hash: string, files: number, bytes: number, truncated: boolean }} DirectoryFingerprint
 */

/** @param {unknown} value @param {number} fallback */
function positiveInteger(value, fallback) {
  const number = Number(value)
  if (!Number.isFinite(number) || number <= 0) return fallback
  return Math.floor(number)
}

/**
 * @param {string} dir
 * @param {{ maxFiles?: number, maxBytes?: number }} [options]
 * @returns {Array<{ path: string, size: number }>|null} regular files, unsorted
 */
function listFiles(dir) {
  /** @type {Array<{ path: string, size: number }>} */
  const files = []
  /** @type {string[]} */
  const queue = [dir]
  while (queue.length > 0) {
    const current = /** @type {string} */ (queue.pop())
    let entries
    try {
      entries = readdirSync(current, { withFileTypes: true })
    } catch {
      // An unreadable subtree is a hard failure: a partial walk would produce a
      // fingerprint that silently ignores content.
      return null
    }
    for (const entry of entries) {
      const full = join(current, entry.name)
      if (entry.isDirectory()) {
        if (FINGERPRINT_SKIPPED_DIRECTORIES.includes(entry.name)) continue
        queue.push(full)
        continue
      }
      // Dirent.isFile() is false for symlinks (and every other special file):
      // never follow a link, so a package cannot hash content outside its tree.
      if (!entry.isFile()) continue
      let stat
      try {
        stat = lstatSync(full)
      } catch {
        return null
      }
      if (!stat.isFile()) continue
      files.push({ path: relative(dir, full).split(sep).join('/'), size: stat.size })
    }
  }
  return files
}

/**
 * Compute a deterministic content fingerprint of `dir`.
 * @param {string} dir plugin package directory
 * @param {{ maxFiles?: number, maxBytes?: number }} [options]
 * @returns {Promise<DirectoryFingerprint|null>} `null` when the directory cannot be read completely
 */
export async function fingerprintDirectory(dir, options = {}) {
  try {
    if (typeof dir !== 'string' || dir.trim() === '') return null
    const maxFiles = positiveInteger(options?.maxFiles, FINGERPRINT_MAX_FILES)
    const maxBytes = positiveInteger(options?.maxBytes, FINGERPRINT_MAX_BYTES)
    const files = listFiles(dir)
    if (files === null) return null
    // Sorting is the determinism anchor: truncation must select the same prefix
    // regardless of the order readdir happened to return entries in.
    files.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0))
    const outer = createHash(FINGERPRINT_ALGORITHM)
    let included = 0
    let bytes = 0
    let truncated = false
    for (const file of files) {
      if (included >= maxFiles) {
        truncated = true
        break
      }
      if (bytes + file.size > maxBytes) {
        truncated = true
        break
      }
      let content
      try {
        content = readFileSync(join(dir, ...file.path.split('/')))
      } catch {
        return null
      }
      const size = content.length
      const digest = createHash('sha256').update(content).digest('hex')
      outer.update(`${file.path}\u0000${size}\u0000${digest}\n`)
      included += 1
      bytes += size
    }
    // Every file was too large for the budget: hashing zero files would make all
    // such packages share one "empty" fingerprint and cross-hit the cache.
    if (included === 0 && files.length > 0) return null
    return {
      algorithm: FINGERPRINT_ALGORITHM,
      hash: outer.digest('hex'),
      files: included,
      bytes,
      truncated,
    }
  } catch {
    return null
  }
}
