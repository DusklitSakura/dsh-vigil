/**
 * Guard the single-file client bundle: the large CSS template literal must stay
 * one template literal. A stray backtick inside a comment (or string) silently
 * turns it into a subtraction expression — valid JS, so `node --check` passes,
 * but the plugin factory throws at runtime and most styles disappear.
 */

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

test('client.js: the CSS constant is one template literal', async t => {
  let acorn
  try {
    const mod = await import('acorn')
    acorn = typeof mod.parse === 'function' ? mod : mod.default
  } catch {
    t.skip('acorn is not available in this installation')
    return
  }
  const source = readFileSync(join(process.cwd(), 'client.js'), 'utf8')
  const program = acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'module' })
  /** @type {any} */
  let declarator = null
  const walk = node => {
    if (node === null || typeof node !== 'object' || declarator) return
    if (Array.isArray(node)) {
      for (const item of node) walk(item)
      return
    }
    if (node.type === 'VariableDeclarator' && node.id?.name === 'CSS') {
      declarator = node
      return
    }
    for (const key of Object.keys(node)) {
      if (key === 'type' || key === 'start' || key === 'end') continue
      walk(node[key])
    }
  }
  walk(program)
  assert.ok(declarator, 'client.js must declare const CSS')
  assert.equal(declarator.init?.type, 'TemplateLiteral', 'CSS must be a single template literal (check for stray backticks in comments)')
  const raw = declarator.init.quasis.map(quasi => quasi.value.raw).join('')
  assert.ok(raw.length > 50000, `CSS template looks truncated (${raw.length} chars)`)
  assert.ok(raw.includes('.dsh-vigil-audit-card'), 'core audit-card styles must be inside the CSS template')
})
