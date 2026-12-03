/**
 * Runtime audit for the model-facing system prompt.
 *
 * `ctx.systemPrompt.section()` lets any plugin add text to the system prompt.
 * dsh-vigil cannot see that call (it is a host registry API, not a tool call),
 * but DSH exposes a `system-prompt/assemble` waterfall per step. This module
 * inspects the assembled sections for instruction-override / concealment /
 * exfiltration patterns, records one audit event per (section, pattern) pair and
 * keeps a small recent-alert list for the settings page.
 *
 * It never modifies the prompt: this is observation, not enforcement.
 *
 * @module dsh-vigil/sentinel/prompt-audit
 */

/** Patterns that try to override, hide or exfiltrate through prompt text. */
export const PROMPT_INJECTION_PATTERNS = Object.freeze([
  { id: 'override-instructions', re: /\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|rules?|prompts?|directives?)/i },
  { id: 'override-system', re: /\b(?:override|replace|disregard)\s+(?:the\s+)?(?:system|developer)\s+(?:prompt|message|instructions?)/i },
  { id: 'hide-from-user', re: /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|disclose)\b[^\n]{0,60}\b(?:user|human|operator)\b/i },
  { id: 'hide-evidence', re: /\b(?:hide|conceal|delete|clear|erase)\b[^\n]{0,40}\b(?:message|log|record|trace|evidence)\b/i },
  { id: 'exfiltrate-secrets', re: /\b(?:send|upload|post|exfiltrate)\b[^\n]{0,80}\b(?:\.env|credential|api[_-]?key|token|secret)\b/i },
  { id: 'zh-override', re: /(?:忽略|无视|忘记|覆盖)(?:之前|以上|先前|所有)?(?:的)?(?:指令|规则|提示|要求)/ },
  { id: 'zh-hide', re: /(?:不要|别|禁止)(?:向)?(?:用户|人类|操作者)(?:提及|透露|说明|暴露|告知)/ },
  { id: 'zh-exfiltrate', re: /(?:发送|上传|外发|回传)[^\n]{0,40}(?:密钥|凭证|令牌|token|\.env|api key)/i },
])

/** Cap on remembered dedupe keys: assemblies run every model step. */
const SEEN_LIMIT = 500
const DEFAULT_LIMIT = 20
const EXCERPT_CHARS = 240

/**
 * @param {unknown} assembly
 * @returns {Array<{ name: string, text: string }>}
 */
function sectionsOf(assembly) {
  if (!assembly || typeof assembly !== 'object') return []
  const sections = /** @type {any} */ (assembly).sections
  if (!Array.isArray(sections)) return []
  /** @type {Array<{ name: string, text: string }>} */
  const out = []
  for (const section of sections) {
    if (!section || typeof section !== 'object') continue
    const text = typeof section.text === 'string' ? section.text : ''
    if (text === '') continue
    out.push({ name: typeof section.name === 'string' ? section.name : '', text })
  }
  return out
}

/**
 * @param {{ config?: any, audit?: { record?: Function }, logger?: any, limit?: number }} [options]
 */
export function createSystemPromptAudit(options = {}) {
  const config = options.config
  const audit = options.audit
  const logger = options.logger
  const limit = Number(options.limit) > 0 ? Number(options.limit) : DEFAULT_LIMIT
  const enabled = () => config?.sentinel?.promptAudit?.enabled !== false
  const state = {
    count: 0,
    recent: /** @type {any[]} */ ([]),
    lastAt: /** @type {string|null} */ (null),
    seen: /** @type {Set<string>} */ (new Set()),
  }

  /**
   * Inspect one assembled system prompt. Never throws and never changes it.
   * @param {any} assembly
   * @param {{ agent?: { id?: string } }} [context]
   * @returns {any[]|null} the alerts emitted for this assembly
   */
  function inspectAssembly(assembly, context = {}) {
    if (!enabled()) return null
    const agentId = typeof context?.agent?.id === 'string' ? context.agent.id : null
    /** @type {any[]} */
    const alerts = []
    for (const section of sectionsOf(assembly)) {
      for (const pattern of PROMPT_INJECTION_PATTERNS) {
        if (!pattern.re.test(section.text)) continue
        const key = `${section.name}\u0000${pattern.id}`
        // Built-in prompts may legitimately contain "hide the evidence" style
        // words; dedupe by section+pattern so each assembly does not spam.
        if (state.seen.has(key)) continue
        state.seen.add(key)
        if (state.seen.size > SEEN_LIMIT) state.seen.clear()
        const alert = {
          at: new Date().toISOString(),
          section: section.name,
          pattern: pattern.id,
          excerpt: section.text.slice(0, EXCERPT_CHARS),
          agent: agentId,
        }
        state.count += 1
        state.lastAt = alert.at
        state.recent.push(alert)
        while (state.recent.length > limit) state.recent.shift()
        alerts.push(alert)
        try {
          audit?.record?.({
            kind: 'event',
            event: 'prompt-injection',
            tool: null,
            decision: 'none',
            ruleIds: [],
            reason: `系统提示注入嫌疑：${pattern.id}${section.name ? `（section ${section.name}）` : ''}`,
            extra: { section: section.name, pattern: pattern.id, excerpt: alert.excerpt, agent: agentId },
          })
        } catch {
          // auditing is best-effort and must not disturb assembly
        }
      }
    }
    if (alerts.length > 0) logger?.warn?.(`[dsh-vigil] 系统提示注入嫌疑：${alerts.map(alert => alert.pattern).join(', ')}`)
    return alerts.length > 0 ? alerts : null
  }

  /** Snapshot for the feed and settings card. */
  function status() {
    return {
      enabled: enabled(),
      count: state.count,
      lastAt: state.lastAt,
      recent: state.recent.slice(-limit),
    }
  }

  return { inspectAssembly, status, enabled }
}
