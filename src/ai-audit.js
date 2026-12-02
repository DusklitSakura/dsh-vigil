/**
 * AI dynamic audit: semantic plugin review through the Host's LLM service.
 *
 * The static scanner is deterministic and free; this module adds one paid
 * model call when the user opted in. It never runs plugin code: only text
 * files are read, bounded by `aiAudit.maxFiles` / `aiAudit.maxBytes`.
 *
 * The call goes through `ctx.get('llm')` (the same service the session
 * navigator plugin uses):
 *   llm.listProviders() / listModels(provider) / resolveModelInfo(p, m)
 *   llm.prepareCall(route, signal) -> call.stream({ ...call.config, messages, system })
 *
 * @module dsh-vigil/ai-audit
 */

import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync } from 'node:fs'
import { basename, extname, join, relative } from 'node:path'
import { fingerprintDirectory, FINGERPRINT_SKIPPED_DIRECTORIES } from './audit/fingerprint.js'
import { atomicWriteJson, nowIso, readJson, truncate } from './util.js'

/** Authenticated browser fetch path for AI-audit actions. */
export const AI_AUDIT_ROUTE_PATH = '/api/dsh-vigil/ai-audit'

/** Only text-like sources are read; binaries and assets are skipped. */
const TEXT_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.json', '.yml', '.yaml', '.sh', '.bash', '.ps1', '.psm1', '.cmd', '.bat', '.py', '.rb', '.go', '.rs'])
/** Fixed prompt/output budget added to the per-file estimate. */
const PROMPT_OVERHEAD_TOKENS = 900
const DEFAULT_OUTPUT_TOKENS = 1400
const MAX_FILE_CHARS = 8000
const MAX_FINDINGS = 40
const RUN_TIMEOUT_MS = 120_000

/**
 * Whether a wall-clock time falls inside the configured low-price window.
 * Windows that cross midnight are supported (`start > end`).
 * @param {Date} now
 * @param {{ start?: string, end?: string }} [window]
 * @returns {boolean}
 */
export function isOffpeak(now, window) {
  const start = parseClock(window?.start) ?? parseClock('00:30')
  const end = parseClock(window?.end) ?? parseClock('08:30')
  const minutes = now.getHours() * 60 + now.getMinutes()
  if (start === end) return true
  return start < end ? minutes >= start && minutes < end : minutes >= start || minutes < end
}

function parseClock(value) {
  if (typeof value !== 'string') return null
  const match = /^(\d{1,2}):(\d{2})$/.exec(value.trim())
  if (!match) return null
  const hours = Number(match[1])
  const minutes = Number(match[2])
  if (hours > 23 || minutes > 59) return null
  return hours * 60 + minutes
}

/** Rough token estimate: CJK/code mixed text averages ~3 characters per token. */
export function estimateTokens(charCount) {
  return Math.max(1, Math.ceil(Number(charCount) / 3))
}

/**
 * Cost in the configured currency; `null` when no price is configured.
 * @param {number} inputTokens
 * @param {number} outputTokens
 * @param {{ input?: number, output?: number }} [prices] per 1M tokens
 */
export function estimateCost(inputTokens, outputTokens, prices) {
  const inputPrice = Number(prices?.input)
  const outputPrice = Number(prices?.output)
  if (!(inputPrice > 0) && !(outputPrice > 0)) return null
  const cost = (inputTokens / 1_000_000) * (inputPrice > 0 ? inputPrice : 0)
    + (outputTokens / 1_000_000) * (outputPrice > 0 ? outputPrice : 0)
  return Math.round(cost * 10000) / 10000
}

/**
 * Read a bounded set of text sources from a plugin directory.
 * @param {string} dir
 * @param {{ maxFiles?: number, maxBytes?: number }} [limits]
 * @returns {{ files: Array<{ path: string, text: string }>, filesSeen: number, bytes: number, truncated: boolean }}
 */
export function collectSources(dir, limits = {}) {
  const maxFiles = Math.max(1, Number(limits.maxFiles) || 80)
  const maxBytes = Math.max(1024, Number(limits.maxBytes) || 262144)
  const files = []
  let filesSeen = 0
  let bytes = 0
  let truncated = false
  /** @type {string[]} */
  const queue = [dir]
  while (queue.length > 0 && !truncated) {
    const current = /** @type {string} */ (queue.shift())
    let entries
    try {
      entries = readdirSync(current, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      if (truncated) break
      const full = join(current, entry.name)
      if (entry.isDirectory()) {
        // Same skip list as the content fingerprint, so both describe the same tree.
        if (FINGERPRINT_SKIPPED_DIRECTORIES.includes(entry.name)) continue
        queue.push(full)
        continue
      }
      if (!entry.isFile()) continue
      if (!TEXT_EXTENSIONS.has(extname(entry.name).toLowerCase())) continue
      filesSeen += 1
      if (files.length >= maxFiles) {
        truncated = true
        break
      }
      let stat
      try {
        stat = lstatSync(full)
      } catch {
        continue
      }
      if (!stat.isFile()) continue
      if (bytes + stat.size > maxBytes) {
        truncated = true
        break
      }
      let text = ''
      try {
        text = readFileSync(full, 'utf8')
      } catch {
        continue
      }
      if (text.includes('\u0000')) continue
      const clipped = text.length > MAX_FILE_CHARS ? `${text.slice(0, MAX_FILE_CHARS)}\n…（已截断）` : text
      bytes += stat.size
      files.push({ path: relative(dir, full).split('\\').join('/'), text: clipped })
    }
  }
  return { files, filesSeen, bytes, truncated }
}

/**
 * Build the model prompts. Chinese when the UI locale is zh, English otherwise.
 * @param {{ name: string, version: string }} plugin
 * @param {ReturnType<typeof collectSources>} sources
 * @param {string|null} staticSummary
 * @param {'zh'|'en'} locale
 */
export function buildPrompts(plugin, sources, staticSummary, locale) {
  const zh = locale === 'zh'
  const system = zh
    ? [
      '你是插件供应链安全审计员。你会收到一个 DSH 插件的源码片段，请只根据看到的内容做语义风险判断。',
      '只输出一个 JSON 对象，不要 markdown 代码块，不要解释。字段：',
      '{"risk":"high|medium|low","summary":"一句话结论","findings":[{"severity":"blocker|review|notice","file":"相对路径","line":数字或null,"title":"短标题","why":"为什么危险","evidence":"源码证据片段"}],"limitations":"你没看到或无法判断的内容"}',
      '重点：隐式数据外发、混淆/拆分删除、后门触发条件、安装脚本意图、权限过大、凭据读取、供应链投毒。',
      '不确定时降低 severity；不要编造没看到的代码。findings 最多 40 条。',
    ].join('\n')
    : [
      'You are a plugin supply-chain security auditor. You receive source excerpts of one DSH plugin; judge semantic risk only from what you see.',
      'Output one JSON object only, no markdown fence, no prose. Fields:',
      '{"risk":"high|medium|low","summary":"one sentence","findings":[{"severity":"blocker|review|notice","file":"relative path","line":number|null,"title":"short title","why":"why it is risky","evidence":"source evidence"}],"limitations":"what you did not see or cannot judge"}',
      'Focus: covert exfiltration, obfuscated/split deletion, backdoor triggers, install-script intent, excessive permissions, credential reads, supply-chain poisoning.',
      'Lower severity when unsure; never invent code. At most 40 findings.',
    ].join('\n')
  const parts = [
    `${zh ? '插件' : 'Plugin'}: ${plugin.name}@${plugin.version}`,
    `${zh ? '文件数' : 'Files'}: ${sources.files.length}${sources.truncated ? (zh ? '（已截断，不是全部）' : ' (truncated)') : ''}`,
  ]
  if (staticSummary) parts.push(`${zh ? '静态审计摘要' : 'Static audit summary'}:\n${truncate(staticSummary, 2000)}`)
  parts.push(zh ? '源码：' : 'Sources:')
  for (const file of sources.files) {
    parts.push(`--- ${file.path} ---\n${file.text}`)
  }
  return { system, user: parts.join('\n\n') }
}

/**
 * Parse the model answer into the normalized result shape.
 * @param {string} text
 * @returns {{ risk: 'high'|'medium'|'low', summary: string, findings: Array<object>, limitations: string } | null}
 */
export function parseAnswer(text) {
  let body = String(text ?? '').trim()
  if (body === '') return null
  body = body.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '')
  const start = body.indexOf('{')
  const end = body.lastIndexOf('}')
  if (start < 0 || end <= start) return null
  let parsed
  try {
    parsed = JSON.parse(body.slice(start, end + 1))
  } catch {
    return null
  }
  if (!parsed || typeof parsed !== 'object') return null
  const risk = parsed.risk === 'high' || parsed.risk === 'medium' ? parsed.risk : 'low'
  const summary = typeof parsed.summary === 'string' ? parsed.summary.slice(0, 500) : ''
  const limitations = typeof parsed.limitations === 'string' ? parsed.limitations.slice(0, 1000) : ''
  const findings = (Array.isArray(parsed.findings) ? parsed.findings : []).slice(0, MAX_FINDINGS).map(finding => ({
    severity: finding?.severity === 'blocker' || finding?.severity === 'review' ? finding.severity : 'notice',
    file: typeof finding?.file === 'string' ? finding.file.slice(0, 200) : '',
    line: Number.isInteger(finding?.line) ? finding.line : null,
    title: typeof finding?.title === 'string' ? finding.title.slice(0, 200) : '',
    why: typeof finding?.why === 'string' ? finding.why.slice(0, 800) : '',
    evidence: typeof finding?.evidence === 'string' ? finding.evidence.slice(0, 400) : '',
  })).filter(finding => finding.title !== '' || finding.why !== '')
  return { risk, summary, findings, limitations }
}

/** Pick input/output token counts out of whatever usage shape the adapter reports. */
export function usageTokens(usage) {
  const input = Number(usage?.inputTokens ?? usage?.input ?? usage?.promptTokens ?? 0)
  const output = Number(usage?.outputTokens ?? usage?.output ?? usage?.completionTokens ?? 0)
  return { input: Number.isFinite(input) ? input : 0, output: Number.isFinite(output) ? output : 0 }
}

/** Resolve a plugin directory's package name/version. */
function readPluginMeta(dir) {
  try {
    const raw = readFileSync(join(dir, 'package.json'), 'utf8')
    const manifest = JSON.parse(raw)
    return {
      name: typeof manifest?.name === 'string' && manifest.name !== '' ? manifest.name : basename(dir),
      version: typeof manifest?.version === 'string' ? manifest.version : '0.0.0',
    }
  } catch {
    return { name: basename(dir), version: '0.0.0' }
  }
}

function safeFileName(value) {
  return String(value ?? '').replace(/[^\w.@-]+/g, '_').slice(0, 120) || 'plugin'
}

/**
 * Create the per-activation AI audit service.
 * @param {{
 *   config: any,
 *   paths: any,
 *   audit?: any,
 *   logger?: { info?: Function, warn?: Function },
 *   getLlm?: () => any,
 *   locale?: 'zh'|'en'|'auto',
 *   readMeta?: (dir: string) => { name: string, version: string },
 *   saveCache?: (payload: object) => void,
 * }} options
 */
export function createAiAudit(options) {
  const config = options.config
  const paths = options.paths
  const audit = options.audit
  const logger = options.logger
  const getLlm = typeof options.getLlm === 'function' ? options.getLlm : () => null
  const readMeta = typeof options.readMeta === 'function' ? options.readMeta : readPluginMeta
  const state = {
    status: /** @type {'idle'|'running'|'done'|'error'|'deferred'} */ ('idle'),
    last: /** @type {any} */ (null),
    /** Light records of completed runs, newest last (feed display). */
    history: /** @type {any[]} */ ([]),
    error: /** @type {string|null} */ (null),
    startedAt: /** @type {string|null} */ (null),
    finishedAt: /** @type {string|null} */ (null),
  }
  /** @type {Promise<any>|null} */
  let runPromise = null
  /** @type {Array<{ dir: string, reason: string, at: string }>} */
  const deferred = []
  const aiConfig = () => config?.aiAudit ?? {}
  const enabled = () => aiConfig().enabled === true
  /** Configured fallback language; a request may override it per call. */
  const locale = options.locale === 'en' ? 'en' : 'zh'
  /**
   * Resolve a request-supplied locale over the configured default. Anything
   * other than an exact `zh`/`en` is ignored, so a bad UI value cannot produce a
   * half-localized prompt.
   * @param {unknown} value
   * @returns {'zh'|'en'}
   */
  function pickLocale(value) {
    return value === 'en' ? 'en' : value === 'zh' ? 'zh' : locale
  }

  function pricesOf() {
    const input = Number(aiConfig()?.prices?.input) || 0
    const output = Number(aiConfig()?.prices?.output) || 0
    return { input, output }
  }

  /** Model catalogue for the settings/OOBE pickers. */
  async function catalog() {
    const llm = getLlm()
    if (!llm || typeof llm.listProviders !== 'function') {
      return { available: false, error: 'llm-unavailable', providers: [] }
    }
    const providers = []
    let failures = []
    try {
      const list = await llm.listProviders()
      for (const group of Array.isArray(list) ? list : []) {
        const id = typeof group?.id === 'string' ? group.id : ''
        if (id === '') continue
        const models = (() => {
          const fromService = typeof llm.listModels === 'function' ? llm.listModels(id) : null
          if (!fromService || typeof fromService.then !== 'function') return group?.models ?? []
          return fromService.then(list => (Array.isArray(list) && list.length > 0 ? list : (Array.isArray(group?.models) ? group.models : []))).catch(() => (Array.isArray(group?.models) ? group.models : []))
        })()
        const entries = []
        for (const model of await Promise.resolve(models)) {
          const modelId = typeof model?.id === 'string' ? model.id : ''
          if (modelId === '') continue
          let efforts = []
          try {
            const info = await llm.resolveModelInfo(id, modelId)
            const list = info?.reasoning?.efforts
            efforts = Array.isArray(list) ? list.map(effort => ({ id: String(effort?.id ?? ''), name: String(effort?.name ?? effort?.id ?? '') })).filter(e => e.id !== '') : []
          } catch {
            efforts = []
          }
          entries.push({ id: modelId, name: typeof model?.name === 'string' && model.name !== '' ? model.name : modelId, efforts })
        }
        if (entries.length > 0) providers.push({ id, name: typeof group?.name === 'string' && group.name !== '' ? group.name : id, models: entries })
      }
    } catch (error) {
      failures.push(error instanceof Error ? error.message : String(error))
    }
    return { available: true, providers, failures, at: nowIso() }
  }

  /** Resolve the configured route, falling back to the Host's first model. */
  async function resolveRoute() {
    const llm = getLlm()
    if (!llm || (typeof llm.prepareCall !== 'function' && typeof llm.stream !== 'function')) {
      throw new Error('插件没有拿到 llm 服务：当前 DSH 未加载模型服务')
    }
    let provider = String(aiConfig()?.provider ?? '')
    let model = String(aiConfig()?.model ?? '')
    let effort = String(aiConfig()?.effort ?? '')
    if (provider === '' || model === '') {
      // `listProviders()` only describes routes; the model catalogue is a
      // separate `listModels(provider)` call. Older fake/llm shapes may inline
      // `models` on the provider entry, so keep that as a fallback.
      const list = typeof llm.listProviders === 'function' ? await llm.listProviders() : []
      const groups = Array.isArray(list) ? list : []
      let found = null
      for (const item of groups) {
        const id = typeof item === 'string'
          ? item
          : typeof item?.id === 'string' ? item.id : typeof item?.provider === 'string' ? item.provider : ''
        if (id === '') continue
        let models = []
        if (typeof llm.listModels === 'function') {
          try { models = await llm.listModels(id) } catch { models = [] }
        }
        if (!Array.isArray(models) || models.length === 0) models = Array.isArray(item?.models) ? item.models : []
        const first = models.find(entry => typeof entry?.id === 'string' && entry.id !== '')
        if (first) {
          found = { provider: id, model: String(first.id) }
          break
        }
      }
      if (!found) throw new Error('没有可用的模型：请先在 DSH 设置里配置模型与凭据')
      provider = found.provider
      model = found.model
    }
    if (provider === '' || model === '') throw new Error('没有可用的模型：请先配置 provider/model')
    if (effort !== '') {
      try {
        const info = await llm.resolveModelInfo(provider, model)
        const efforts = Array.isArray(info?.reasoning?.efforts) ? info.reasoning.efforts.map(item => item?.id) : []
        if (efforts.length > 0 && !efforts.includes(effort)) effort = String(efforts[0] ?? '')
      } catch {
        effort = ''
      }
    }
    return { provider, model, effort }
  }

  /**
   * Estimate one scan without calling the model.
   * @param {string} dir
   * @param {{ maxFiles?: number, maxBytes?: number }} [limits]
   * @param {unknown} [requestedLocale] UI language override for the call
   */
  function estimate(dir, limits, requestedLocale) {
    const sources = collectSources(dir, limits ?? aiConfig())
    const inputTokens = estimateTokens(sources.files.reduce((sum, file) => sum + file.text.length, 0)) + PROMPT_OVERHEAD_TOKENS
    const outputTokens = DEFAULT_OUTPUT_TOKENS
    const prices = pricesOf()
    return {
      files: sources.files.length,
      filesSeen: sources.filesSeen,
      bytes: sources.bytes,
      truncated: sources.truncated,
      inputTokens,
      outputTokens,
      prices,
      locale: pickLocale(requestedLocale),
      cost: estimateCost(inputTokens, outputTokens, prices),
    }
  }

  /** Consume one provider stream into text + usage. */
  async function collectStream(stream) {
    let text = ''
    let usage = null
    let terminal = null
    for await (const chunk of stream) {
      if (chunk?.type === 'text-delta' && typeof chunk.text === 'string') text += chunk.text
      else if (chunk?.type === 'block-end' && chunk.block?.type === 'text' && typeof chunk.block.text === 'string' && text === '') text = chunk.block.text
      else if (chunk?.type === 'usage') usage = chunk.usage ?? usage
      else if (chunk?.type === 'finish') {
        terminal = chunk.reason
        if (chunk.reason?.kind !== 'stop') {
          const failure = chunk.reason?.failure
          throw new Error(`模型调用失败：${typeof failure?.code === 'string' ? failure.code : 'unknown'}`)
        }
      }
    }
    if (terminal?.kind !== 'stop') throw new Error('模型调用没有正常结束')
    return { text, usage }
  }

  /**
   * One model call. Prefers the service's `prepareCall` seam (used by DSH's own
   * session-title plugin); falls back to the direct `stream` entry point.
   */
  async function streamOnce(llm, route, prompts, signal) {
    const messages = [{ role: 'user', content: [{ type: 'text', text: prompts.user }] }]
    if (typeof llm.prepareCall === 'function') {
      const configure = route.effort === ''
        ? undefined
        : controls => ({ ...controls, reasoningEffort: route.effort })
      const call = await llm.prepareCall({ provider: route.provider, model: route.model }, signal, configure)
      const options = {
        ...call.config,
        sessionId: 'dsh-vigil-ai-audit',
        messages,
        system: prompts.system,
        signal,
      }
      return collectStream(call.stream(options))
    }
    if (typeof llm.stream === 'function') {
      return collectStream(llm.stream({
        provider: route.provider,
        model: route.model,
        messages,
        system: prompts.system,
        signal,
        ...(route.effort === '' ? {} : { reasoningEffort: route.effort }),
      }))
    }
    throw new Error('llm 服务没有可用的 prepareCall/stream 方法')
  }

  /** Directory holding per-plugin result files; '' when no state path exists. */
  function resultDir() {
    return paths?.aiAuditDir ?? (paths?.stateDir ? join(paths.stateDir, 'ai-audit') : '')
  }

  /** @param {{ name: string, version: string }} plugin @param {string} dir */
  function resultFile(plugin, dir) {
    return join(dir, `${safeFileName(plugin.name)}@${safeFileName(plugin.version)}.json`)
  }

  function resultPath(plugin) {
    const dir = resultDir()
    if (dir === '') return null
    if (!ensureDirSafe(dir)) return null
    return resultFile(plugin, dir)
  }

  /**
   * Read the full persisted result of a previous run (for a detail view). The
   * feed only carries the bounded `detail`; this is the unbounded on-disk copy.
   * @param {string} pluginName
   * @param {string} version
   * @returns {object|null}
   */
  function readResult(pluginName, version) {
    try {
      const dir = resultDir()
      if (dir === '') return null
      const parsed = readJson(resultFile({ name: String(pluginName ?? ''), version: String(version ?? '') }, dir))
      return parsed && typeof parsed === 'object' ? parsed : null
    } catch {
      return null
    }
  }

  function ensureDirSafe(dir) {
    try {
      mkdirSync(dir, { recursive: true })
      return true
    } catch {
      return false
    }
  }

  /**
   * Bounded, display-ready explanation of a model answer. The feed carries this
   * so the settings page can expand findings without another round trip; the
   * unbounded copy stays in the result file (`readResult`).
   * @param {any} answer parsed answer
   */
  function detailOf(answer) {
    const findings = Array.isArray(answer?.findings) ? answer.findings.slice(0, MAX_FINDINGS) : []
    return {
      risk: answer?.risk ?? 'low',
      summary: answer?.summary ?? '',
      findings: findings.map(finding => ({
        severity: finding.severity,
        title: finding.title,
        file: finding.file,
        line: finding.line,
        why: finding.why,
        evidence: finding.evidence,
      })),
      limitations: answer?.limitations ?? '',
    }
  }

  /**
   * Hand the complete AI result to the optional cache writer (see index.js). The
   * payload is bound to the directory fingerprint; a missing fingerprint or a
   * throwing callback simply skips caching.
   * @param {{ name: string, version: string }} plugin
   * @param {string} dir
   * @param {any} fingerprint
   * @param {any} answer
   * @param {{ input: number, output: number }} tokens
   * @param {number|null} cost
   * @param {{ provider: string, model: string, effort: string }} route
   * @param {string} at
   */
  function saveToCache(plugin, dir, fingerprint, answer, tokens, cost, route, at) {
    if (typeof options.saveCache !== 'function') return
    if (!fingerprint || typeof fingerprint.hash !== 'string' || fingerprint.hash === '') return
    try {
      const detail = detailOf(answer)
      options.saveCache({
        schema: 1,
        plugin: { name: plugin.name, version: plugin.version, dir },
        fingerprint: {
          algorithm: typeof fingerprint.algorithm === 'string' ? fingerprint.algorithm : 'sha256',
          hash: fingerprint.hash,
          files: Number(fingerprint.files) || 0,
          bytes: Number(fingerprint.bytes) || 0,
        },
        ai: {
          ...detail,
          tokens,
          cost,
          at,
          model: { provider: route.provider, model: route.model, effort: route.effort },
        },
      })
    } catch {
      // the audit cache is optional and must never change the AI result
    }
  }

  /**
   * Run one AI audit.
   * @param {{ dir: string, reason?: string, staticSummary?: string|null, locale?: 'zh'|'en' }} input
   */
  async function run(input) {
    if (runPromise) return runPromise
    const dir = typeof input?.dir === 'string' ? input.dir : ''
    if (dir === '' || !existsSync(dir)) throw new Error('插件目录不存在')
    const runLocale = pickLocale(input?.locale)
    runPromise = (async () => {
      const plugin = readMeta(dir)
      // Bind the result to the content it describes before spending a token. A
      // fingerprint failure only disables the cache write, never the audit.
      const fingerprint = await fingerprintDirectory(dir)
      state.status = 'running'
      state.startedAt = nowIso()
      state.error = null
      const started = Date.now()
      try {
        const llm = getLlm()
        const route = await resolveRoute()
        const sources = collectSources(dir, aiConfig())
        const prompts = buildPrompts(plugin, sources, input?.staticSummary ?? null, runLocale)
        const controller = new AbortController()
        const timer = setTimeout(() => controller.abort(), RUN_TIMEOUT_MS)
        let answer = null
        let usage = null
        try {
          let attempt = await streamOnce(llm, route, prompts, controller.signal)
          usage = attempt.usage
          answer = parseAnswer(attempt.text)
          if (!answer) {
            const retryPrompts = {
              system: prompts.system,
              user: `${prompts.user}\n\n${runLocale === 'zh' ? '上一次回答不是合法 JSON。请只输出 JSON 对象。' : 'The previous answer was not valid JSON. Output the JSON object only.'}`,
            }
            attempt = await streamOnce(llm, route, retryPrompts, controller.signal)
            usage = attempt.usage ?? usage
            answer = parseAnswer(attempt.text)
          }
        } finally {
          clearTimeout(timer)
        }
        if (!answer) throw new Error('模型没有返回可解析的 JSON 结果')
        const tokens = usageTokens(usage)
        const result = {
          plugin: { name: plugin.name, version: plugin.version, dir },
          model: route,
          at: nowIso(),
          durationMs: Date.now() - started,
          files: sources.files.length,
          bytes: sources.bytes,
          truncated: sources.truncated,
          /** Content binding; null when the directory could not be fingerprinted. */
          fingerprint: fingerprint ?? null,
          usage: usage ?? null,
          tokens,
          cost: estimateCost(tokens.input, tokens.output, pricesOf()),
          prices: pricesOf(),
          result: answer,
        }
        const file = resultPath(plugin)
        if (file) atomicWriteJson(file, result)
        state.status = 'done'
        state.last = result
        state.history.push({
          plugin: result.plugin,
          risk: answer.risk,
          summary: answer.summary,
          findings: answer.findings.length,
          tokens,
          cost: result.cost,
          at: result.at,
          fingerprint: result.fingerprint,
          /** Full explanation for the feed/settings drawer (bounded to 40). */
          detail: detailOf(answer),
        })
        if (state.history.length > 20) state.history.shift()
        state.finishedAt = nowIso()
        saveToCache(plugin, dir, fingerprint, answer, tokens, result.cost, route, result.at)
        try {
          audit?.record({
            kind: 'event',
            event: 'ai-audit',
            tool: null,
            decision: 'none',
            ruleIds: [],
            reason: `AI 审计 ${plugin.name}@${plugin.version}：${answer.risk}（${tokens.input}/${tokens.output} tokens）`,
          })
        } catch {
          // audit failures never change the result
        }
        return result
      } catch (error) {
        state.status = 'error'
        state.error = error instanceof Error ? error.message : String(error)
        state.finishedAt = nowIso()
        logger?.warn?.(`[dsh-vigil] AI 审计失败：${state.error}`)
        throw error
      } finally {
        runPromise = null
      }
    })()
    return runPromise
  }

  /** One-line state for the settings page and the audit feed. */
  function summary() {
    const last = state.last
    return {
      enabled: enabled(),
      configured: String(aiConfig()?.configuredAt ?? '') !== '',
      when: aiConfig()?.when === 'always' ? 'always' : 'offpeak',
      offpeak: { start: String(aiConfig()?.offpeak?.start ?? '00:30'), end: String(aiConfig()?.offpeak?.end ?? '08:30') },
      route: { provider: String(aiConfig()?.provider ?? ''), model: String(aiConfig()?.model ?? ''), effort: String(aiConfig()?.effort ?? '') },
      prices: pricesOf(),
      maxFiles: Number(aiConfig()?.maxFiles) || 80,
      maxBytes: Number(aiConfig()?.maxBytes) || 262144,
      status: state.status,
      error: state.error,
      startedAt: state.startedAt,
      finishedAt: state.finishedAt,
      recent: state.history.slice(-5),
      last: last
        ? {
          plugin: last.plugin,
          risk: last.result?.risk ?? 'low',
          summary: last.result?.summary ?? '',
          findings: Array.isArray(last.result?.findings) ? last.result.findings.length : 0,
          tokens: last.tokens,
          cost: last.cost,
          at: last.at,
          durationMs: last.durationMs,
          fingerprint: last.fingerprint ?? null,
        }
        : null,
    }
  }

  /** Whether an automatic install-time run should happen now. */
  function shouldAutoRun(now = new Date()) {
    if (!enabled()) return { run: false, reason: 'disabled' }
    const when = aiConfig()?.when === 'always' ? 'always' : 'offpeak'
    if (when === 'always') return { run: true, reason: 'always' }
    if (isOffpeak(now, aiConfig()?.offpeak)) return { run: true, reason: 'offpeak' }
    return { run: false, reason: 'outside-window' }
  }

  function defer(dir, reason) {
    deferred.push({ dir, reason: reason ?? '', at: nowIso() })
    if (deferred.length > 50) deferred.shift()
  }

  function takeDeferred() {
    return deferred.splice(0, deferred.length)
  }

  return { enabled, catalog, resolveRoute, estimate, run, readResult, summary, shouldAutoRun, defer, takeDeferred, isOffpeak, recent: (limit = 5) => state.history.slice(-limit) }
}
