/**
 * ForceCode DFIR — LLM routing + AI data-loss-prevention policy.
 *
 * Forensic evidence routinely contains secrets, PII and source code. This
 * module enforces WHERE prompts may be sent and WHAT may leave the host:
 *
 *   DeploymentMode (env FORCECODE_DEPLOYMENT_MODE):
 *     CLOUD      external providers allowed
 *     ON_PREM    only private/internal inference endpoints
 *     OFFLINE    no external network access for AI (local endpoints only)
 *     AIR_GAPPED no external connectivity whatsoever
 *
 *   DataPolicy per case/config:
 *     ALLOW_EXTERNAL_AI | DENY_EXTERNAL_AI | REDACT_BEFORE_EXTERNAL_AI | LOCAL_ONLY
 *
 * Every decision is auditable: `guard()` returns a decision record containing
 * provider, endpoint class, policy applied, case and user — but NEVER the
 * prompt payload itself.
 */

import { PolicyDeniedError } from "./errors"
import { getDeploymentMode } from "./policy"

export type DataPolicyMode = "ALLOW_EXTERNAL_AI" | "DENY_EXTERNAL_AI" | "REDACT_BEFORE_EXTERNAL_AI" | "LOCAL_ONLY"

/** Hostname suffixes considered external/cloud. Anything else = internal. */
const EXTERNAL_LLM_HOSTS = [
  "api.openai.com",
  "api.anthropic.com",
  "api.groq.com",
  "api.mistral.ai",
  "openrouter.ai",
  "generativelanguage.googleapis.com",
  "api.deepseek.com",
  "api.x.ai",
  "azure.com",
  "bedrock-runtime.amazonaws.com",
  "api.together.xyz",
  "api.fireworks.ai",
  "ai.hackclub.com",
  "opencode.ai",
]

export function classifyEndpoint(endpoint: string): "external" | "internal" {
  try {
    const host = new URL(endpoint).hostname.toLowerCase()
    if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "0.0.0.0") return "internal"
    // Private ranges (RFC1918 / RFC4193 / link-local) count as on-prem.
    if (/^10\./.test(host) || /^192\.168\./.test(host) || /^172\.(1[6-9]|2\d|3[01])\./.test(host)) return "internal"
    if (host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".lan")) return "internal"
    for (const suffix of EXTERNAL_LLM_HOSTS) {
      if (host === suffix || host.endsWith(`.${suffix}`)) return "external"
    }
    // Unknown public hosts are treated as external (fail closed).
    return "external"
  } catch {
    return "external"
  }
}

export interface LlmRequestContext {
  provider: string
  endpoint: string
  model?: string
  userId?: string
  caseId?: string
}

export interface LlmGuardDecision {
  allowed: boolean
  reason: string
  policyApplied: DataPolicyMode | DeploymentConstraint
  redactionRequired: boolean
  /** Audit-safe metadata only — never contains prompt content. */
  meta: Record<string, unknown>
}

type DeploymentConstraint = "DEPLOYMENT_CLOUD" | "DEPLOYMENT_ON_PREM" | "DEPLOYMENT_OFFLINE" | "DEPLOYMENT_AIR_GAPPED"

export interface LlmRouterOptions {
  env?: Record<string, string | undefined>
  dataPolicy?: DataPolicyMode | (() => DataPolicyMode)
}

export class LlmRouter {
  constructor(private readonly options: LlmRouterOptions = {}) {}

  private get dataPolicy(): DataPolicyMode {
    const dp = this.options.dataPolicy
    if (typeof dp === "function") return dp()
    if (dp) return dp
    const raw = this.options.env?.FORCECODE_DATA_POLICY?.toUpperCase() as DataPolicyMode | undefined
    if (raw && ["ALLOW_EXTERNAL_AI", "DENY_EXTERNAL_AI", "REDACT_BEFORE_EXTERNAL_AI", "LOCAL_ONLY"].includes(raw)) return raw
    return "ALLOW_EXTERNAL_AI"
  }

  /**
   * Decide whether a request to `ctx` may proceed. Throws PolicyDeniedError
   * when blocked — callers cannot accidentally ignore a denial.
   */
  guard(ctx: LlmRequestContext): LlmGuardDecision {
    const mode = this.options.env ? require_mode(this.options.env) : getDeploymentMode()
    const classification = classifyEndpoint(ctx.endpoint)
    const policy = this.dataPolicy

    const deny = (reason: string, applied: DeploymentConstraint): PolicyDeniedError =>
      new PolicyDeniedError("llm_request", reason, { provider: ctx.provider, endpoint_class: classification })

    // Deployment-mode enforcement (hard boundary).
    if (mode === "AIR_GAPPED") throw deny("AIR_GAPPED mode forbids all AI provider traffic", "DEPLOYMENT_AIR_GAPPED")
    if (mode === "OFFLINE" && classification === "external") throw deny("OFFLINE mode forbids external AI providers; use a local endpoint", "DEPLOYMENT_OFFLINE")
    if (mode === "ON_PREM" && classification === "external") throw deny("ON_PREM mode permits only internal inference endpoints", "DEPLOYMENT_ON_PREM")

    // Data-policy enforcement.
    if (policy === "LOCAL_ONLY" && classification === "external") {
      throw deny("LOCAL_ONLY data policy forbids external providers", "DEPLOYMENT_CLOUD")
    }
    if (policy === "DENY_EXTERNAL_AI" && classification === "external") {
      throw deny("data policy DENY_EXTERNAL_AI forbids this request", "DEPLOYMENT_CLOUD")
    }

    return {
      allowed: true,
      reason: "request permitted by deployment mode and data policy",
      policyApplied: policy,
      redactionRequired: classification === "external" && policy === "REDACT_BEFORE_EXTERNAL_AI",
      meta: {
        provider: ctx.provider,
        model: ctx.model,
        endpoint_class: classification,
        deployment_mode: mode,
        user: ctx.userId,
        case: ctx.caseId,
      },
    }
  }
}

function require_mode(env: Record<string, string | undefined>) {
  const out = getDeploymentMode(env)
  void env
  return out
}

// ---------------------------------------------------------------------------
// Redaction (DLP)
// ---------------------------------------------------------------------------

export interface RedactionOptions {
  emails?: boolean
  ipv4?: boolean
  customPatterns?: RegExp[]
}

export interface RedactionResult {
  text: string
  matches: Record<string, number>
}

const REDACTION_RULES: Array<{ name: string; pattern: RegExp }> = [
  { name: "aws_access_key", pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "aws_secret", pattern: /\b(?=[A-Za-z0-9/+]{40}\b)(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])(?=\b)/g },
  { name: "private_key_block", pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  { name: "jwt", pattern: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g },
  { name: "bearer_token", pattern: /\b(?:Bearer|bearer)\s+[A-Za-z0-9._~+/=-]{16,}/g },
  { name: "slack_token", pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: "github_pat", pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { name: "generic_api_key", pattern: /\b(?:sk|pk|gsk|rk)-[A-Za-z0-9]{16,}\b/g },
  { name: "password_assignment", pattern: /\b(?:password|passwd|pwd|secret|api_?key|token)\s*[:=]\s*["']?[^\s"']{6,}/gi },
]

/**
 * Redact credential material before content leaves the host. Order matters:
 * structured token formats first, then generic key=value assignments.
 */
export function redactSensitive(input: string, options: RedactionOptions = {}): RedactionResult {
  let text = input
  const matches: Record<string, number> = {}
  for (const rule of REDACTION_RULES) {
    const found = text.match(rule.pattern)
    if (found?.length) {
      matches[rule.name] = found.length
      text = text.replace(rule.pattern, `[REDACTED:${rule.name}]`)
    }
  }
  // PII redaction is explicit opt-in: emails/IPs are often the evidence itself.
  if (options.emails === true) {
    const emails = text.match(/\b[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b/g)
    if (emails?.length) {
      matches["email"] = emails.length
      text = text.replace(/\b[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED:email]")
    }
  }
  if (options.ipv4) {
    const ips = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)
    if (ips?.length) {
      matches["ipv4"] = ips.length
      text = text.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[REDACTED:ipv4]")
    }
  }
  for (const pattern of options.customPatterns ?? []) {
    const found = text.match(pattern)
    if (found?.length) {
      matches["custom"] = (matches["custom"] ?? 0) + found.length
      text = text.replace(pattern, "[REDACTED:custom]")
    }
  }
  return { text, matches }
}
