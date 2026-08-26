/**
 * @forcecode/security — centralized security services for ForceCode DFIR.
 *
 * Architectural rule (see docs/SANDBOX-MODEL.md): security logic lives HERE,
 * not scattered through feature code. Consumers import these services and are
 * structurally prevented from bypassing them (e.g. exec paths assert policy,
 * fetch paths use ResilientHttpClient, AI calls pass LlmRouter.guard).
 */

export * from "./errors"
export * from "./policy"
export * from "./limits"
export * from "./http"
export * from "./custody"
export * from "./rbac"
export * from "./auth"
export * from "./audit"
export * from "./llm"
export * from "./integrations"
