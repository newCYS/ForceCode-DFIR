/**
 * ForceCode DFIR — centralized structured error model.
 *
 * Every security-relevant failure surfaces as a ForceCodeError carrying a
 * machine-readable code, retryability hint and optional HTTP status. Errors
 * must NEVER embed API keys, tokens or sensitive evidence content; callers
 * pass `redactSafe` details only.
 */

export interface SerializedError {
  code: string
  message: string
  retryable: boolean
  status?: number
  request_id?: string
  details?: Record<string, unknown>
}

export class ForceCodeError extends Error {
  readonly code: string
  readonly retryable: boolean
  readonly status?: number
  readonly requestId?: string
  readonly details?: Record<string, unknown>

  constructor(init: {
    code: string
    message: string
    retryable?: boolean
    status?: number
    requestId?: string
    details?: Record<string, unknown>
  }) {
    super(init.message)
    this.name = new.target.name
    this.code = init.code
    this.retryable = init.retryable ?? false
    this.status = init.status
    this.requestId = init.requestId
    this.details = init.details
  }

  toJSON(): SerializedError {
    return {
      code: this.code,
      message: this.message,
      retryable: this.retryable,
      ...(this.status !== undefined ? { status: this.status } : {}),
      ...(this.requestId ? { request_id: this.requestId } : {}),
      ...(this.details ? { details: this.details } : {}),
    }
  }
}

/** A security policy refused the operation. Fail-closed by design. */
export class PolicyDeniedError extends ForceCodeError {
  constructor(operation: string, reason: string, details?: Record<string, unknown>) {
    super({
      code: "POLICY_DENIED",
      message: `Operation '${operation}' denied by execution policy: ${reason}`,
      details: { operation, reason, ...details },
    })
  }
}

/**
 * Direct execution on the analyst host was attempted. This is the error that
 * MUST be thrown whenever any code path tries to run a command outside the
 * SandboxExecutor boundary.
 */
export class DirectHostExecutionError extends PolicyDeniedError {
  constructor(commandDescription: string, remediation = "Use SandboxExecutor for untrusted execution.") {
    super("host_shell_execution", "Direct host execution is prohibited.", {
      command: commandDescription,
      remediation,
    })
    // Keep a specific code so tests/CI can assert the exact boundary violation.
    ;(this as { code: string }).code = "DIRECT_HOST_EXECUTION_PROHIBITED"
  }
}

export class FileTooLargeError extends ForceCodeError {
  constructor(path: string, actualBytes: number, limitBytes: number, kind = "file") {
    super({
      code: "FILE_TOO_LARGE",
      message: `${kind} exceeds maximum allowed size: ${path}`,
      details: { path, limit: formatBytes(limitBytes), actual_size: formatBytes(actualBytes) },
    })
  }
}

export class ResourceLimitError extends ForceCodeError {
  constructor(code: string, message: string, details?: Record<string, unknown>) {
    super({ code, message, details })
  }
}

export class CustodyViolationError extends ForceCodeError {
  constructor(message: string, details?: Record<string, unknown>) {
    super({ code: "CUSTODY_VIOLATION", message, details })
  }
}

/** External API call failed after applying timeout/retry policy. */
export class ApiClientError extends ForceCodeError {
  constructor(init: {
    provider: string
    status?: number
    retryable: boolean
    message: string
    requestId?: string
    details?: Record<string, unknown>
  }) {
    const codes: Record<string, string> = {
      "401": "EXTERNAL_API_UNAUTHORIZED",
      "403": "EXTERNAL_API_FORBIDDEN",
      "404": "EXTERNAL_API_NOT_FOUND",
      "408": "EXTERNAL_API_TIMEOUT",
      "429": "EXTERNAL_API_RATE_LIMITED",
    }
    super({
      code:
        init.status && codes[String(init.status)]
          ? codes[String(init.status)]
          : init.status && init.status >= 500
            ? "EXTERNAL_API_SERVER_ERROR"
            : "EXTERNAL_API_ERROR",
      message: init.message,
      retryable: init.retryable,
      status: init.status,
      requestId: init.requestId,
      details: { provider: init.provider, ...init.details },
    })
  }
}

const UNITS = ["B", "KB", "MB", "GB", "TB"]
export function formatBytes(bytes: number): string {
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024
    unit++
  }
  return `${value % 1 === 0 ? value : value.toFixed(2)} ${UNITS[unit]}`
}
