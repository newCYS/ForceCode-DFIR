/**
 * ForceCode DFIR — Enterprise authentication abstraction.
 *
 * Provider-neutral identity layer. Ships with two concrete providers:
 *  - LocalAuthProvider: standalone/offline installs (scrypt-hashed credentials)
 *  - OidcAuthProvider: OIDC/OAuth2 enterprise IdPs (Azure AD/Entra, Okta, Keycloak…)
 *
 * SAML is intentionally out of scope for this layer; enterprises requiring
 * SAML should front their IdP with an OIDC bridge. Secrets (client secrets,
 * signing keys) are referenced by env var name — NEVER logged or persisted.
 */

import { createHmac, createPublicKey, createVerify, randomBytes, scryptSync, timingSafeEqual } from "crypto"
import { ResilientHttpClient, sanitizeUrl } from "./http"

export interface Identity {
  subject: string
  username?: string
  email?: string
  displayName?: string
  groups: string[]
  provider: string
}

export interface AuthProvider {
  readonly name: string
  readonly type: "local" | "oidc" | "oauth2"
  authenticate(credentials: Record<string, string>): Promise<Identity>
}

// ---------------------------------------------------------------------------
// Sessions (provider-agnostic)
// ---------------------------------------------------------------------------

export interface SessionServiceOptions {
  /** HMAC secret for session tokens. Resolve from env/secret store — never hardcode. */
  secret: Buffer | string
  ttlMs?: number
}

export class SessionService {
  private readonly secret: Buffer
  private readonly ttlMs: number

  constructor(options: SessionServiceOptions) {
    if (!options.secret || (typeof options.secret === "string" && options.secret.length < 16)) {
      throw new Error("SessionService requires a strong secret (>=16 chars) from a secure source")
    }
    this.secret = typeof options.secret === "string" ? Buffer.from(options.secret, "utf-8") : options.secret
    this.ttlMs = options.ttlMs ?? 12 * 60 * 60 * 1000
  }

  issue(userId: string): { token: string; expiresAt: number } {
    const expiresAt = Date.now() + this.ttlMs
    const nonce = randomBytes(8).toString("hex")
    const payload = `${userId}|${expiresAt}|${nonce}`
    const sig = createHmac("sha256", this.secret).update(payload).digest("base64url")
    return { token: `${Buffer.from(payload).toString("base64url")}.${sig}`, expiresAt }
  }

  verify(token: string): { userId: string; expiresAt: number } {
    const [payloadPart, sig] = token.split(".")
    if (!payloadPart || !sig) throw new Error("malformed session token")
    const payload = Buffer.from(payloadPart, "base64url").toString("utf-8")
    const expected = createHmac("sha256", this.secret).update(payload).digest("base64url")
    const a = Buffer.from(sig)
    const b = Buffer.from(expected)
    if (a.length !== b.length || !timingSafeEqual(a, b)) throw new Error("session token signature invalid")
    const [userId, expiresAtRaw] = payload.split("|")
    const expiresAt = Number(expiresAtRaw)
    if (!Number.isFinite(expiresAt) || Date.now() > expiresAt) throw new Error("session expired")
    return { userId, expiresAt }
  }
}

// ---------------------------------------------------------------------------
// Local provider (offline / standalone)
// ---------------------------------------------------------------------------

export interface LocalCredentialRecord {
  username: string
  saltHex: string
  hashHex: string
  subject: string
}

export class LocalAuthProvider implements AuthProvider {
  readonly name = "local"
  readonly type = "local" as const

  constructor(private readonly credentials: () => Record<string, LocalCredentialRecord>) {}

  static hashPassword(password: string, salt?: Buffer): { saltHex: string; hashHex: string } {
    const saltBuf = salt ?? randomBytes(16)
    const hash = scryptSync(password, saltBuf, 32, { N: 16384, r: 8, p: 1 })
    return { saltHex: saltBuf.toString("hex"), hashHex: hash.toString("hex") }
  }

  async authenticate(credentials: Record<string, string>): Promise<Identity> {
    const { username, password } = credentials
    const record = this.credentials()[username]
    // Constant-ish time: always run scrypt even when user unknown.
    const salt = record ? Buffer.from(record.saltHex, "hex") : randomBytes(16)
    const candidate = scryptSync(password ?? "", salt, 32, { N: 16384, r: 8, p: 1 })
    if (record) {
      const expected = Buffer.from(record.hashHex, "hex")
      if (!(candidate.length === expected.length && timingSafeEqual(candidate, expected))) {
        throw new Error("authentication failed")
      }
    } else {
      throw new Error("authentication failed")
    }
    return { subject: record.subject, username, groups: [], provider: this.name }
  }
}

// ---------------------------------------------------------------------------
// OIDC provider
// ---------------------------------------------------------------------------

export interface OidcConfig {
  issuer: string
  clientId: string
  /**
   * Client secret. Provide either the value or an env-var NAME that will be
   * resolved at request time ("env:FORCECODE_OIDC_CLIENT_SECRET").
   */
  clientSecret: string
  redirectUri: string
  scopes?: string[]
  /** Claim carrying group memberships (default "groups"). */
  groupsClaim?: string
  /** IdP group → ForceCode RBAC role mapping used by the identity layer. */
  roleMappings?: Record<string, string[]>
  fetchImpl?: typeof fetch
}

interface DiscoveryDocument {
  authorization_endpoint: string
  token_endpoint: string
  jwks_uri: string
}

interface JwtHeaderAlgCheck {
  alg: string
  kid?: string
}

export interface OidcTokens {
  idToken: string
  accessToken?: string
  claims: Record<string, unknown>
}

export class OidcAuthProvider implements AuthProvider {
  readonly name: string
  readonly type = "oidc" as const
  private discovery?: DiscoveryDocument
  private http: ResilientHttpClient

  constructor(readonly config: OidcConfig) {
    this.name = `oidc:${new URL(config.issuer).host}`
    this.http = new ResilientHttpClient({
      provider: this.name,
      timeoutMs: 15_000,
      maxRetries: 2,
      fetchImpl: config.fetchImpl,
    })
  }

  private resolveClientSecret(): string {
    const raw = this.config.clientSecret
    if (raw.startsWith("env:")) {
      const value = process.env[raw.slice(4)]
      if (!value) throw new Error(`OIDC client secret env var '${raw.slice(4)}' is not set`)
      return value
    }
    return raw
  }

  async discover(): Promise<DiscoveryDocument> {
    if (this.discovery) return this.discovery
    const wellKnown = await this.http.json<DiscoveryDocument>("GET", `${this.config.issuer.replace(/\/$/, "")}/.well-known/openid-configuration`)
    this.discovery = wellKnown
    return wellKnown
  }

  buildAuthorizeUrl(state: string, nonce: string): string {
    const url = new URL(`${this.config.issuer.replace(/\/$/, "")}/authorize`)
    void state
    void nonce
    // Synchronous URL construction uses standard endpoints; discovery() is
    // preferred and overrides these when providers deviate.
    url.searchParams.set("client_id", this.config.clientId)
    url.searchParams.set("redirect_uri", this.config.redirectUri)
    url.searchParams.set("response_type", "code")
    url.searchParams.set("scope", (this.config.scopes ?? ["openid", "profile", "email"]).join(" "))
    url.searchParams.set("state", state)
    url.searchParams.set("nonce", nonce)
    return url.toString()
  }

  /** Exchange an authorization code and verify the returned ID token. */
  async exchangeCode(code: string): Promise<OidcTokens> {
    const doc = await this.discover()
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.config.redirectUri,
      client_id: this.config.clientId,
      client_secret: this.resolveClientSecret(),
    }).toString()
    const tokens = await this.http.json<{ id_token: string; access_token?: string }>("POST", doc.token_endpoint, {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    })
    const claims = await this.verifyIdToken(tokens.id_token, doc.jwks_uri)
    return { idToken: tokens.id_token, accessToken: tokens.access_token, claims }
  }

  /**
   * Verify an RS256-signed ID token against the provider JWKS:
   * signature, issuer, audience and expiry are all enforced.
   */
  async verifyIdToken(idToken: string, jwksUri: string): Promise<Record<string, unknown>> {
    const parts = idToken.split(".")
    if (parts.length !== 3) throw new Error("malformed ID token")
    const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf-8")) as JwtHeaderAlgCheck
    if (header.alg !== "RS256") throw new Error(`unsupported ID token algorithm '${header.alg}'`)

    const jwks = await this.http.json<{ keys: Array<Record<string, string>> }>("GET", jwksUri)
    const jwk = jwks.keys.find((k) => k.kid === header.kid) ?? jwks.keys[0]
    if (!jwk) throw new Error("no signing key found in JWKS")

    const key = createPublicKey({ key: jwk as any, format: "jwk" })
    const verifier = createVerify("RSA-SHA256")
    verifier.update(`${parts[0]}.${parts[1]}`)
    const ok = verifier.verify(key, Buffer.from(parts[2]!, "base64url"))
    if (!ok) throw new Error("ID token signature verification failed")

    const claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf-8")) as Record<string, unknown>
    const now = Math.floor(Date.now() / 1000)
    if (typeof claims.exp !== "number" || claims.exp < now) throw new Error("ID token expired")
    if (claims.iss !== this.config.issuer && String(claims.iss).replace(/\/$/, "") !== this.config.issuer.replace(/\/$/, "")) {
      throw new Error(`ID token issuer mismatch: expected ${sanitizeUrl(this.config.issuer)}`)
    }
    if (claims.aud !== this.config.clientId && !(Array.isArray(claims.aud) && (claims.aud as string[]).includes(this.config.clientId))) {
      throw new Error("ID token audience mismatch")
    }
    return claims
  }

  /** Map verified claims to a ForceCode Identity (+ suggested RBAC roles). */
  toIdentity(claims: Record<string, unknown>): { identity: Identity; suggestedRoles: Set<string> } {
    const groupsClaim = this.config.groupsClaim ?? "groups"
    const groups = Array.isArray(claims[groupsClaim]) ? (claims[groupsClaim] as string[]) : []
    const suggestedRoles = new Set<string>()
    for (const group of groups) {
      for (const role of this.config.roleMappings?.[group] ?? []) suggestedRoles.add(role)
    }
    return {
      identity: {
        subject: String(claims.sub),
        username: (claims.preferred_username as string) ?? (claims.upn as string) ?? (claims.email as string),
        email: claims.email as string | undefined,
        displayName: (claims.name as string) ?? undefined,
        groups,
        provider: this.name,
      },
      suggestedRoles,
    }
  }

  /** Not used directly — OIDC auth is the authorize-url + exchangeCode flow. */
  async authenticate(): Promise<Identity> {
    throw new Error("use buildAuthorizeUrl()/exchangeCode() for OIDC authentication")
  }
}
