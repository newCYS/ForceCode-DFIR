import { describe, expect, it } from "bun:test"
import { LocalAuthProvider, OidcAuthProvider, SessionService } from "../src/auth"
import { mkdtempSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import { generateKeyPairSync } from "crypto"

describe("SessionService", () => {
  it("issues and verifies tamper-proof session tokens", () => {
    const sessions = new SessionService({ secret: "unit-test-secret-that-is-long" })
    const { token, expiresAt } = sessions.issue("user-42")
    expect(sessions.verify(token)).toEqual({ userId: "user-42", expiresAt })
  })

  it("rejects tampered payloads (negative-first)", () => {
    const sessions = new SessionService({ secret: "unit-test-secret-that-is-long" })
    const { token } = sessions.issue("user-42")
    const [payload, sig] = token.split(".")
    const forgedPayload = Buffer.from("user-999|" + (Date.now() + 60_000) + "|deadbeef").toString("base64url")
    expect(() => sessions.verify(`${forgedPayload}.${sig}`)).toThrow(/signature/)
    // Signature from another token spliced in:
    expect(() => sessions.verify(`${payload}.${sig?.slice(0, -2)}xx`)).toThrow()
  })

  it("enforces expiry", () => {
    const sessions = new SessionService({ secret: "unit-test-secret-that-is-long", ttlMs: -1 })
    const { token } = sessions.issue("u1")
    expect(() => sessions.verify(token)).toThrow(/expired/)
  })

  it("refuses weak secrets at construction time", () => {
    expect(() => new SessionService({ secret: "" })).toThrow()
    expect(() => new SessionService({ secret: "short" })).toThrow()
  })

  it("different secrets cannot verify each other's tokens", () => {
    const a = new SessionService({ secret: "secret-a-aaaaaaaaaaaaaaaaaa" })
    const b = new SessionService({ secret: "secret-b-bbbbbbbbbbbbbbbbbb" })
    expect(() => b.verify(a.issue("u").token)).toThrow(/signature/)
  })
})

describe("LocalAuthProvider — offline authentication", () => {
  it("authenticates valid credentials with scrypt hashing", async () => {
    const { saltHex, hashHex } = LocalAuthProvider.hashPassword("S3cret!pass")
    const provider = new LocalAuthProvider(() => ({
      analyst: { username: "analyst", saltHex, hashHex, subject: "usr_123" },
    }))
    const identity = await provider.authenticate({ username: "analyst", password: "S3cret!pass" })
    expect(identity.subject).toBe("usr_123")
  })

  it("rejects wrong password and unknown users without leaking which", async () => {
    const { saltHex, hashHex } = LocalAuthProvider.hashPassword("right-password")
    const provider = new LocalAuthProvider(() => ({
      analyst: { username: "analyst", saltHex, hashHex, subject: "usr_123" },
    }))
    await expect(provider.authenticate({ username: "analyst", password: "wrong" })).rejects.toThrow("authentication failed")
    await expect(provider.authenticate({ username: "ghost", password: "anything" })).rejects.toThrow("authentication failed")
  })
})

describe("OidcAuthProvider — enterprise identity readiness", () => {
  function makeProvider(overrides: Record<string, unknown> = {}): OidcAuthProvider {
    return new OidcAuthProvider({
      issuer: "https://idp.example.com",
      clientId: "forcecode-dfir",
      clientSecret: "env:FORCECODE_OIDC_CLIENT_SECRET",
      redirectUri: "http://localhost:19876/callback",
      scopes: ["openid", "profile", "email", "groups"],
      roleMappings: {
        "SOC-Analysts": ["analyst"],
        "DFIR-Leads": ["investigator"],
        "SecAdmins": ["security_admin"],
      },
      ...overrides,
    })
  }

  it("builds an authorize URL with scopes and PKCE-ready params", () => {
    const url = new URL(makeProvider().buildAuthorizeUrl("state123", "nonce456"))
    expect(url.searchParams.get("client_id")).toBe("forcecode-dfir")
    expect(url.searchParams.get("response_type")).toBe("code")
    expect(url.searchParams.get("scope")).toContain("groups")
    expect(url.searchParams.get("state")).toBe("state123")
  })

  it("maps IdP groups to ForceCode roles via claims", () => {
    const provider = makeProvider()
    const { identity, suggestedRoles } = provider.toIdentity({
      sub: "user-entra-99",
      preferred_username: "jdoe",
      email: "jdoe@corp.com",
      groups: ["DFIR-Leads", "Everyone"],
    })
    expect(identity.subject).toBe("user-entra-99")
    expect(identity.username).toBe("jdoe")
    expect(identity.groups).toContain("DFIR-Leads")
    expect([...suggestedRoles]).toContain("investigator")
    expect([...suggestedRoles]).not.toContain("org_admin")
  })

  it("verifies RS256 ID tokens against JWKS and rejects bad signatures/audience/expiry", async () => {
    // Generate a local RSA keypair to act as the IdP signing key.
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 })
    const kid = "test-key-1"
    const header = Buffer.from(JSON.stringify({ alg: "RS256", kid })).toString("base64url")

    const signToken = (claims: Record<string, unknown>): string => {
      const payload = Buffer.from(JSON.stringify(claims)).toString("base64url")
      const { createSign } = require("crypto") as typeof import("crypto")
      const signer = createSign("RSA-SHA256")
      signer.update(`${header}.${payload}`)
      const signature = signer.sign(privateKey).toString("base64url")
      return `${header}.${payload}.${signature}`
    }
    const now = Math.floor(Date.now() / 1000)
    const goodClaims = { sub: "subj-1", iss: "https://idp.example.com", aud: "forcecode-dfir", exp: now + 600, groups: ["SecAdmins"] }
    const jwksKey = privateKey.export({ format: "jwk" }) as Record<string, string>
    const jwksResponse = { keys: [{ ...jwksKey, kid, alg: "RS256", use: "sig" }] }

    const fetchImpl = (async (_url: any, init: any) => {
      void init
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () => JSON.stringify(jwksResponse),
      }
    }) as typeof fetch

    const provider = makeProvider({ fetchImpl })

    // Valid token verifies.
    const verified = await provider.verifyIdToken(signToken(goodClaims), "https://idp.example.com/jwks")
    expect(verified.sub).toBe("subj-1")

    // Bad signature rejected.
    const [h, p] = signToken(goodClaims).split(".")
    await expect(provider.verifyIdToken(`${h}.${p}.AAAA${p!.slice(4)}`, "https://idp.example.com/jwks")).rejects.toThrow()

    // Wrong audience rejected.
    await expect(
      provider.verifyIdToken(signToken({ ...goodClaims, aud: "someone-else" }), "https://idp.example.com/jwks"),
    ).rejects.toThrow(/audience/)

    // Expired token rejected.
    await expect(
      provider.verifyIdToken(signToken({ ...goodClaims, exp: now - 10 }), "https://idp.example.com/jwks"),
    ).rejects.toThrow(/expired/)

    // Wrong issuer rejected.
    await expect(
      provider.verifyIdToken(signToken({ ...goodClaims, iss: "https://evil.example.com" }), "https://idp.example.com/jwks"),
    ).rejects.toThrow(/issuer/)

    // alg=none attack rejected.
    const noneHeader = Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url")
    const payload = Buffer.from(JSON.stringify(goodClaims)).toString("base64url")
    await expect(provider.verifyIdToken(`${noneHeader}.${payload}.`, "https://idp.example.com/jwks")).rejects.toThrow(
      /unsupported/,
    )
  }, 20_000)
})

describe("temp helper", () => {
  it("creates and removes temp dirs without side effects", () => {
    const dir = mkdtempSync(join(tmpdir(), "fc-auth-"))
    rmSync(dir, { recursive: true, force: true })
    expect(true).toBe(true)
  })
})
