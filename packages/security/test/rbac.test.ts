import { describe, expect, it } from "bun:test"
import {
  AuthorizationDeniedError,
  AuthorizationService,
  InMemorySecurityStore,
  roleHas,
  type Role,
} from "../src/rbac"

function svc(): AuthorizationService {
  return new AuthorizationService(new InMemorySecurityStore())
}

describe("RBAC — role permission matrix", () => {
  it("viewer can view but never modify", () => {
    expect(roleHas("viewer", "case:view")).toBe(true)
    expect(roleHas("viewer", "finding:view")).toBe(true)
    expect(roleHas("viewer", "tool:execute")).toBe(false)
    expect(roleHas("viewer", "evidence:analyze")).toBe(false)
    expect(roleHas("viewer", "custody:write")).toBe(false)
    expect(roleHas("viewer", "action:approve")).toBe(false)
  })

  it("analyst analyzes but cannot approve or manage policy", () => {
    expect(roleHas("analyst", "evidence:analyze")).toBe(true)
    expect(roleHas("analyst", "finding:create")).toBe(true)
    expect(roleHas("analyst", "action:approve")).toBe(false)
    expect(roleHas("analyst", "policy:manage_security")).toBe(false)
    expect(roleHas("analyst", "user:manage")).toBe(false)
  })

  it("investigator approves and manages investigations", () => {
    expect(roleHas("investigator", "action:approve")).toBe(true)
    expect(roleHas("investigator", "investigation:manage")).toBe(true)
    expect(roleHas("investigator", "policy:manage_security")).toBe(false)
  })

  it("security_admin manages policy but not users", () => {
    expect(roleHas("security_admin", "policy:manage_security")).toBe(true)
    expect(roleHas("security_admin", "user:manage")).toBe(false)
  })

  it("org_admin manages users and teams", () => {
    expect(roleHas("org_admin", "user:manage")).toBe(true)
    expect(roleHas("org_admin", "team:manage")).toBe(true)
  })
})

describe("Case authorization — deny by default", () => {
  it("denies a user with no membership on a case", () => {
    const s = svc()
    const admin = s.createUser({ username: "admin", roles: ["org_admin"] })
    const analyst = s.createUser({ username: "analyst", roles: ["analyst"] })
    const c = s.createCase(admin.id, { name: "Ransomware Inc" })

    // Even org_admin has NO implicit case-content access.
    expect(() => s.authorizeCase(analyst.id, c.id, "case:view")).toThrow(AuthorizationDeniedError)
    expect(() => s.authorizeCase(analyst.id, c.id, "tool:execute")).toThrow(/no membership/)
  })

  it("allows an explicit member according to their case role", () => {
    const s = svc()
    const owner = s.createUser({ username: "owner", roles: ["investigator"] })
    const viewer = s.createUser({ username: "viewer", roles: ["viewer"] })
    const c = s.createCase(owner.id, { name: "Phishing wave" })
    s.addCaseMember(owner.id, c.id, viewer.id, "viewer")

    expect(() => s.authorizeCase(viewer.id, c.id, "case:view")).not.toThrow()
    // Viewer escalation attempt: execute tools / modify evidence.
    expect(() => s.authorizeCase(viewer.id, c.id, "tool:execute")).toThrow(/lacks permission/)
    expect(() => s.authorizeCase(viewer.id, c.id, "evidence:analyze")).toThrow(AuthorizationDeniedError)
  })

  it("blocks privilege escalation via member self-promotion paths", () => {
    const s = svc()
    const owner = s.createUser({ username: "owner", roles: ["analyst"] })
    const member = s.createUser({ username: "member", roles: ["analyst"] })
    const c = s.createCase(owner.id, { name: "Insider trade" })
    s.addCaseMember(owner.id, c.id, member.id, "analyst")

    // A plain analyst cannot grant themselves case_manager.
    expect(() => s.addCaseMember(member.id, c.id, member.id, "case_manager")).toThrow(AuthorizationDeniedError)
    // Nor attach teams.
    expect(() => s.attachTeamToCase(member.id, c.id, "team-x")).toThrow(AuthorizationDeniedError)
  })

  it("team grants flow through team role assignments only", () => {
    const s = svc()
    const org = s.createUser({ username: "orgadmin", roles: ["org_admin"] })
    const lead = s.createUser({ username: "lead", roles: ["investigator"] })
    const soc = s.createUser({ username: "soc1", roles: ["analyst"] })
    const outsider = s.createUser({ username: "outsider", roles: ["analyst"] })

    const o = s.createOrganization(org.id, "ACME")
    const dfir = s.createTeam(org.id, o.id, "DFIR Team", [soc.id])
    s.addTeamMember(org.id, dfir.id, soc.id, "analyst")
    void lead

    const c = s.createCase(org.id, { name: "Team case" })
    s.attachTeamToCase(org.id, c.id, dfir.id)

    expect(() => s.authorizeCase(soc.id, c.id, "evidence:analyze")).not.toThrow()
    expect(() => s.authorizeCase(outsider.id, c.id, "case:view")).toThrow(AuthorizationDeniedError)
  })

  it("organization-visible cases expose read-only floor, not writes", () => {
    const s = svc()
    const orgAdmin = s.createUser({ username: "oa", roles: ["org_admin"] })
    const analyst = s.createUser({ username: "a", roles: ["analyst"] })
    const c = s.createCase(orgAdmin.id, { name: "Org-wide", accessPolicy: "organization" })

    expect(() => s.authorizeCase(analyst.id, c.id, "case:view")).not.toThrow()
    // Organization visibility grants viewer floor — analysis still denied.
    expect(() => s.authorizeCase(analyst.id, c.id, "evidence:analyze")).toThrow(/lacks permission|no membership/)
  })

  it("disabled users are locked out of everything", () => {
    const s = svc()
    const orgAdmin = s.createUser({ username: "oa2", roles: ["org_admin"] })
    const owner = s.createUser({ username: "o2", roles: ["investigator"] })
    const member = s.createUser({ username: "m2", roles: ["analyst"] })
    const c = s.createCase(owner.id, { name: "BEC" })
    s.addCaseMember(owner.id, c.id, member.id, "analyst")
    s.setUserStatus(orgAdmin.id, member.id, "disabled")

    expect(() => s.authorizeCase(member.id, c.id, "case:view")).toThrow(/disabled/)
  })

  it("unknown case / unknown user fail closed with structured denial", () => {
    const s = svc()
    const u = s.createUser({ username: "u3", roles: ["org_admin"] })
    expect(() => s.authorizeCase(u.id, "case-nope", "case:view")).toThrow(/unknown case/)
    expect(() => s.authorizeCase("usr-nope", "case-nope", "case:view")).toThrow(/unknown user/)
  })

  it("listCasesForUser only returns authorized cases", () => {
    const s = svc()
    const a = s.createUser({ username: "la", roles: ["investigator"] })
    const b = s.createUser({ username: "lb", roles: ["analyst"] })
    const c1 = s.createCase(a.id, { name: "A-case" })
    const c2 = s.createCase(a.id, { name: "B-hidden" })
    s.addCaseMember(a.id, c1.id, b.id, "analyst")

    const visible = s.listCasesForUser(b.id).map((x) => x.id)
    expect(visible).toContain(c1.id)
    expect(visible).not.toContain(c2.id)
    expect(visible.length).toBe(1)
  })
})

describe("Global authorization", () => {
  it("role gates global operations", () => {
    const s = svc()
    const admin = s.createUser({ username: "ga", roles: ["org_admin"] })
    const analyst = s.createUser({ username: "gl", roles: ["analyst"] })
    expect(() => s.setUserStatus(admin.id, analyst.id, "disabled")).not.toThrow()
    expect(() => s.setUserStatus(analyst.id, admin.id, "disabled")).toThrow(AuthorizationDeniedError)
  })
})

describe("Role type integrity", () => {
  it("covers all six roles in the matrix", () => {
    const roles: Role[] = ["viewer", "analyst", "investigator", "case_manager", "security_admin", "org_admin"]
    for (const r of roles) expect(ROLE_MATRIX_HAS(r)).toBe(true)
  })
})

function ROLE_MATRIX_HAS(r: Role): boolean {
  return Object.keys(require("../src/rbac").ROLE_PERMISSIONS as Record<string, string[]>).includes(r)
}
