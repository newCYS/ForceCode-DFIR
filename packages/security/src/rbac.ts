/**
 * ForceCode DFIR — RBAC, teams/organizations and case-level authorization.
 *
 * Authorization is enforced SERVER/SERVICE-SIDE through AuthorizationService.
 * Frontend/TUI visibility is never a control. Default posture: a user has
 * access to NO cases unless explicitly granted (deny-by-default).
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "fs"
import { dirname, join } from "path"

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

export type Role = "viewer" | "analyst" | "investigator" | "case_manager" | "security_admin" | "org_admin"

export const ROLES: readonly Role[] = ["viewer", "analyst", "investigator", "case_manager", "security_admin", "org_admin"]

/** Permissions that matter to DFIR workflows. Role → permission set. */
export type Permission =
  | "case:view"
  | "finding:view"
  | "report:view"
  | "evidence:analyze"
  | "tool:execute"
  | "finding:create"
  | "note:add"
  | "action:approve"
  | "investigation:manage"
  | "case:manage_members"
  | "case:manage_metadata"
  | "custody:write"
  | "policy:manage_security"
  | "user:manage"
  | "team:manage"

const VIEWER: Permission[] = ["case:view", "finding:view", "report:view"]
const ANALYST: Permission[] = [...VIEWER, "evidence:analyze", "tool:execute", "finding:create", "note:add"]
const INVESTIGATOR: Permission[] = [...ANALYST, "action:approve", "investigation:manage"]
const CASE_MANAGER: Permission[] = [...VIEWER, "case:manage_members", "case:manage_metadata", "investigation:manage"]
const SECURITY_ADMIN: Permission[] = [...INVESTIGATOR, "policy:manage_security", "case:view"] // security admins retain global read visibility of security config, not case content
const ORG_ADMIN: Permission[] = Array.from(new Set([...CASE_MANAGER, ...SECURITY_ADMIN, "user:manage", "team:manage", "custody:write", "case:view"]))

export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  viewer: VIEWER,
  analyst: ANALYST,
  investigator: INVESTIGATOR,
  case_manager: CASE_MANAGER,
  security_admin: SECURITY_ADMIN,
  org_admin: ORG_ADMIN,
}

export function roleHas(role: Role, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role].includes(permission)
}

export interface User {
  id: string
  username: string
  displayName?: string
  email?: string
  status: "active" | "disabled"
  roles: Role[]
  authIdentity?: { provider: string; subject: string }
  createdAt: string
  updatedAt: string
}

export interface Team {
  id: string
  organizationId: string
  name: string
  memberIds: string[]
  /** Team-level role assignments (role applies when acting via this team). */
  memberRoles: Record<string, Role>
  createdAt: string
}

export interface Organization {
  id: string
  name: string
  teamIds: string[]
  createdAt: string
}

export type CaseRole = Role

export interface CaseRecord {
  id: string
  name: string
  ownerUserId: string
  /** Explicit per-user grants. Owners implicitly hold org-wide-effective rights. */
  members: Record<string, CaseRole>
  /** Team IDs whose members receive the `teamDefaultRole` on this case. */
  teamIds: string[]
  teamDefaultRole?: CaseRole
  accessPolicy: "members_only" | "organization"
  createdAt: string
  updatedAt: string
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

export interface SecurityStoreData {
  users: Record<string, User>
  organizations: Record<string, Organization>
  teams: Record<string, Team>
  cases: Record<string, CaseRecord>
}

export interface SecurityStore {
  load(): SecurityStoreData
  save(data: SecurityStoreData): void
}

export class InMemorySecurityStore implements SecurityStore {
  data: SecurityStoreData = { users: {}, organizations: {}, teams: {}, cases: {} }
  load(): SecurityStoreData {
    return this.data
  }
  save(_data: SecurityStoreData): void {
    /* in-memory */
  }
}

export class JsonFileSecurityStore implements SecurityStore {
  constructor(readonly filePath: string) {}
  load(): SecurityStoreData {
    if (!existsSync(this.filePath)) return { users: {}, organizations: {}, teams: {}, cases: {} }
    return JSON.parse(readFileSync(this.filePath, "utf-8")) as SecurityStoreData
  }
  save(data: SecurityStoreData): void {
    mkdirSync(dirname(this.filePath), { recursive: true })
    writeFileSync(this.filePath, JSON.stringify(data, null, 2))
  }
}

/** Default store location: ~/.forcecode/security/rbac.json */
export function defaultSecurityStore(): JsonFileSecurityStore {
  const home = process.env.USERPROFILE || process.env.HOME || "."
  return new JsonFileSecurityStore(join(home, ".forcecode", "security", "rbac.json"))
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

export class AuthorizationDeniedError extends Error {
  constructor(
    readonly userId: string,
    readonly permission: string,
    readonly resource: string,
    readonly reason: string,
  ) {
    super(`authorization denied for user '${userId}': missing '${permission}' on ${resource} (${reason})`)
    this.name = "AuthorizationDeniedError"
  }
}

let idCounter = 0
function genId(prefix: string): string {
  idCounter++
  return `${prefix}-${Date.now().toString(36)}-${idCounter.toString(36)}`
}

/**
 * Central authorization service. Every sensitive operation MUST call
 * `authorizeCase` / `authorizeGlobal`; there is no other enforcement path.
 */
export class AuthorizationService {
  constructor(private readonly store: SecurityStore = defaultSecurityStore()) {}

  get data(): SecurityStoreData {
    return this.store.load()
  }

  // -- Users ---------------------------------------------------------------

  createUser(init: { username: string; displayName?: string; email?: string; roles?: Role[]; authIdentity?: User["authIdentity"] }): User {
    const data = this.data
    const now = new Date().toISOString()
    if (Object.values(data.users).some((u) => u.username === init.username)) {
      throw new Error(`username '${init.username}' already exists`)
    }
    const user: User = {
      id: genId("usr"),
      username: init.username,
      displayName: init.displayName,
      email: init.email,
      status: "active",
      roles: init.roles ?? ["viewer"],
      authIdentity: init.authIdentity,
      createdAt: now,
      updatedAt: now,
    }
    data.users[user.id] = user
    this.store.save(data)
    return user
  }

  getUser(idOrName: string): User | undefined {
    const data = this.data
    return data.users[idOrName] ?? Object.values(data.users).find((u) => u.username === idOrName)
  }

  setUserStatus(actorId: string, userId: string, status: User["status"]): void {
    this.authorizeGlobal(actorId, "user:manage")
    const data = this.data
    const user = data.users[userId]
    if (!user) throw new Error(`user ${userId} not found`)
    user.status = status
    user.updatedAt = new Date().toISOString()
    this.store.save(data)
  }

  // -- Org / teams -----------------------------------------------------------

  createOrganization(actorId: string, name: string): Organization {
    this.authorizeGlobal(actorId, "team:manage")
    const data = this.data
    const org: Organization = { id: genId("org"), name, teamIds: [], createdAt: new Date().toISOString() }
    data.organizations[org.id] = org
    this.store.save(data)
    return org
  }

  createTeam(actorId: string, organizationId: string, name: string, memberIds: string[] = []): Team {
    this.authorizeGlobal(actorId, "team:manage")
    const data = this.data
    if (!data.organizations[organizationId]) throw new Error(`organization ${organizationId} not found`)
    const team: Team = {
      id: genId("team"),
      organizationId,
      name,
      memberIds,
      memberRoles: {},
      createdAt: new Date().toISOString(),
    }
    data.teams[team.id] = team
    data.organizations[organizationId].teamIds.push(team.id)
    this.store.save(data)
    return team
  }

  addTeamMember(actorId: string, teamId: string, userId: string, role: Role = "analyst"): void {
    this.authorizeGlobal(actorId, "team:manage")
    const data = this.data
    const team = data.teams[teamId]
    if (!team) throw new Error(`team ${teamId} not found`)
    if (!data.users[userId]) throw new Error(`user ${userId} not found`)
    if (!team.memberIds.includes(userId)) team.memberIds.push(userId)
    team.memberRoles[userId] = role
    this.store.save(data)
  }

  // -- Cases -----------------------------------------------------------------

  createCase(actorId: string, init: { name: string; accessPolicy?: CaseRecord["accessPolicy"] }): CaseRecord {
    const actor = this.requireActiveUser(actorId)
    const data = this.data
    const now = new Date().toISOString()
    const record: CaseRecord = {
      id: genId("case"),
      name: init.name,
      ownerUserId: actor.id,
      members: { [actor.id]: highestRole(actor) },
      teamIds: [],
      accessPolicy: init.accessPolicy ?? "members_only",
      createdAt: now,
      updatedAt: now,
    }
    data.cases[record.id] = record
    this.store.save(data)
    return record
  }

  /**
   * THE case-level gate. Deny-by-default:
   *  - org_admin / security_admin do NOT automatically read case content
   *    (only `case:view`-scoped global roles see everything, and even then
   *    modification still requires explicit membership or ownership).
   *  - membership, ownership or matching team grant is required.
   * Throws AuthorizationDeniedError on any failure — callers never branch on
   * booleans, they let it propagate (fail closed).
   */
  authorizeCase(userId: string, caseId: string, permission: Permission): EffectiveGrant {
    const data = this.data
    const user = data.users[userId]
    const record = data.cases[caseId]
    if (!user) throw new AuthorizationDeniedError(userId, permission, `case:${caseId}`, "unknown user")
    if (user.status !== "active") throw new AuthorizationDeniedError(userId, permission, `case:${caseId}`, "user disabled")
    if (!record) throw new AuthorizationDeniedError(userId, permission, `case:${caseId}`, "unknown case")

    const reason = this.caseGrant(user, record, permission)
    if (!reason) {
      throw new AuthorizationDeniedError(userId, permission, `case:${caseId}`, "no membership or role grant")
    }
    if (!roleHas(reason.role, permission)) {
      throw new AuthorizationDeniedError(userId, permission, `case:${caseId}`, `role '${reason.role}' lacks permission`)
    }
    return reason
  }

  private caseGrant(user: User, record: CaseRecord, _permission: Permission): EffectiveGrant | undefined {
    if (record.ownerUserId === user.id) {
      // Owners hold a case_manager floor so they can always administer their
      // own case; analytical rights still come from their assigned roles.
      const best = highestRole(user)
      const floor: Role = ROLE_PERMISSIONS[best].includes("case:manage_members") ? best : "case_manager"
      const effective = ORDER.indexOf(best) >= ORDER.indexOf(floor) ? best : floor
      return { role: effective, via: "owner" }
    }
    const memberRole = record.members[user.id]
    if (memberRole) return { role: memberRole, via: "member" }
    for (const teamId of record.teamIds) {
      const team = this.data.teams[teamId]
      if (team?.memberIds.includes(user.id)) {
        const teamRole = team.memberRoles[user.id] ?? record.teamDefaultRole
        if (teamRole) return { role: teamRole, via: `team:${team.name}` }
        if (record.teamDefaultRole) return { role: record.teamDefaultRole, via: `team:${team.name}` }
      }
    }
    if (record.accessPolicy === "organization") {
      // Organization-visible cases grant the user's own global role floor but
      // only for read-class permissions; writes still need explicit grants.
      const floor = highestRole(user)
      if (ROLE_PERMISSIONS[floor].some((p) => p === "case:view")) return { role: "viewer", via: "organization_policy" }
    }
    return undefined
  }

  listCasesForUser(userId: string): CaseRecord[] {
    const data = this.data
    const user = data.users[userId]
    if (!user) return []
    return Object.values(data.cases).filter((c) => {
      try {
        this.authorizeCase(userId, c.id, "case:view")
        return true
      } catch {
        return false
      }
    })
  }

  addCaseMember(actorId: string, caseId: string, userId: string, role: CaseRole): void {
    this.assertCaseManagement(actorId, caseId)
    const data = this.data
    const record = data.cases[caseId]
    if (!data.users[userId]) throw new Error(`user ${userId} not found`)
    record.members[userId] = role
    record.updatedAt = new Date().toISOString()
    this.store.save(data)
  }

  removeCaseMember(actorId: string, caseId: string, userId: string): void {
    this.assertCaseManagement(actorId, caseId)
    const data = this.data
    const record = data.cases[caseId]
    delete record.members[userId]
    record.updatedAt = new Date().toISOString()
    this.store.save(data)
  }

  attachTeamToCase(actorId: string, caseId: string, teamId: string, defaultRole: CaseRole = "analyst"): void {
    this.assertCaseManagement(actorId, caseId)
    const data = this.data
    const record = data.cases[caseId]
    if (!data.teams[teamId]) throw new Error(`team ${teamId} not found`)
    if (!record.teamIds.includes(teamId)) record.teamIds.push(teamId)
    record.teamDefaultRole = defaultRole
    record.updatedAt = new Date().toISOString()
    this.store.save(data)
  }

  private assertCaseManagement(actorId: string, caseId: string): EffectiveGrant {
    // Either explicit case management rights on THIS case...
    try {
      return this.authorizeCase(actorId, caseId, "case:manage_members")
    } catch {
      // ...or a global user-management grant (org admin managing any case).
      this.authorizeGlobal(actorId, "user:manage")
      // Global admins manage metadata/membership but still never silently gain
      // evidence-analysis rights on the case itself.
      return { role: "case_manager", via: "global_admin" }
    }
  }

  // -- Global permissions ------------------------------------------------------

  authorizeGlobal(userId: string, permission: Permission): void {
    const user = this.data.users[userId]
    if (!user) throw new AuthorizationDeniedError(userId, permission, "global", "unknown user")
    if (user.status !== "active") throw new AuthorizationDeniedError(userId, permission, "global", "user disabled")
    if (!user.roles.some((r) => roleHas(r, permission))) {
      throw new AuthorizationDeniedError(userId, permission, "global", `roles [${user.roles.join(",")}] lack permission`)
    }
  }

  requireActiveUser(userId: string): User {
    const user = this.data.users[userId]
    if (!user) throw new AuthorizationDeniedError(userId, "any", "user", "unknown user")
    if (user.status !== "active") throw new AuthorizationDeniedError(userId, "any", "user", "user disabled")
    return user
  }
}

export interface EffectiveGrant {
  role: Role
  via: string
}

const ORDER: Role[] = ["viewer", "analyst", "investigator", "case_manager", "security_admin", "org_admin"]

function highestRole(user: User): Role {
  let best: Role = "viewer"
  for (const r of user.roles) if (ORDER.indexOf(r) > ORDER.indexOf(best)) best = r
  return best
}
