import {
  ADMIN_ROLES,
  MANAGE_COMMUNITIES,
  MANAGE_HEALTHCARE,
  MANAGE_HRM,
  MANAGE_ROLES,
  MANAGE_VENDORS,
  MANAGE_WORKER,
  PORTALS,
  ROLE_SPORTS_ADMIN,
  ROLE_SPORTS_VENDOR,
  ROLE_SUPER_ADMIN,
  ROLE_SOCIETY_ADMIN,
  ROLE_ESTATE_MANAGER,
  ROLE_FACILITY_ADMIN,
  ROLE_FACILITY_MANAGER,
  ROLE_MANAGER,
  ROLE_SERVICE_PROVIDER,
  ROLE_TECHNICIAN,
  ROLE_VENDOR,
  ROLE_VENDOR_ADMIN,
  ROLE_WORKER,
  ROLE_PRINCIPAL,
  ROLE_TEACHER,
  ROLE_STUDENT,
  ROLE_PARENT,
  ROLE_EDUCATION_ADMIN,
  SECURITY_DESK_ROLES,
  VIEW_ADMIN,
  VIEW_ADMIN_DASHBOARD,
  VIEW_EDUCATION,
  MANAGE_EDUCATION,
  VIEW_MARKETPLACE,
  VIEW_COMMERCE_ANALYTICS,
  VIEW_COMMERCE_INVENTORY,
  VIEW_COMMERCE_ORDERS,
  VIEW_COMMERCE_PRODUCTS,
  VIEW_COMMERCE_SETTLEMENTS,
  VIEW_EVENT_REGISTRATIONS,
  VIEW_GUARDS,
  VIEW_HEALTHCARE_ADMIN,
  VIEW_HRM,
  VIEW_LIVE_AUCTION,
  VIEW_PARKING,
  MANAGE_PARKING,
  VIEW_SAFETY,
  VIEW_SPORTS_MENU,
  CREATE_EDIT_SPORTS_MAIN,
  VIEW_TEAMS_DASHBOARD,
  MANAGE_GATE,
  WORKFORCE_ROLES,
  parseRoles,
  type PortalId,
} from "@manacommunityapp/types";

/**
 * The identity snapshot used for portal access decisions. It is intentionally
 * a structural subset of `StoredUser` so callers can pass the signed-in user
 * directly.
 */
export interface AccessSubject {
  userId?: string | number;
  role?: string | null;
  roles?: readonly string[] | null;
  permissions?: readonly string[] | null;
  enabledModules?: readonly string[] | null;
  communityId?: number | null;
  status?: string | null;
}

export interface PortalAccessRule {
  portal: PortalId;
  description: string;
  /** Any authenticated, active user may enter (subject to community/module gates). */
  allowAnyAuthenticated?: boolean;
  /** The user must have an active community/organisation context. */
  requireCommunity?: boolean;
  /** Match legacy admin gates that grant platform admins without a community a global bypass. */
  allowSuperAdminWithoutCommunity?: boolean;
  /** Passes when the user holds any of these roles. */
  anyRoles?: readonly string[];
  /** Passes when the user holds any of these permissions. */
  anyPermissions?: readonly string[];
  /** Community module gate: at least one listed module must be enabled. */
  anyModules?: readonly string[];
  /** Platform super admins get break-glass access (audited by the backend). */
  allowSuperAdmin?: boolean;
}

export type AccessDenialReason =
  | "unauthenticated"
  | "account_inactive"
  | "not_ready"
  | "module_disabled"
  | "community_required"
  | "role_or_permission_required";

export type AccessDecision =
  | {
      allowed: true;
      portal: PortalId;
      matchedBy: "super_admin" | "any_authenticated" | "role" | "permission";
    }
  | {
      allowed: false;
      portal: PortalId;
      reason: AccessDenialReason;
      message: string;
    };

const BLOCKED_STATUSES = new Set([
  "SUSPENDED",
  "INACTIVE",
  "BLOCKED",
  "DISABLED",
  "DELETED",
  "REJECTED",
  "BLACKLISTED",
]);

const COMMUNITY_ADMIN_ROLES = [
  ...ADMIN_ROLES,
  ROLE_SOCIETY_ADMIN,
  ROLE_ESTATE_MANAGER,
  ROLE_FACILITY_MANAGER,
  ROLE_FACILITY_ADMIN,
  ROLE_MANAGER,
];

const HEALTHCARE_OFFICE_ROLES = [...ADMIN_ROLES, ROLE_SOCIETY_ADMIN];

/**
 * Workspace access rules for every portal. Rule shape is evaluated in
 * `evaluatePortalAccess`; roles/permissions/modules are all evaluated against
 * server-reported values, never inferred from local storage.
 */
export const PORTAL_ACCESS_RULES: Record<PortalId, PortalAccessRule> = {
  resident: {
    portal: "resident",
    description: "Authenticated resident or member of a community.",
    allowAnyAuthenticated: true,
    requireCommunity: true,
  },
  "community-admin": {
    portal: "community-admin",
    description: "Community administrators and estate/facility managers.",
    requireCommunity: true,
    allowSuperAdmin: false,
    anyRoles: COMMUNITY_ADMIN_ROLES,
    anyPermissions: [VIEW_ADMIN, VIEW_ADMIN_DASHBOARD, MANAGE_COMMUNITIES, MANAGE_ROLES],
    anyModules: ["ADMIN_HUB", "COMMUNITY_MGMT"],
  },
  "super-admin": {
    portal: "super-admin",
    description: "Platform super administrators only.",
    anyRoles: [ROLE_SUPER_ADMIN],
  },
  vendor: {
    portal: "vendor",
    description: "Vendors, merchants and seller accounts, and the staff who manage them.",
    anyRoles: [ROLE_VENDOR, ROLE_VENDOR_ADMIN, ROLE_SPORTS_VENDOR],
    // Not "View Vendor Management": residents hold it by default.
    anyPermissions: [
      MANAGE_VENDORS,
      VIEW_COMMERCE_PRODUCTS,
      VIEW_COMMERCE_ORDERS,
      VIEW_COMMERCE_INVENTORY,
      VIEW_COMMERCE_SETTLEMENTS,
      VIEW_COMMERCE_ANALYTICS,
    ],
  },
  sports: {
    portal: "sports",
    description: "Sports administrators, academies, trainers and sports vendors.",
    anyRoles: [ROLE_SPORTS_ADMIN, ROLE_SPORTS_VENDOR],
    // Not "View Sports Main"/"View Sports Menu": residents hold them by default.
    anyPermissions: [
      CREATE_EDIT_SPORTS_MAIN,
      VIEW_EVENT_REGISTRATIONS,
      VIEW_LIVE_AUCTION,
      VIEW_TEAMS_DASHBOARD,
    ],
    anyModules: ["SPORTS"],
  },
  healthcare: {
    portal: "healthcare",
    description: "Community administrators, and staff given a healthcare permission.",
    requireCommunity: true,
    anyRoles: HEALTHCARE_OFFICE_ROLES,
    anyPermissions: [VIEW_HEALTHCARE_ADMIN, MANAGE_HEALTHCARE],
    anyModules: ["HEALTH"],
  },
  "service-provider": {
    portal: "service-provider",
    description: "Local service businesses, technicians and workers.",
    anyRoles: [ROLE_SERVICE_PROVIDER, ROLE_WORKER, ROLE_TECHNICIAN, ROLE_VENDOR, ROLE_VENDOR_ADMIN],
    // Not the service catalogue, request or work-order view permissions: residents hold them by default.
    anyPermissions: [MANAGE_WORKER],
    anyModules: ["HOME_SERVICES", "SERVICE_PLATFORM"],
  },
  operations: {
    portal: "operations",
    description: "Security, reception and field staff.",
    anyRoles: SECURITY_DESK_ROLES,
    // Not "View Visitors": residents hold it by default.
    anyPermissions: [
      MANAGE_GATE,
      VIEW_SAFETY,
      VIEW_GUARDS,
      VIEW_PARKING,
      MANAGE_PARKING,
    ],
    anyModules: ["VISITORS", "GUARDS", "SAFETY", "PARKING"],
  },
  workforce: {
    portal: "workforce",
    description: "Employees, managers, HR admins, business owners and workforce operators.",
    anyRoles: WORKFORCE_ROLES,
    anyPermissions: [VIEW_ADMIN, VIEW_ADMIN_DASHBOARD, MANAGE_WORKER, VIEW_HRM, MANAGE_HRM],
  },
  education: {
    portal: "education",
    description: "Schools, colleges, faculty, students and parents.",
    anyRoles: [...ADMIN_ROLES, ROLE_PRINCIPAL, ROLE_TEACHER, ROLE_STUDENT, ROLE_PARENT, ROLE_EDUCATION_ADMIN],
    anyPermissions: [VIEW_EDUCATION, MANAGE_EDUCATION],
    anyModules: ["EDUCATION", "ACADEMY"],
  },
};

export function getPortalAccessRule(portal: PortalId): PortalAccessRule {
  return PORTAL_ACCESS_RULES[portal];
}

/** Route-level resident marketplace check matching the legacy parent guard. */
export const RESIDENT_MARKETPLACE_ACCESS_RULE: PortalAccessRule = {
  portal: "resident",
  description: "Residents with marketplace permission in a community where the Marketplace module is enabled.",
  anyRoles: [ROLE_SUPER_ADMIN],
  anyPermissions: [VIEW_MARKETPLACE],
  anyModules: ["MARKETPLACE"],
  // Keep the module check ahead of the platform-admin role, as the legacy route does.
  allowSuperAdmin: false,
  allowSuperAdminWithoutCommunity: true,
};

function deny(portal: PortalId, reason: AccessDenialReason, message: string): AccessDecision {
  return { allowed: false, portal, reason, message };
}

/**
 * Evaluates whether `subject` may enter `portal`.
 *
 * Security invariants:
 * - Missing/unloaded server grants (`permissions` or `enabledModules` undefined)
 *   never grant access through the permission/module path.
 * - A blocked account is always rejected.
 * - Tenant module gates are enforced before role/permission entry.
 */
export function evaluatePortalAccess(
  portal: PortalId,
  subject: AccessSubject | null | undefined,
  rule: PortalAccessRule = PORTAL_ACCESS_RULES[portal],
): AccessDecision {
  if (!subject || subject.userId === undefined || subject.userId === null || subject.userId === "") {
    return deny(portal, "unauthenticated", "Sign in to continue.");
  }

  const status = (subject.status ?? "").trim().toUpperCase();
  if (status && BLOCKED_STATUSES.has(status)) {
    return deny(portal, "account_inactive", "This account is not active. Contact your administrator.");
  }

  const roles = parseRoles(subject.role, subject.roles);

  if (
    roles.includes(ROLE_SUPER_ADMIN)
    && (rule.allowSuperAdmin !== false || (rule.allowSuperAdminWithoutCommunity && !subject.communityId))
  ) {
    return { allowed: true, portal, matchedBy: "super_admin" };
  }

  if (rule.anyModules && rule.anyModules.length > 0) {
    if (!Array.isArray(subject.enabledModules)) {
      return deny(portal, "not_ready", "Verifying workspace modules. Please try again.");
    }
    const enabled = new Set(subject.enabledModules.map((m) => String(m).trim().toUpperCase()));
    const hasModule = rule.anyModules.some((m) => enabled.has(m.toUpperCase()));
    if (!hasModule) {
      const target =
        rule === PORTAL_ACCESS_RULES[portal]
          ? `The ${PORTALS[portal].name} workspace`
          : rule.anyModules.length === 1
            ? `The ${rule.anyModules[0].toLowerCase().replace(/_/g, " ")} feature`
            : `This ${PORTALS[portal].name} feature`;
      return deny(portal, "module_disabled", `${target} is not enabled for this organisation.`);
    }
  }

  if (rule.requireCommunity && (subject.communityId === undefined || subject.communityId === null)) {
    return deny(portal, "community_required", "Select a community to open this workspace.");
  }

  if (rule.allowAnyAuthenticated) {
    return { allowed: true, portal, matchedBy: "any_authenticated" };
  }

  const normalizedAnyRoles = (rule.anyRoles ?? []).map((r) => r.trim().toUpperCase().replace(/^ROLE_/, ""));
  if (normalizedAnyRoles.some((r) => roles.includes(r))) {
    return { allowed: true, portal, matchedBy: "role" };
  }

  const hasPermissionCriteria = Boolean(rule.anyPermissions && rule.anyPermissions.length > 0);
  if (hasPermissionCriteria) {
    if (!Array.isArray(subject.permissions)) {
      return deny(portal, "not_ready", "Verifying workspace access. Please try again.");
    }
    const held = new Set(subject.permissions);
    if (rule.anyPermissions!.some((p) => held.has(p))) {
      return { allowed: true, portal, matchedBy: "permission" };
    }
  }

  return deny(portal, "role_or_permission_required", `Your account does not have access to ${PORTALS[portal].name}.`);
}

export function canAccessPortal(portal: PortalId, subject: AccessSubject | null | undefined): boolean {
  return evaluatePortalAccess(portal, subject).allowed;
}

export class PortalAccessDeniedError extends Error {
  readonly decision: Extract<AccessDecision, { allowed: false }>;

  constructor(decision: Extract<AccessDecision, { allowed: false }>) {
    super(decision.message);
    this.name = "PortalAccessDeniedError";
    this.decision = decision;
  }
}

export function assertPortalAccess(portal: PortalId, subject: AccessSubject | null | undefined): void {
  const decision = evaluatePortalAccess(portal, subject);
  if (!decision.allowed) throw new PortalAccessDeniedError(decision);
}

/** Whether this person may change healthcare records, not only see them. The server applies the same rule. */
export function canManageHealthcare(subject: AccessSubject): boolean {
  return parseRoles(subject.role, subject.roles).some((role) => HEALTHCARE_OFFICE_ROLES.includes(role))
    || hasPermission(subject.permissions, MANAGE_HEALTHCARE);
}

export function hasPermission(permissions: readonly string[] | null | undefined, permission: string): boolean {
  return Array.isArray(permissions) && permissions.includes(permission);
}

export function hasAnyPermission(permissions: readonly string[] | null | undefined, candidates: readonly string[]): boolean {
  if (!Array.isArray(permissions) || candidates.length === 0) return false;
  return candidates.some((p) => permissions.includes(p));
}
