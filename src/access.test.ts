import { describe, expect, it } from "vitest";
import {
  assertPortalAccess,
  canAccessPortal,
  canManageHealthcare,
  evaluatePortalAccess,
  hasAnyPermission,
  hasPermission,
  PortalAccessDeniedError,
  RESIDENT_MARKETPLACE_ACCESS_RULE,
  type AccessSubject,
} from "./access";

const base: AccessSubject = {
  userId: "u-1",
  role: "MEMBER",
  roles: ["MEMBER"],
  permissions: [],
  enabledModules: ["COMMUNITY_FEED", "NOTICES", "MARKETPLACE"],
  communityId: 10,
  status: "ACTIVE",
};

describe("@manacommunityapp/auth-sdk portal access", () => {
  it("rejects unauthenticated subjects", () => {
    const decision = evaluatePortalAccess("resident", null);
    expect(decision).toMatchObject({ allowed: false, reason: "unauthenticated" });
  });

  it("rejects blocked accounts across all portals", () => {
    const subject = { ...base, role: "SUPER_ADMIN", status: "SUSPENDED" };
    const decision = evaluatePortalAccess("super-admin", subject);
    expect(decision).toMatchObject({ allowed: false, reason: "account_inactive" });
  });

  it("allows any active member with a community into the resident portal", () => {
    const decision = evaluatePortalAccess("resident", base);
    expect(decision).toMatchObject({ allowed: true, portal: "resident", matchedBy: "any_authenticated" });
  });

  it("requires community context for the resident portal", () => {
    const decision = evaluatePortalAccess("resident", { ...base, communityId: null });
    expect(decision).toMatchObject({ allowed: false, reason: "community_required" });
  });

  it("requires the marketplace module and route permission for resident marketplace access", () => {
    const marketplaceUser = { ...base, permissions: ["View Marketplace"] };
    expect(evaluatePortalAccess("resident", marketplaceUser, RESIDENT_MARKETPLACE_ACCESS_RULE)).toMatchObject({
      allowed: true,
      matchedBy: "permission",
    });
    expect(evaluatePortalAccess("resident", { ...marketplaceUser, enabledModules: undefined }, RESIDENT_MARKETPLACE_ACCESS_RULE)).toMatchObject({
      allowed: false,
      reason: "not_ready",
    });
    expect(evaluatePortalAccess("resident", { ...marketplaceUser, enabledModules: ["NOTICES"] }, RESIDENT_MARKETPLACE_ACCESS_RULE)).toMatchObject({
      allowed: false,
      reason: "module_disabled",
    });
    expect(evaluatePortalAccess("resident", { ...marketplaceUser, permissions: [] }, RESIDENT_MARKETPLACE_ACCESS_RULE)).toMatchObject({
      allowed: false,
      reason: "role_or_permission_required",
    });
    const platformAdmin: AccessSubject = { ...base, role: "SUPER_ADMIN", roles: ["SUPER_ADMIN"], communityId: null, enabledModules: undefined };
    expect(evaluatePortalAccess("resident", platformAdmin, RESIDENT_MARKETPLACE_ACCESS_RULE)).toMatchObject({
      allowed: true,
      matchedBy: "super_admin",
    });
    expect(evaluatePortalAccess("resident", { ...platformAdmin, communityId: 10, enabledModules: ["NOTICES"] }, RESIDENT_MARKETPLACE_ACCESS_RULE)).toMatchObject({
      allowed: false,
      reason: "module_disabled",
    });
    expect(evaluatePortalAccess("resident", { ...platformAdmin, communityId: 10, enabledModules: ["MARKETPLACE"] }, RESIDENT_MARKETPLACE_ACCESS_RULE)).toMatchObject({
      allowed: true,
      matchedBy: "role",
    });
  });

  it("allows super admin break-glass access to every portal", () => {
    const subject: AccessSubject = { userId: "root", role: "ROLE_SUPER_ADMIN", status: "ACTIVE" };
    for (const portal of ["resident", "super-admin", "vendor", "sports", "healthcare", "service-provider", "operations"] as const) {
      expect(evaluatePortalAccess(portal, subject)).toMatchObject({ allowed: true, matchedBy: "super_admin" });
    }
  });

  it("gates community-admin by role/permission and enabled module", () => {
    const admin: AccessSubject = {
      ...base,
      role: "COMMUNITY_ADMIN",
      roles: ["COMMUNITY_ADMIN"],
      enabledModules: ["ADMIN_HUB", "COMMUNITY_MGMT"],
    };
    expect(evaluatePortalAccess("community-admin", admin)).toMatchObject({ allowed: true, matchedBy: "role" });

    expect(evaluatePortalAccess("community-admin", { ...admin, enabledModules: ["NOTICES"] })).toMatchObject({
      allowed: false,
      reason: "module_disabled",
    });
    // Undefined modules mean the server has not answered yet -> never fail open.
    expect(evaluatePortalAccess("community-admin", { ...admin, enabledModules: undefined })).toMatchObject({
      allowed: false,
      reason: "not_ready",
    });
  });

  it("requires a selected community in the community-admin portal, including for platform admins", () => {
    const platformAdmin: AccessSubject = {
      ...base,
      role: "SUPER_ADMIN",
      roles: ["SUPER_ADMIN"],
      communityId: null,
      enabledModules: ["ADMIN_HUB"],
    };
    expect(evaluatePortalAccess("community-admin", platformAdmin)).toMatchObject({
      allowed: false,
      reason: "community_required",
    });
    expect(evaluatePortalAccess("community-admin", { ...platformAdmin, communityId: 10 })).toMatchObject({
      allowed: true,
      matchedBy: "role",
    });
  });

  it("allows vendor portal access by role or by vendor permission", () => {
    expect(evaluatePortalAccess("vendor", { ...base, role: "VENDOR", roles: ["VENDOR"] })).toMatchObject({
      allowed: true,
      matchedBy: "role",
    });
    expect(
      evaluatePortalAccess("vendor", { ...base, role: "USER", roles: ["USER"], permissions: ["View Commerce Orders"] }),
    ).toMatchObject({ allowed: true, matchedBy: "permission" });
    expect(evaluatePortalAccess("vendor", base)).toMatchObject({ allowed: false, reason: "role_or_permission_required" });
  });

  it("never grants permission-based access while permissions are unloaded", () => {
    const decision = evaluatePortalAccess("vendor", {
      ...base,
      role: "USER",
      roles: ["USER"],
      permissions: undefined,
    });
    expect(decision).toMatchObject({ allowed: false, reason: "not_ready" });
  });

  it("requires the SPORTS module for the sports portal", () => {
    const sportsAdmin: AccessSubject = {
      ...base,
      role: "SPORTS_ADMIN",
      roles: ["SPORTS_ADMIN"],
      enabledModules: ["SPORTS"],
    };
    expect(evaluatePortalAccess("sports", sportsAdmin)).toMatchObject({ allowed: true, matchedBy: "role" });
    expect(evaluatePortalAccess("sports", { ...sportsAdmin, enabledModules: ["MARKETPLACE"] })).toMatchObject({
      allowed: false,
      reason: "module_disabled",
    });
  });

  it("matches healthcare office access to backend roles, community and module", () => {
    const officeAdmin: AccessSubject = {
      ...base,
      role: "ADMIN",
      roles: ["ADMIN"],
      enabledModules: ["HEALTH"],
    };
    expect(evaluatePortalAccess("healthcare", officeAdmin)).toMatchObject({ allowed: true, matchedBy: "role" });
    expect(evaluatePortalAccess("healthcare", { ...officeAdmin, communityId: null })).toMatchObject({
      allowed: false,
      reason: "community_required",
    });
    expect(evaluatePortalAccess("healthcare", { ...officeAdmin, enabledModules: ["SPORTS"] })).toMatchObject({
      allowed: false,
      reason: "module_disabled",
    });
    for (const role of ["DOCTOR", "HOSPITAL_ADMIN", "HEALTHCARE_ADMIN"]) {
      expect(evaluatePortalAccess("healthcare", { ...officeAdmin, role, roles: [role] })).toMatchObject({
        allowed: false,
        reason: "role_or_permission_required",
      });
    }
  });

  it("opens healthcare to a role given a healthcare permission, and tells viewing from managing", () => {
    const desk: AccessSubject = { ...base, role: "CLINIC_DESK", roles: ["CLINIC_DESK"], enabledModules: ["HEALTH"] };
    const viewer = { ...desk, permissions: ["View Healthcare Admin"] };
    const manager = { ...desk, permissions: ["Manage Healthcare"] };
    for (const subject of [viewer, manager]) {
      expect(evaluatePortalAccess("healthcare", subject)).toMatchObject({ allowed: true, matchedBy: "permission" });
      expect(evaluatePortalAccess("healthcare", { ...subject, enabledModules: [] })).toMatchObject({ allowed: false, reason: "module_disabled" });
      expect(evaluatePortalAccess("healthcare", { ...subject, communityId: null })).toMatchObject({ allowed: false, reason: "community_required" });
    }
    expect(evaluatePortalAccess("healthcare", { ...desk, permissions: ["View Visitors"] })).toMatchObject({ allowed: false, reason: "role_or_permission_required" });
    expect([viewer, manager, { ...desk, role: "SOCIETY_ADMIN", roles: ["SOCIETY_ADMIN"], permissions: [] }].map(canManageHealthcare)).toEqual([false, true, true]);
  });

  it("opens workforce to a role given an HR permission", () => {
    for (const permission of ["View HRM", "Manage HRM"]) {
      expect(evaluatePortalAccess("workforce", { ...base, role: "PAYROLL_DESK", roles: ["PAYROLL_DESK"], permissions: [permission] }))
        .toMatchObject({ allowed: true, matchedBy: "permission" });
    }
  });

  it("allows security staff into operations", () => {
    const guard: AccessSubject = {
      ...base,
      role: "GUARD",
      roles: ["GUARD"],
      enabledModules: ["VISITORS", "GUARDS"],
    };
    expect(evaluatePortalAccess("operations", guard)).toMatchObject({ allowed: true, matchedBy: "role" });
    expect(evaluatePortalAccess("operations", { ...guard, enabledModules: ["NOTICES"] })).toMatchObject({
      allowed: false,
      reason: "module_disabled",
    });
  });

  it("exposes boolean and throwing helpers", () => {
    expect(canAccessPortal("resident", base)).toBe(true);
    expect(canAccessPortal("super-admin", base)).toBe(false);
    expect(() => assertPortalAccess("super-admin", base)).toThrow(PortalAccessDeniedError);
    expect(hasPermission(["a"], "a")).toBe(true);
    expect(hasPermission(undefined, "a")).toBe(false);
    expect(hasAnyPermission(["a", "b"], ["c", "b"])).toBe(true);
  });
});
