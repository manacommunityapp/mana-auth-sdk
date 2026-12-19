import { describe, expect, it } from "vitest";
import {
  assertPortalAccess,
  canAccessPortal,
  evaluatePortalAccess,
  hasAnyPermission,
  hasPermission,
  PortalAccessDeniedError,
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

describe("@mana/auth-sdk portal access", () => {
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

  it("allows super admin break-glass access to every portal", () => {
    const subject: AccessSubject = { userId: "root", role: "ROLE_SUPER_ADMIN", status: "ACTIVE" };
    for (const portal of ["resident", "community-admin", "super-admin", "vendor", "sports", "healthcare", "service-provider", "operations"] as const) {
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

  it("allows doctors into healthcare only when the HEALTH module is enabled", () => {
    const doctor: AccessSubject = {
      ...base,
      role: "DOCTOR",
      roles: ["DOCTOR"],
      enabledModules: ["HEALTH"],
    };
    expect(evaluatePortalAccess("healthcare", doctor)).toMatchObject({ allowed: true, matchedBy: "role" });
    expect(evaluatePortalAccess("healthcare", { ...doctor, enabledModules: ["SPORTS"] })).toMatchObject({
      allowed: false,
      reason: "module_disabled",
    });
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
