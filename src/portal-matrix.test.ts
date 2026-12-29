import { describe, expect, it } from 'vitest';
import { evaluatePortalAccess, type AccessSubject } from './access';
import type { PortalId } from '@manacommunityapp/types';

const workspaces: Array<[PortalId, string, string[]]> = [
  ['resident', 'MEMBER', []],
  ['community-admin', 'COMMUNITY_ADMIN', ['ADMIN_HUB']],
  ['vendor', 'VENDOR', []],
  ['sports', 'SPORTS_ADMIN', ['SPORTS']],
  ['healthcare', 'ADMIN', ['HEALTH']],
  ['service-provider', 'SERVICE_PROVIDER', ['SERVICE_PLATFORM']],
  ['operations', 'GUARD', ['VISITORS']],
  ['workforce', 'HR_EMPLOYEE', []],
  ['education', 'TEACHER', ['EDUCATION']],
  ['super-admin', 'SUPER_ADMIN', []],
];

describe.each(workspaces)('%s workspace access boundary', (portal, role, enabledModules) => {
  const subject: AccessSubject = {
    userId: 17, communityId: 7, status: 'ACTIVE', role, roles: [role],
    permissions: [], enabledModules,
  };

  it('allows its authorized account with loaded workspace context', () => {
    expect(evaluatePortalAccess(portal, subject).allowed).toBe(true);
  });

  it('denies an anonymous visitor', () => {
    expect(evaluatePortalAccess(portal, null)).toMatchObject({ allowed: false, reason: 'unauthenticated' });
  });

  it('denies suspended accounts even when they hold a platform admin role', () => {
    expect(evaluatePortalAccess(portal, {
      ...subject, role: 'SUPER_ADMIN', roles: ['SUPER_ADMIN'], status: 'SUSPENDED',
    })).toMatchObject({ allowed: false, reason: 'account_inactive' });
  });

  if (portal !== 'resident') {
    it('denies a resident account without workspace roles or permissions', () => {
      expect(evaluatePortalAccess(portal, { ...subject, role: 'MEMBER', roles: ['MEMBER'] }))
        .toMatchObject({ allowed: false, reason: 'role_or_permission_required' });
    });
  }

  if (enabledModules.length) {
    it('waits for modules and denies a disabled workspace module', () => {
      expect(evaluatePortalAccess(portal, { ...subject, enabledModules: undefined }))
        .toMatchObject({ allowed: false, reason: 'not_ready' });
      expect(evaluatePortalAccess(portal, { ...subject, enabledModules: [] }))
        .toMatchObject({ allowed: false, reason: 'module_disabled' });
    });
  }
});

/** What the backend grants these roles by default (PermissionConstants), limited to permissions that look like portal access. */
const everydayPermissions = [
  'View Vendor Management', 'View Visitors', 'Create Visitor Pass',
  'View Service Catalog', 'View Service Providers', 'Create Service Request', 'View Service Requests', 'View Work Orders',
  'View Sports Main', 'View Sports Menu', 'View Event Registrations', 'View Live Auction', 'View Teams Dashboard',
  'View Auction Configuration', 'View Auction Results', 'View Player Pool',
  'View Marketplace', 'View User Dashboard',
];
const everyModule = ['SPORTS', 'VISITORS', 'GUARDS', 'SAFETY', 'PARKING', 'HOME_SERVICES', 'SERVICE_PLATFORM'];

function decide(portal: PortalId, role: string, permissions: string[]) {
  return evaluatePortalAccess(portal, {
    userId: 17, communityId: 7, status: 'ACTIVE', role, roles: [role], permissions, enabledModules: everyModule,
  });
}

describe('workspaces residents must not enter with their default permissions', () => {
  it.each(['vendor', 'sports', 'operations', 'service-provider'] as const)('%s', (portal) => {
    for (const role of ['MEMBER', 'USER', 'RESIDENT', 'OWNER', 'TENANT', 'CASHIER']) {
      expect(decide(portal, role, everydayPermissions), role)
        .toMatchObject({ allowed: false, reason: 'role_or_permission_required' });
    }
  });

  it('allows sports admins and creators into the sports workspace', () => {
    expect(decide('sports', 'SPORTS_ADMIN', everydayPermissions).allowed).toBe(true);
    expect(decide('sports', 'MEMBER', ['Create/Edit Sports Main'])).toMatchObject({ matchedBy: 'permission' });
  });

  it('keeps sellers and vendor managers in the vendor workspace', () => {
    expect(decide('vendor', 'VENDOR', everydayPermissions).allowed).toBe(true);
    expect(decide('vendor', 'VENDOR_MANAGEMENT_ADMIN', ['Manage Vendors'])).toMatchObject({ matchedBy: 'permission' });
    expect(decide('vendor', 'STAFF', everydayPermissions).allowed).toBe(false);
  });

  it('keeps guards, desk staff and gate managers in the operations workspace', () => {
    for (const role of ['GUARD', 'SECURITY', 'SECURITY_GUARD', 'SECURITY_STAFF', 'STAFF']) {
      expect(decide('operations', role, []).allowed, role).toBe(true);
    }
    expect(decide('operations', 'VISITORS_ADMIN', ['Manage Gate'])).toMatchObject({ matchedBy: 'permission' });
  });

  it('keeps providers and workers in the service-provider workspace, and anyone granted "Manage Worker"', () => {
    for (const role of ['SERVICE_PROVIDER', 'WORKER', 'TECHNICIAN', 'VENDOR']) {
      expect(decide('service-provider', role, []).allowed, role).toBe(true);
    }
    expect(decide('service-provider', 'USER', ['Manage Worker'])).toMatchObject({ matchedBy: 'permission' });
  });

  it('allows HR, staff, and business accounts in workforce without requiring a society context', () => {
    for (const role of ['HR_EMPLOYEE', 'HR_ADMIN', 'HR_MANAGER', 'STAFF', 'ACCOUNTANT', 'VENDOR']) {
      expect(evaluatePortalAccess('workforce', {
        userId: 17, status: 'ACTIVE', role, roles: [role], permissions: [],
      }).allowed, role).toBe(true);
    }
    expect(evaluatePortalAccess('workforce', {
      userId: 17, status: 'ACTIVE', role: 'MEMBER', roles: ['MEMBER'], permissions: everydayPermissions,
    })).toMatchObject({ allowed: false, reason: 'role_or_permission_required' });
  });
});
