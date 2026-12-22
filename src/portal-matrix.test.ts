import { describe, expect, it } from 'vitest';
import { evaluatePortalAccess, type AccessSubject } from './access';
import type { PortalId } from '@manacommunityapp/types';

const workspaces: Array<[PortalId, string, string[]]> = [
  ['resident', 'MEMBER', []],
  ['community-admin', 'COMMUNITY_ADMIN', ['ADMIN_HUB']],
  ['vendor', 'VENDOR', []],
  ['sports', 'SPORTS_ADMIN', ['SPORTS']],
  ['healthcare', 'DOCTOR', ['HEALTH']],
  ['service-provider', 'SERVICE_PROVIDER', ['SERVICE_PLATFORM']],
  ['operations', 'GUARD', ['VISITORS']],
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
