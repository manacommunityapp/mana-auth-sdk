# @manacommunityapp/auth-sdk

Shared portal workspace access checks plus role/permission helpers for Mana
portals. Framework-agnostic access checks and RSA-OAEP password encryption, with an optional React binding.

```ts
import { evaluatePortalAccess, canAccessPortal } from "@manacommunityapp/auth-sdk";

const decision = evaluatePortalAccess("vendor", user);
if (!decision.allowed) {
  // decision.reason: unauthenticated | account_inactive | not_ready |
  //                  module_disabled | community_required |
  //                  role_or_permission_required
}
```

```tsx
import { PortalAccessProvider } from "@manacommunityapp/auth-sdk/react";

<PortalAccessProvider portal="community-admin" subject={user} fallback={<Spinner />}>
  <CommunityAdminApp />
</PortalAccessProvider>
```

## Security semantics

- Unknown permissions/modules (`undefined`) never grant access (`not_ready`).
- Blocked account statuses (`SUSPENDED`, `INACTIVE`, `BLOCKED`, …) are denied.
- Enabled-module gates are checked before role/permission entry.
- `SUPER_ADMIN` gets break-glass access; the backend must audit it.
- Client checks are UX and defense-in-depth; the backend remains authoritative.

Rules live in `src/access.ts` (`PORTAL_ACCESS_RULES`) and are covered by
`src/access.test.ts`. Healthcare and service-provider role names are
forward-looking and should be confirmed with backend owners.
