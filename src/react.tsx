import { createContext, useContext, useMemo, type ReactNode } from "react";
import type { PortalId } from "@manacommunityapp/types";
import { evaluatePortalAccess, type AccessDecision, type AccessSubject, type PortalAccessRule } from "./access";

const PortalAccessContext = createContext<AccessDecision | null>(null);

export interface PortalAccessProviderProps {
  portal: PortalId;
  subject: AccessSubject | null | undefined;
  /** Optional route or feature rule; omitted providers use the portal default. */
  rule?: PortalAccessRule;
  children: ReactNode;
  /** Rendered while access is being verified (e.g. permissions not loaded yet). */
  fallback?: ReactNode;
  /** Rendered when the account is not authorised for this workspace. */
  denied?: (decision: Extract<AccessDecision, { allowed: false }>) => ReactNode;
  /** Optional listener for denial telemetry/logging. */
  onDecision?: (decision: AccessDecision) => void;
}

/**
 * Guards a portal workspace using the shared access rules.
 * Children are only mounted when the decision is `allowed`.
 */
export function PortalAccessProvider({
  portal,
  subject,
  rule,
  children,
  fallback = null,
  denied,
  onDecision,
}: PortalAccessProviderProps) {
  const decision = useMemo(() => {
    const result = evaluatePortalAccess(portal, subject, rule);
    onDecision?.(result);
    return result;
  }, [portal, subject, rule, onDecision]);

  if (!decision.allowed) {
    if (decision.reason === "not_ready" || decision.reason === "unauthenticated") {
      return <>{fallback}</>;
    }
    if (denied) return <>{denied(decision)}</>;
    return (
      <div role="alert" data-mana-portal-denied={decision.reason}>
        {decision.message}
      </div>
    );
  }

  return <PortalAccessContext.Provider value={decision}>{children}</PortalAccessContext.Provider>;
}

export function usePortalAccess(): AccessDecision {
  const decision = useContext(PortalAccessContext);
  if (!decision) {
    throw new Error("usePortalAccess must be used inside <PortalAccessProvider>.");
  }
  return decision;
}
