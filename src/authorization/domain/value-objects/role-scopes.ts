import type { RoleValue } from '../../../identity/domain/value-objects/role';
import { Scope } from './scope';

/**
 * Content scopes for resource servers that hold an organization's content
 * (e.g. calliope). They grant nothing outside the caller's own
 * organization — the resource server scopes every read/write to the
 * token's `org` claim — so being a member of the org is what earns them.
 *
 *   * `content:write` — create/update/delete content (calliope's write routes).
 */
export const CONTENT_SCOPES = ['content:write'] as const;

/**
 * The scopes a user token may carry for a given membership role — the
 * single source of truth for role-based scopes (IssueAccessTokenUseCase
 * intersects a caller's requested scopes with this list).
 *
 *   * no membership: `auth:read` only (manage your own account)
 *   * MEMBER: + `auth:write` + content scopes
 *   * ADMIN / OWNER: + `org:admin` + `introspect:read` (V1.7 audit fix #11:
 *     only admins may introspect arbitrary tokens)
 */
export function scopesForRole(role: RoleValue | null): ReadonlyArray<Scope> {
  const values: string[] = ['auth:read'];
  if (role !== null) {
    values.push('auth:write', ...CONTENT_SCOPES);
  }
  if (role === 'ADMIN' || role === 'OWNER') {
    values.push('org:admin', 'introspect:read');
  }
  return values.map((v) => Scope.create(v));
}
