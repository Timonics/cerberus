import { Module } from '@nestjs/common';
import { IdentityModule } from '../identity/identity.module';
import { EngagementModule } from '../engagement/engagement.module';
import { AdminDisableUserMfaUseCase } from './application/use-cases/admin-disable-user-mfa.use-case';
import { AdminSearchAuditLogUseCase } from './application/use-cases/admin-search-audit-log.use-case';
import { AdminGraphqlResolver } from './interfaces/graphql/admin.resolver';

/**
 * Organization administration: what an org's OWNER / ADMIN may do to
 * their OWN organization (look up a member, force-disable a member's
 * MFA, search the org's audit log), authenticated with their normal
 * user access token (`org:admin` scope).
 *
 * This is NOT the operator plane. Platform operators use admin API keys
 * on the admin listener (`AdminModule`, its own NestApplication), which
 * the public app never loads. This module is imported by the public
 * `AppModule` (for the GraphQL resolver) and by `AdminModule` (which
 * reuses the two use-cases for its operator routes).
 */
@Module({
  imports: [IdentityModule, EngagementModule],
  providers: [
    AdminDisableUserMfaUseCase,
    AdminSearchAuditLogUseCase,
    AdminGraphqlResolver,
  ],
  exports: [AdminDisableUserMfaUseCase, AdminSearchAuditLogUseCase],
})
export class OrgAdministrationModule {}
