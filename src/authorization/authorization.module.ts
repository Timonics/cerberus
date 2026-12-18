import { Global, Module } from '@nestjs/common';
import { AuthenticationModule } from '../authentication/authentication.module';
import { AppsModule } from '../apps/apps.module';
import { JwtSignerService } from './infrastructure/crypto/jwt-signer.service';
import { JwtAuthGuard } from './interfaces/security/jwt-auth.guard';
import { ScopesGuard } from './interfaces/security/scopes.guard';
import { JoseRsaKeyPairGenerator } from './infrastructure/crypto/jose-rsa-key-pair-generator';
import { PrismaSigningKeyRepository } from './infrastructure/persistence/prisma-signing-key.repository';
import { GetJwksUseCase } from './application/use-cases/get-jwks.use-case';
import { IntrospectTokenUseCase } from './application/use-cases/introspect-token.use-case';
import { IssueAccessTokenUseCase } from './application/use-cases/issue-access-token.use-case';
import { IssueClientCredentialsAccessTokenUseCase } from './application/use-cases/issue-client-credentials-access-token.use-case';
import { RefreshTokenGrantUseCase } from './application/use-cases/refresh-token-grant.use-case';
import { RevokeTokenUseCase } from './application/use-cases/revoke-token.use-case';
import { RotateSigningKeyUseCase } from './application/use-cases/rotate-signing-key.use-case';
import { VerifyAccessTokenUseCase } from './application/use-cases/verify-access-token.use-case';
import { VerifyMfaPendingTokenUseCase } from './application/use-cases/verify-mfa-pending-token.use-case';
import { SigningKeyLifecycleService } from './application/services/signing-key-lifecycle.service';
import { PRIVATE_KEY_CIPHER } from './domain/ports/private-key-cipher.port';
import { AesGcmPrivateKeyCipher } from './infrastructure/crypto/aes-gcm-private-key-cipher';
import { SIGNING_KEY_REPOSITORY } from './domain/ports/signing-key.repository.port';
import { RSA_KEY_PAIR_GENERATOR } from './infrastructure/crypto/jose-rsa-key-pair-generator';
import {
  JwksController,
  OAuthController,
} from './interfaces/http/oauth.controller';
import { AuthorizationResolver } from './interfaces/graphql/authorization.resolver';

/**
 * Authorization bounded context — Nest wiring.
 *
 * Marked `@Global()` so `JwtSignerService` is injectable from anywhere
 * (the Identity / Authentication bounded contexts may want to verify
 * JWTs in V2). Use-cases are explicit exports.
 *
 * V1.6 (client_credentials grant): imports `AppsModule` + `IdentityModule`
 * to resolve `AppRepository` (for the App lookup by `client_id`) and
 * `OrganizationRepository` (for resolving `defaultOrgSlug` → tenant).
 * Both are `@Global()` already; the explicit imports surface the dep
 * at compile time. IdentityModule already imports AppsModule (it's
 * how app credentials work for the `X-Cerberus-App-Id` header), so we
 * declare the same dependency here without creating a cycle.
 *
 * `IssueAccessTokenUseCase` also injects `RecordAuditEventUseCase`
 * (Engagement) and `SERVICE_ENTITLEMENT_REPOSITORY` (Services). Both
 * come from `@Global()` modules and must NOT be imported here —
 * Engagement imports this module, so an explicit import would create
 * a cycle; the global registration resolves the providers instead.
 */
@Global()
@Module({
  imports: [AuthenticationModule, AppsModule],
  controllers: [OAuthController, JwksController],
  providers: [
    // Infrastructure
    PrismaSigningKeyRepository,
    JoseRsaKeyPairGenerator,
    JwtSignerService,
    SigningKeyLifecycleService,
    {
      provide: PRIVATE_KEY_CIPHER,
      useClass: AesGcmPrivateKeyCipher,
    },
    {
      provide: SIGNING_KEY_REPOSITORY,
      useClass: PrismaSigningKeyRepository,
    },
    {
      provide: RSA_KEY_PAIR_GENERATOR,
      useExisting: JoseRsaKeyPairGenerator,
    },

    // Use-cases
    IssueAccessTokenUseCase,
    IssueClientCredentialsAccessTokenUseCase,
    RefreshTokenGrantUseCase,
    IntrospectTokenUseCase,
    RevokeTokenUseCase,
    VerifyAccessTokenUseCase,
    VerifyMfaPendingTokenUseCase,
    GetJwksUseCase,
    RotateSigningKeyUseCase,

    // Guards (V1.5)
    JwtAuthGuard,
    ScopesGuard,

    // GraphQL resolver
    AuthorizationResolver,
  ],
  exports: [
    IssueAccessTokenUseCase,
    VerifyAccessTokenUseCase,
    VerifyMfaPendingTokenUseCase,
    GetJwksUseCase,
    JwtSignerService,
    SigningKeyLifecycleService,
    RotateSigningKeyUseCase,
    SIGNING_KEY_REPOSITORY,
    JwtAuthGuard,
    ScopesGuard,
  ],
})
export class AuthorizationModule {}
