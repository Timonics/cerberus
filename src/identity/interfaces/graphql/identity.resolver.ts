import { Inject } from '@nestjs/common';
import { Args, Context, ID, Mutation, Query, Resolver } from '@nestjs/graphql';
import { AuthGuard } from '../../../graphql/guards/auth-guard.decorator';
import { CurrentUser } from '../../../graphql/graphql-context';
import {
  GqlBadRequestException,
  GqlUnauthenticatedException,
} from '../../../graphql/graphql-errors';
import { RegisterUserUseCase } from '../../application/use-cases/register-user.use-case';
import {
  CompleteMfaVerificationUseCase,
  MfaLockedError,
} from '../../application/use-cases/complete-mfa-verification.use-case';
import { VerifyAppApiKeyUseCase } from '../../../apps/application/use-cases/verify-app-api-key.use-case';
import { ChangePasswordUseCase } from '../../application/use-cases/change-password.use-case';
import { UpdateDisplayNameUseCase } from '../../application/use-cases/update-display-name.use-case';
import { EnableMfaUseCase } from '../../application/use-cases/enable-mfa.use-case';
import { ConfirmMfaEnrollmentUseCase } from '../../application/use-cases/confirm-mfa-enrollment.use-case';
import { ListSessionsUseCase } from '../../../authentication/application/use-cases/list-sessions.use-case';
import { RevokeSessionUseCase } from '../../../authentication/application/use-cases/revoke-session.use-case';
import { DisableMfaUseCase } from '../../application/use-cases/disable-mfa.use-case';
import { GetUserUseCase } from '../../application/use-cases/get-user.use-case';
import { CreateOwnOrganizationUseCase } from '../../application/use-cases/create-own-organization.use-case';
import { MFA_PENDING_TOKEN_TYPE } from '../../../authorization/domain/value-objects/token-types';
import {
  RegisterInput,
  ChangePasswordInput,
  UpdateDisplayNameInput,
  MfaCodeInput,
  VerifyMfaInput,
  EnableMfaInput,
  CreateOwnOrganizationInput,
} from '../../../graphql/models/inputs';

/**
 * Identity GraphQL resolver.
 *
 * Mirrors the REST `IdentityController`. Every method delegates to
 * the same use-cases the REST endpoints call.
 *
 * Auth: all methods except `register` and `health` require a valid
 * bearer token (decorated with `@AuthGuard({ scopes })`).
 */
@Resolver()
export class IdentityResolver {
  public constructor(
    @Inject(RegisterUserUseCase)
    private readonly registerUserUc: RegisterUserUseCase,
    @Inject(VerifyAppApiKeyUseCase)
    private readonly verifyAppApiKeyUc: VerifyAppApiKeyUseCase,
    @Inject(ChangePasswordUseCase)
    private readonly changePasswordUc: ChangePasswordUseCase,
    @Inject(UpdateDisplayNameUseCase)
    private readonly updateDisplayNameUc: UpdateDisplayNameUseCase,
    @Inject(EnableMfaUseCase) private readonly enableMfaUc: EnableMfaUseCase,
    @Inject(ConfirmMfaEnrollmentUseCase)
    private readonly confirmMfaUc: ConfirmMfaEnrollmentUseCase,
    @Inject(DisableMfaUseCase) private readonly disableMfaUc: DisableMfaUseCase,
    @Inject(GetUserUseCase) private readonly getUserUc: GetUserUseCase,
    @Inject(CreateOwnOrganizationUseCase)
    private readonly createOwnOrganizationUc: CreateOwnOrganizationUseCase,
    @Inject(CompleteMfaVerificationUseCase)
    private readonly completeMfaVerificationUc: CompleteMfaVerificationUseCase,
    @Inject(ListSessionsUseCase)
    private readonly listSessionsUc: ListSessionsUseCase,
    @Inject(RevokeSessionUseCase)
    private readonly revokeSessionUc: RevokeSessionUseCase,
  ) {}

  @Query(() => Boolean, { description: 'Unauthenticated liveness probe.' })
  public health(): boolean {
    return true;
  }

  @AuthGuard({ scopes: ['auth:read'] })
  @Query(() => 'User', {
    description:
      'The currently-authenticated user. Returns the User aggregate, including organization and MFA status.',
  })
  public async me(@CurrentUser() user: { sub: string }) {
    const u = await this.getUserUc.execute({ userId: user.sub });
    return {
      id: u.userId,
      email: u.email,
      displayName: u.displayName,
      emailVerifiedAt: null, // not returned by GetUserUseCase today; add in V1.5
      createdAt: u.createdAt,
      mfaEnabled: u.mfaEnabled,
      role: u.role,
      organization: {
        id: u.organizationId,
        slug: '', // not returned by GetUserUseCase today; add in V1.5
        name: '',
      },
    };
  }

  @AuthGuard({ requireOrgAdmin: true })
  @Query(() => 'User', {
    nullable: true,
    description:
      "Look up a user by ID within the caller's organization. Requires org:admin scope (OWNER or ADMIN role). Returns null if the user does not exist or belongs to a different organization.",
  })
  public async getUser(
    @CurrentUser() user: { sub: string },
    @Args('id') id: string,
  ) {
    try {
      // V1.7 (audit H-2): org boundary. `org:admin` scopes the
      // caller to their own org — resolve both orgs and compare.
      // Cross-tenant lookups return null (indistinguishable from
      // "user does not exist", so the endpoint can't be used as a
      // cross-tenant user-enumeration oracle).
      const caller = await this.getUserUc.execute({ userId: user.sub });
      const u = await this.getUserUc.execute({ userId: id });
      if (u.organizationId !== caller.organizationId) return null;
      return {
        id: u.userId,
        email: u.email,
        displayName: u.displayName,
        emailVerifiedAt: null,
        createdAt: u.createdAt,
        mfaEnabled: u.mfaEnabled,
        role: u.role,
        organization: {
          id: u.organizationId,
          slug: '',
          name: '',
        },
      };
    } catch {
      return null;
    }
  }

  @Mutation(() => 'RegisterPayload', {
    description:
      'Register a new user. Open to unauthenticated callers. Auto-creates a personal organization when no slug is supplied and no email-domain matches.',
  })
  public async register(
    @Args('input') input: RegisterInput,
    @Context() gqlContext: { req: import('express').Request },
  ) {
    // REST/GraphQL parity: the REST controller binds registrations to
    // an app's default org via the X-Cerberus-App-Id /
    // X-Cerberus-App-Secret headers and FAILS CLOSED on bad
    // credentials. This resolver used to silently ignore the headers,
    // so bad app creds over GraphQL created personal-org users instead
    // of a 401. Mirror the controller: partial headers → 400-shaped
    // INPUT_INVALID; any verify failure → UNAUTHENTICATED (the
    // use-case already maps every failure mode to one uniform code so
    // app ids can't be enumerated).
    const headerVal = (v: string | string[] | undefined): string | undefined =>
      typeof v === 'string' && v.trim() ? v.trim() : undefined;
    const appId = headerVal(gqlContext.req.headers['x-cerberus-app-id']);
    const appSecret = headerVal(
      gqlContext.req.headers['x-cerberus-app-secret'],
    );
    if ((appId && !appSecret) || (!appId && appSecret)) {
      throw new GqlBadRequestException(
        'X-Cerberus-App-Id and X-Cerberus-App-Secret must be sent together',
      );
    }

    let appDefaultOrgSlug: string | null = null;
    if (appId && appSecret) {
      try {
        const verified = await this.verifyAppApiKeyUc.execute({
          appId,
          plaintextApiKey: appSecret,
        });
        appDefaultOrgSlug = verified?.defaultOrgSlug ?? null;
      } catch {
        throw new GqlUnauthenticatedException('App credentials are invalid');
      }
    }

    const result = await this.registerUserUc.execute({
      email: input.email,
      password: input.password,
      appDefaultOrgSlug,
      displayName: input.displayName ?? undefined,
    });
    return {
      userId: result.userId,
      email: result.email,
      organizationId: result.organizationId,
      organizationSlug: result.organizationSlug,
      autoCreatedOrg: result.autoCreatedOrg,
    };
  }

  @AuthGuard({ scopes: ['auth:write'] })
  @Mutation(() => 'CreateOwnOrganizationPayload', {
    description:
      'Create a new organization for the authenticated user. The caller becomes OWNER and their account moves into the new org (V1 is single-org-per-user, so they leave their previous org). Colleagues join through an app bound to the org; registering never joins an org by its slug. Fails with a conflict when the slug is already taken.',
  })
  public async createOwnOrganization(
    @CurrentUser() user: { sub: string },
    @Args('input') input: CreateOwnOrganizationInput,
  ) {
    const result = await this.createOwnOrganizationUc.execute({
      slug: input.slug,
      name: input.name,
      description: input.description ?? null,
      callerUserId: user.sub,
    });
    return {
      id: result.organization.id.value,
      slug: result.organization.slug.value,
      name: result.organization.name,
    };
  }

  @AuthGuard({ scopes: ['auth:write'] })
  @Mutation(() => Boolean, {
    description:
      "Change the authenticated user's password. Emits identity.password.changed; all the user's live sessions are revoked.",
  })
  public async changePassword(
    @CurrentUser() user: { sub: string },
    @Args('input') input: ChangePasswordInput,
  ): Promise<boolean> {
    await this.changePasswordUc.execute({
      userId: user.sub,
      currentPassword: input.currentPassword,
      newPassword: input.newPassword,
    });
    return true;
  }

  @AuthGuard({ scopes: ['auth:write'] })
  @Mutation(() => 'User', {
    description:
      "Update the authenticated user's display name. Pass `clearDisplayName: true` to remove it.",
  })
  public async updateDisplayName(
    @CurrentUser() user: { sub: string },
    @Args('input') input: UpdateDisplayNameInput,
  ) {
    if (input.displayName === undefined && input.clearDisplayName !== true) {
      throw new GqlBadRequestException(
        'displayName or clearDisplayName must be provided',
      );
    }
    const newName = input.clearDisplayName ? null : (input.displayName ?? null);
    await this.updateDisplayNameUc.execute({
      userId: user.sub,
      displayName: newName,
    });
    const u = await this.getUserUc.execute({ userId: user.sub });
    return {
      id: u.userId,
      email: u.email,
      displayName: u.displayName,
      emailVerifiedAt: null,
      createdAt: u.createdAt,
      mfaEnabled: u.mfaEnabled,
      role: u.role,
      organization: { id: u.organizationId, slug: '', name: '' },
    };
  }

  @AuthGuard({ scopes: ['auth:write'] })
  @Mutation(() => 'MfaEnrollment', {
    description:
      'Begin MFA enrollment. Requires the current password (fresh auth) — verified before the enrollment is created. Returns the TOTP secret and 10 recovery codes (each returned ONCE).',
  })
  public async enableMfa(
    @CurrentUser() user: { sub: string },
    @Args('input') input: EnableMfaInput,
  ) {
    const result = await this.enableMfaUc.execute({
      userId: user.sub,
      currentPassword: input.currentPassword,
    });
    return {
      secret: result.secret,
      otpauthUrl: result.otpAuthUrl,
      recoveryCodes: result.recoveryCodes,
    };
  }

  @AuthGuard({ scopes: ['auth:write'] })
  @Mutation(() => Boolean, {
    description: 'Confirm MFA enrollment with a 6-digit TOTP code.',
  })
  public async confirmMfaEnrollment(
    @CurrentUser() user: { sub: string },
    @Args('input') input: MfaCodeInput,
  ): Promise<boolean> {
    await this.confirmMfaUc.execute({
      userId: user.sub,
      code: input.code,
    });
    return true;
  }

  @AuthGuard({ scopes: ['auth:write'] })
  @Mutation(() => Boolean, {
    description:
      'Disable MFA entirely. Requires a valid TOTP code (prevents unauthorized disable).',
  })
  public async disableMfa(
    @CurrentUser() user: { sub: string },
    @Args('input') input: MfaCodeInput,
  ): Promise<boolean> {
    await this.disableMfaUc.execute({
      userId: user.sub,
      code: input.code,
    });
    return true;
  }

  @AuthGuard({ scopes: ['auth:write'], allowMfaPending: true })
  @Mutation(() => 'VerifyMfaResult', {
    description:
      'Verify a TOTP code or 10-character recovery code for a pending MFA login and complete it. Returns the matched type plus the real token pair — GraphQL parity with POST /v1/identity/mfa/verify.',
  })
  public async verifyMfa(
    @CurrentUser() user: { sub: string; typ: string | null; sid?: string },
    @Args('input') input: VerifyMfaInput,
  ) {
    // A pending token may only complete the session it was minted for.
    if (user.typ === MFA_PENDING_TOKEN_TYPE && user.sid !== input.sessionId) {
      throw new GqlUnauthenticatedException(
        'This MFA token belongs to a different session',
      );
    }
    try {
      const result = await this.completeMfaVerificationUc.execute({
        userId: user.sub,
        sessionId: input.sessionId,
        code: input.code,
      });
      // Map the domain's lowercase discriminator onto the SDL enum
      // names (no value-mapping in schema-first mode).
      return {
        matched: result.matched === 'totp' ? 'TOTP' : 'RECOVERY',
        accessToken: result.accessToken,
        refreshToken: result.refreshToken,
      };
    } catch (err) {
      if (err instanceof MfaLockedError) {
        // Mirrors the REST 401 identity.mfa.locked: the caller holds
        // valid credentials but the (user, session) pair is locked.
        throw new GqlUnauthenticatedException(err.message);
      }
      throw err;
    }
  }

  // ---------------------------------------------------------------------------
  // Sessions (V1.5)
  // ---------------------------------------------------------------------------

  @AuthGuard({ scopes: ['auth:read'] })
  @Query(() => '[Session!]!', {
    description: "List the calling user's active sessions.",
  })
  public async sessions(
    @CurrentUser() user: { sub: string },
  ): Promise<unknown[]> {
    const result = await this.listSessionsUc.execute({ userId: user.sub });
    return result.sessions.map((s) => ({
      id: s.sessionId,
      deviceLabel: s.deviceLabel,
      ipAddress: s.ipAddress,
      issuedAt: s.issuedAt.toISOString(),
      expiresAt: s.expiresAt.toISOString(),
      lastUsedAt: s.lastUsedAt ? s.lastUsedAt.toISOString() : null,
    }));
  }

  @AuthGuard({ scopes: ['auth:write'] })
  @Mutation(() => 'Boolean', {
    description:
      'Revoke a specific session by ID. Cross-user revoke is rejected.',
  })
  public async revokeSession(
    @CurrentUser() user: { sub: string },
    @Args('sessionId', { type: () => ID }) sessionId: string,
  ): Promise<boolean> {
    await this.revokeSessionUc.execute({
      sessionId,
      requesterUserId: user.sub,
    });
    return true;
  }
}
