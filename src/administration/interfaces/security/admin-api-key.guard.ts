import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { Request } from 'express';
import {
  VerifyAdminApiKeyResult,
  VerifyAdminApiKeyUseCase,
} from '../../application/use-cases/verify-admin-api-key.use-case';
import { DomainError } from '../../../shared/domain';
import { grantsPermission } from '../../domain/value-objects/admin-permission';
import { ADMIN_PERMISSION_KEY } from './require-admin-permission.decorator';

/** The authenticated admin key, as the guard attaches it to the request. */
export type AdminKeyPrincipal = VerifyAdminApiKeyResult;

export function adminKeyOf(req: Request): AdminKeyPrincipal {
  const key = (req as Request & { adminKey?: AdminKeyPrincipal }).adminKey;
  if (!key) {
    throw new DomainError('admin.auth.missing', 'No admin key on request');
  }
  return key;
}

/**
 * Authenticates `Authorization: Bearer <admin key>` and enforces the
 * route's `@RequireAdminPermission`. A route that declares no permission
 * is refused (fail closed).
 *
 *   * missing / malformed header → 401 `admin.auth.missing`
 *   * unknown key or wrong secret → 401 `admin.auth.invalid`
 *   * revoked / expired key → 401 `admin.api_key.revoked` / `.expired`
 *   * key without the permission → 403 `admin.permission_denied`
 *
 * Runs after `IpAllowlistGuard`.
 */
@Injectable()
export class AdminApiKeyGuard implements CanActivate {
  public constructor(
    private readonly verifyAdminApiKey: VerifyAdminApiKeyUseCase,
    private readonly reflector: Reflector,
  ) {}

  public async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<Request>();
    const token = /^Bearer\s+(\S+)\s*$/i.exec(
      req.headers.authorization ?? '',
    )?.[1];
    if (!token) {
      throw new DomainError(
        'admin.auth.missing',
        'Missing or malformed Authorization header on admin request',
      );
    }

    let principal: AdminKeyPrincipal | null;
    try {
      principal = await this.verifyAdminApiKey.execute({
        plaintextToken: token,
      });
    } catch (err) {
      if (err instanceof DomainError) throw err;
      throw new DomainError('admin.auth.invalid', 'Admin auth failed');
    }
    if (!principal) {
      throw new DomainError('admin.auth.invalid', 'Invalid admin API key');
    }

    const needed = this.reflector.getAllAndOverride<string | undefined>(
      ADMIN_PERMISSION_KEY,
      [context.getHandler(), context.getClass()],
    );
    if (!needed || !grantsPermission(principal.permissions, needed)) {
      throw new DomainError(
        'admin.permission_denied',
        needed
          ? `This admin key lacks the "${needed}" permission`
          : 'This admin route declares no permission',
        { needed: needed ?? null },
      );
    }

    (req as Request & { adminKey: AdminKeyPrincipal }).adminKey = principal;
    return true;
  }
}
