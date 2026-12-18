import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { IsBoolean, IsOptional } from 'class-validator';
import type { Request } from 'express';
import { RotateSigningKeyUseCase } from '../../../authorization/application/use-cases/rotate-signing-key.use-case';
import { AdminApiKeyGuard, adminKeyOf } from '../security/admin-api-key.guard';
import { RequireAdminPermission } from '../security/require-admin-permission.decorator';
import { IpAllowlistGuard } from '../security/ip-allowlist.guard';

/** Body of POST /admin/keys/rotate. */
class RotateSigningKeyDto {
  @IsOptional()
  @IsBoolean()
  public compromised?: boolean;
}

/**
 * Operator endpoint to rotate the JWT signing key.
 *
 * V1.5: moved to the admin listener (port 3001) behind
 * `AdminApiKeyGuard` + `IpAllowlistGuard`. Previously this endpoint
 * was on the public listener with NO auth — anyone with network
 * access could rotate the key. That was a critical vulnerability
 * (see audit C1).
 *
 * Body `{ "compromised": true }` is the emergency rotation: the old key
 * (and any pre-published one) expires at once, so every token it signed
 * stops verifying. Without it, the old key is retired with the usual
 * grace. Scheduled rotation needs no call at all. Audited as
 * `authorization.signing_key.rotated`.
 */
@Controller('admin/keys')
@UseGuards(IpAllowlistGuard, AdminApiKeyGuard)
@RequireAdminPermission('signing-keys:rotate')
export class OAuthAdminController {
  public constructor(
    private readonly rotateSigningKeyUc: RotateSigningKeyUseCase,
  ) {}

  @Post('rotate')
  @HttpCode(HttpStatus.OK)
  public async rotate(
    @Body() body: RotateSigningKeyDto = {},
    @Req() req: Request,
  ) {
    const { adminKeyId } = adminKeyOf(req);
    const result = await this.rotateSigningKeyUc.execute({
      compromised: body.compromised === true,
      actor: `admin-key:${adminKeyId}`,
    });
    return { kid: result.kid, retiredKid: result.retiredKid };
  }
}
