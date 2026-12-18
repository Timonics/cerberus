import {
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  UseGuards,
} from '@nestjs/common';
import { RegisterAppDto } from '../../../apps/interfaces/http/dto/apps.dto';
import { RegisterAppUseCase } from '../../../apps/application/use-cases/register-app.use-case';
import { RevokeAppUseCase } from '../../../apps/application/use-cases/revoke-app.use-case';
import { ListAppsUseCase } from '../../../apps/application/use-cases/list-apps.use-case';
import { App } from '../../../apps/domain/aggregates/app';
import { AdminApiKeyGuard } from '../security/admin-api-key.guard';
import { IpAllowlistGuard } from '../security/ip-allowlist.guard';
import { RequireAdminPermission } from '../security/require-admin-permission.decorator';

/** What operators see of an app: never a key hash or secret. */
export function appView(app: App, now = new Date()) {
  const key = app.currentKey;
  return {
    id: app.id,
    name: app.name,
    description: app.description,
    defaultOrgSlug: app.defaultOrgSlug,
    contactEmail: app.contactEmail,
    allowedScopes: app.allowedScopes,
    notes: app.notes,
    createdAt: app.createdAt.toISOString(),
    revokedAt: app.revokedAt?.toISOString() ?? null,
    currentKey: key
      ? {
          id: key.id,
          expiresAt: key.expiresAt.toISOString(),
          active: key.revokedAt === null && key.expiresAt > now,
        }
      : null,
  };
}

/**
 * Operator management of apps (`apps:manage`). This is where apps are
 * registered in production; the public `POST /v1/apps` is off there.
 *
 *   POST   /admin/apps       — register; returns the API key ONCE
 *   GET    /admin/apps       — list (live and revoked)
 *   DELETE /admin/apps/:id   — revoke (idempotent)
 */
@Controller('admin/apps')
@UseGuards(IpAllowlistGuard, AdminApiKeyGuard)
@RequireAdminPermission('apps:manage')
export class AppsAdminController {
  public constructor(
    private readonly registerAppUc: RegisterAppUseCase,
    private readonly revokeAppUc: RevokeAppUseCase,
    private readonly listAppsUc: ListAppsUseCase,
  ) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  public async register(
    @Body() body: RegisterAppDto,
    @Headers('idempotency-key') idempotencyKey?: string,
  ) {
    const { app, plaintextApiKey } = await this.registerAppUc.execute({
      name: body.name,
      description: body.description,
      defaultOrgSlug: body.defaultOrgSlug,
      contactEmail: body.contactEmail,
      notes: body.notes,
      ttlSeconds: body.ttlSeconds,
      initialScopes: body.initialScopes,
      idempotencyKey,
    });
    return {
      app: appView(app),
      // NULL on an idempotent replay: the key was only in the original 201.
      apiKey: plaintextApiKey,
      idempotentReplay: plaintextApiKey === null,
    };
  }

  @Get()
  public async list() {
    const now = new Date();
    const apps = await this.listAppsUc.execute();
    return { apps: apps.map((a) => appView(a, now)) };
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  public async revoke(@Param('id', ParseUUIDPipe) id: string): Promise<void> {
    await this.revokeAppUc.execute(id);
  }
}
