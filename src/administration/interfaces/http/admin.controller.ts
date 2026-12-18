import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import { Request } from 'express';
import {
  AdminAuditLogSearchQueryDto,
  AdminDisableUserMfaDto,
  AssignOrganizationOwnerDto,
  CreateOrganizationDto,
  IssueAdminApiKeyDto,
} from './dto/admin.dto';
import { RequireAdminPermission } from '../security/require-admin-permission.decorator';
import { adminKeyOf } from '../security/admin-api-key.guard';
import {
  ListAdminApiKeysUseCase,
  adminApiKeyView,
} from '../../application/use-cases/list-admin-api-keys.use-case';
import { AssignOrganizationOwnerUseCase } from '../../../identity/application/use-cases/assign-organization-owner.use-case';
import { IssueAdminApiKeyUseCase } from '../../application/use-cases/issue-admin-api-key.use-case';
import { RevokeAdminApiKeyUseCase } from '../../application/use-cases/revoke-admin-api-key.use-case';
import { AdminDisableUserMfaUseCase } from '../../application/use-cases/admin-disable-user-mfa.use-case';
import { AdminSearchAuditLogUseCase } from '../../application/use-cases/admin-search-audit-log.use-case';
import { AdminApiKeyGuard } from '../security/admin-api-key.guard';
import { IpAllowlistGuard } from '../security/ip-allowlist.guard';
import { GetUserUseCase } from '../../../identity/application/use-cases/get-user.use-case';
import { PrismaService } from '../../../prisma/prisma.service';
import { CreateOrganizationUseCase } from '../../../identity/application/use-cases/create-organization.use-case';

function getAdminKeyId(req: Request): string {
  return adminKeyOf(req).adminKeyId;
}

@Controller('admin')
@UseGuards(IpAllowlistGuard, AdminApiKeyGuard)
export class AdminController {
  public constructor(
    private readonly issueKeyUc: IssueAdminApiKeyUseCase,
    private readonly revokeKeyUc: RevokeAdminApiKeyUseCase,
    private readonly adminDisableMfaUc: AdminDisableUserMfaUseCase,
    private readonly adminSearchAuditLogUc: AdminSearchAuditLogUseCase,
    private readonly getUserUc: GetUserUseCase,
    private readonly createOrganizationUc: CreateOrganizationUseCase,
    private readonly assignOwnerUc: AssignOrganizationOwnerUseCase,
    private readonly listKeysUc: ListAdminApiKeysUseCase,
    private readonly prisma: PrismaService,
  ) {}

  @RequireAdminPermission('admin-keys:manage')
  @Post('api-keys')
  @HttpCode(HttpStatus.CREATED)
  public async issueKey(
    @Body() body: IssueAdminApiKeyDto,
    @Req() req: Request,
  ) {
    const { key, plaintextToken } = await this.issueKeyUc.execute({
      name: body.name,
      createdBy: body.createdBy,
      ttlSeconds: body.ttlSeconds,
      permissions: body.permissions,
      notes: body.notes,
      // A key can only grant what it holds itself.
      grantorPermissions: adminKeyOf(req).permissions,
    });
    return {
      ...adminApiKeyView(key, new Date()),
      plaintextToken, // returned ONCE — never retrievable again
    };
  }

  @RequireAdminPermission('admin-keys:manage')
  @Get('api-keys')
  public async listKeys() {
    const now = new Date();
    const keys = await this.listKeysUc.execute();
    return { keys: keys.map((k) => adminApiKeyView(k, now)) };
  }

  @RequireAdminPermission('admin-keys:manage')
  @Delete('api-keys/:id')
  @HttpCode(HttpStatus.NO_CONTENT)
  public async revokeKey(@Param('id') id: string): Promise<void> {
    await this.revokeKeyUc.execute(id);
  }

  @RequireAdminPermission('users:read')
  @Get('users/:id')
  public async getUser(@Param('id') id: string) {
    return this.getUserUc.execute({ userId: id });
  }

  @RequireAdminPermission('users:support')
  @Post('users/:id/disable-mfa')
  @HttpCode(HttpStatus.OK)
  public async disableUserMfa(
    @Param('id') id: string,
    @Body() body: AdminDisableUserMfaDto,
    @Req() req: Request,
  ) {
    const adminKeyId = getAdminKeyId(req);
    const result = await this.adminDisableMfaUc.execute({
      userId: id,
      // V1.5 (audit C-1): REST admin surface uses admin API key auth
      // (not a JWT user), so callerUserId is null. The use-case skips
      // the org-match check in this branch — that's by design: the
      // REST admin can operate globally because it's already gated by
      // IP allowlist + admin API key.
      callerUserId: null,
      adminKeyId,
      reason: body.reason,
    });
    return {
      userId: result.userId,
      adminKeyId: result.adminKeyId,
      occurredAt: result.occurredAt.toISOString(),
    };
  }

  @RequireAdminPermission('audit:read')
  @Get('audit-log')
  public async searchAuditLog(
    @Query() query: AdminAuditLogSearchQueryDto,
    @Req() req: Request,
  ) {
    // Dates are validated as strict ISO-8601 by the DTO, so `new Date`
    // here cannot produce an Invalid Date (previously a garbage `from`
    // crashed downstream with a 500 — audit 2026-10-19).
    const fromDate = query.from ? new Date(query.from) : null;
    const toDate = query.to ? new Date(query.to) : null;
    const result = await this.adminSearchAuditLogUc.execute({
      userId: query.userId ?? null,
      eventType: query.eventType ?? null,
      limit: query.limit ?? null,
      offset: query.offset ?? null,
      from: fromDate,
      to: toDate,
      // Audit 2026-10-19: record WHICH admin key ran the search in the
      // `admin.audit.searched` row (callerUserId stays null on this
      // REST surface — it is admin-key auth, not a user JWT).
      callerUserId: null,
      callerKeyId: getAdminKeyId(req),
    });
    return {
      entries: result.entries.map((e) => ({
        ...e,
        createdAt: e.createdAt.toISOString(),
      })),
      total: result.total,
    };
  }

  /**
   * Create an empty organization.
   *
   * Lets operators pre-create tenant orgs. The org starts with no
   * members; users join through an app bound to it, and the operator
   * names the owner with `POST /admin/orgs/:slug/owner`.
   */
  @RequireAdminPermission('orgs:manage')
  @Post('orgs')
  @HttpCode(HttpStatus.CREATED)
  public async createOrganization(
    @Body() body: CreateOrganizationDto,
    @Req() req: Request,
  ) {
    const result = await this.createOrganizationUc.execute({
      slug: body.slug,
      name: body.name,
      description: body.description ?? null,
      callerKeyId: getAdminKeyId(req),
    });
    return {
      id: result.organization.id.value,
      slug: result.organization.slug.value,
      name: result.organization.name,
    };
  }

  /**
   * Make an existing user the OWNER of this organization (they move into
   * it — V1 users belong to one org). Registration never grants
   * ownership of an existing org; this is how an org gets its owner.
   */
  @RequireAdminPermission('orgs:manage')
  @Post('orgs/:slug/owner')
  @HttpCode(HttpStatus.OK)
  public async assignOwner(
    @Param('slug') slug: string,
    @Body() body: AssignOrganizationOwnerDto,
    @Req() req: Request,
  ) {
    return this.assignOwnerUc.execute({
      email: body.email,
      organizationSlug: slug,
      actor: `admin-key:${getAdminKeyId(req)}`,
    });
  }
  // V1.7 audit fix #27: surface dead-lettered outbox events so
  // operators can see which events have been parked after
  // MAX_ATTEMPTS_BEFORE_DEAD (10) failed publish attempts.
  @RequireAdminPermission('outbox:read')
  @Get('outbox/dead')
  public async listDeadOutboxEvents(
    @Query('limit') limitRaw?: string,
  ): Promise<{
    items: ReadonlyArray<{
      id: string;
      eventName: string;
      attempts: number;
      lastError: string | null;
      createdAt: string;
    }>;
    count: number;
  }> {
    const limit = Math.min(Math.max(Number(limitRaw ?? 50), 1), 200);
    const items = await this.prisma.outboxEvent.findMany({
      where: { attempts: { gte: 10 } },
      orderBy: { createdAt: 'asc' },
      take: limit,
    });
    interface DeadOutboxRow {
      id: string;
      eventName: string;
      attempts: number;
      lastError: string | null;
      createdAt: Date;
    }
    return {
      items: (items as ReadonlyArray<DeadOutboxRow>).map((row) => ({
        id: row.id,
        eventName: row.eventName,
        attempts: row.attempts,
        lastError: row.lastError ?? null,
        createdAt: row.createdAt.toISOString(),
      })),
      count: items.length,
    };
  }
}
