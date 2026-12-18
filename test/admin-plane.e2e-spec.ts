/**
 * Admin plane — full integration against the admin listener's own module.
 *
 *   1. Permissions: a key may only call routes whose permission it holds
 *      (403 admin.permission_denied otherwise).
 *   2. No escalation: a key can only issue keys with permissions it holds.
 *   3. GET /admin/api-keys lists keys without secrets.
 *   4. Apps are registered on the admin plane: POST /admin/apps returns a
 *      cerb_app_ key that authenticates; GET lists; DELETE revokes.
 *   5. POST /admin/orgs/:slug/owner assigns an org's owner.
 *   6. Legacy admin keys (HMAC lookup + argon2, issued before cerb_admin_)
 *      still authenticate.
 */

import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication, ValidationPipe } from '@nestjs/common';
import request from 'supertest';
import { PrismaClient } from '@prisma/client';
import * as argon2 from 'argon2';
import { randomBytes } from 'node:crypto';
import { AdminModule } from '../src/administration/administration.module';
import { IssueAdminApiKeyUseCase } from '../src/administration/application/use-cases/issue-admin-api-key.use-case';
import { AdminApiKeyLookupTokenService } from '../src/administration/infrastructure/security/admin-api-key-lookup-token.service';
import { VerifyAppApiKeyUseCase } from '../src/apps/application/use-cases/verify-app-api-key.use-case';
import { RegisterUserUseCase } from '../src/identity/application/use-cases/register-user.use-case';
import { teardown, uniqueEmail } from './harness';

describe('Admin plane (integration)', () => {
  let module: TestingModule;
  let app: INestApplication;
  let prisma: PrismaClient;
  const legacyKeyIds: string[] = [];

  const key = async (permissions: string[]) =>
    (
      await module.get(IssueAdminApiKeyUseCase).execute({
        name: `plane-${permissions.join('+')}-${Date.now()}`,
        createdBy: 'test',
        ttlSeconds: 3600,
        permissions,
        grantorPermissions: null,
      })
    ).plaintextToken;

  const as = (token: string) => ({
    get: (path: string) =>
      request(app.getHttpServer())
        .get(path)
        .set('Authorization', `Bearer ${token}`),
    post: (path: string) =>
      request(app.getHttpServer())
        .post(path)
        .set('Authorization', `Bearer ${token}`),
    delete: (path: string) =>
      request(app.getHttpServer())
        .delete(path)
        .set('Authorization', `Bearer ${token}`),
  });

  beforeAll(async () => {
    module = await Test.createTestingModule({
      imports: [AdminModule],
    }).compile();
    app = module.createNestApplication();
    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        forbidNonWhitelisted: true,
        transform: true,
      }),
    );
    await app.init();
    prisma = new PrismaClient();
    await prisma.$connect();
  });

  afterAll(async () => {
    if (legacyKeyIds.length > 0) {
      await prisma.adminApiKey.deleteMany({
        where: { id: { in: legacyKeyIds } },
      });
    }
    await prisma.$disconnect().catch(() => undefined);
    await app.close();
    await module.close();
    await teardown();
  });

  it('a key can use routes it holds the permission for, and nothing else', async () => {
    const auditor = await key(['audit:read']);
    await as(auditor)
      .get('/admin/audit-log?eventType=admin.api_key.issued')
      .expect(200);

    const denied = await as(auditor)
      .post('/admin/orgs')
      .send({ slug: `denied-${Date.now().toString(36)}`, name: 'Nope' });
    expect(denied.status).toBe(403);
    expect(denied.body.code).toBe('admin.permission_denied');
  });

  it('a key cannot grant permissions it does not hold', async () => {
    const keyManager = await key(['admin-keys:manage']);
    const escalate = await as(keyManager)
      .post('/admin/api-keys')
      .send({
        name: 'escalation',
        createdBy: 'test',
        ttlSeconds: 3600,
        permissions: ['orgs:manage'],
      });
    expect(escalate.status).toBe(403);
    expect(escalate.body.code).toBe('admin.permission.escalation');

    const star = await as(keyManager)
      .post('/admin/api-keys')
      .send({
        name: 'star',
        createdBy: 'test',
        ttlSeconds: 3600,
        permissions: ['*'],
      });
    expect(star.status).toBe(403);

    const unknown = await as(keyManager)
      .post('/admin/api-keys')
      .send({
        name: 'unknown',
        createdBy: 'test',
        ttlSeconds: 3600,
        permissions: ['root'],
      });
    expect(unknown.status).toBe(400);
    expect(unknown.body.code).toBe('admin.permission.unknown');

    const ok = await as(keyManager)
      .post('/admin/api-keys')
      .send({
        name: 'peer',
        createdBy: 'test',
        ttlSeconds: 3600,
        permissions: ['admin-keys:manage'],
      });
    expect(ok.status).toBe(201);
    expect(ok.body.plaintextToken).toMatch(/^cerb_admin_[0-9a-f]{32}_/);
    expect(ok.body.permissions).toEqual(['admin-keys:manage']);
  });

  it('lists admin keys without any secret material', async () => {
    const keyManager = await key(['admin-keys:manage']);
    const res = await as(keyManager).get('/admin/api-keys').expect(200);
    const keys = res.body.keys as Array<Record<string, unknown>>;
    expect(keys.length).toBeGreaterThan(0);
    for (const k of keys) {
      expect(k.keyHash).toBeUndefined();
      expect(k.lookupToken).toBeUndefined();
      expect(k.plaintextToken).toBeUndefined();
      expect(['active', 'expired', 'revoked']).toContain(k.status);
    }
  });

  it('registers, lists and revokes apps on the admin plane', async () => {
    const appsManager = await key(['apps:manage']);
    const created = await as(appsManager)
      .post('/admin/apps')
      .send({
        name: `admin-app-${Date.now()}`,
        contactEmail: 'ops@cerberus.local',
        ttlSeconds: 3600,
        initialScopes: 'content:write',
      });
    expect(created.status).toBe(201);
    const appId = created.body.app.id as string;
    const apiKey = created.body.apiKey as string;
    expect(apiKey).toMatch(/^cerb_app_/);

    // The new key authenticates the app.
    const verified = await module
      .get(VerifyAppApiKeyUseCase)
      .execute({ appId, plaintextApiKey: apiKey });
    expect(verified?.appId).toBe(appId);

    const listed = await as(appsManager).get('/admin/apps').expect(200);
    const row = (
      listed.body.apps as Array<{ id: string; keyHash?: string }>
    ).find((a) => a.id === appId);
    expect(row).toBeDefined();
    expect(row!.keyHash).toBeUndefined();

    await as(appsManager).delete(`/admin/apps/${appId}`).expect(204);
    const after = await as(appsManager).get('/admin/apps').expect(200);
    const revoked = (
      after.body.apps as Array<{ id: string; revokedAt: string | null }>
    ).find((a) => a.id === appId);
    expect(revoked!.revokedAt).not.toBeNull();
  });

  it('assigns an organization owner', async () => {
    const orgsManager = await key(['orgs:manage']);
    const slug = `plane-${Date.now().toString(36)}`;
    await as(orgsManager)
      .post('/admin/orgs')
      .send({ slug, name: 'Plane Org' })
      .expect(201);

    const email = uniqueEmail('plane-owner');
    await module
      .get(RegisterUserUseCase)
      .execute({ email, password: 'correct horse battery 42!' });

    const res = await as(orgsManager)
      .post(`/admin/orgs/${slug}/owner`)
      .send({ email });
    expect(res.status).toBe(200);
    const membership = await prisma.membership.findFirstOrThrow({
      where: { userId: res.body.userId as string },
    });
    expect(membership.role).toBe('OWNER');
  });

  it('still accepts a legacy admin key (HMAC lookup + argon2)', async () => {
    const plaintext = randomBytes(32).toString('base64url');
    const lookup = module.get(AdminApiKeyLookupTokenService).compute(plaintext);
    const row = await prisma.adminApiKey.create({
      data: {
        name: `legacy-${Date.now()}`,
        keyHash: await argon2.hash(plaintext),
        lookupToken: lookup,
        permissions: ['*'],
        createdBy: 'test',
        expiresAt: new Date(Date.now() + 3600_000),
      },
    });
    legacyKeyIds.push(row.id);
    await as(plaintext).get('/admin/api-keys').expect(200);
  });
});
