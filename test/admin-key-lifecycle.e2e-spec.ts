/**
 * Admin API key issue + revoke lifecycle.
 *
 * The admin API key is a high-privilege credential (it bypasses
 * the IP allowlist + JWT auth and gates the entire /admin/* surface
 * from an operator's perspective). The issue use-case mints a key;
 * the revoke use-case invalidates it. Both pin their audit trail
 * + error paths.
 */

import { IssueAdminApiKeyUseCase } from '../src/administration/application/use-cases/issue-admin-api-key.use-case';
import { RevokeAdminApiKeyUseCase } from '../src/administration/application/use-cases/revoke-admin-api-key.use-case';
import { Test, TestingModule } from '@nestjs/testing';
import { AdminModule } from '../src/administration/administration.module';
import { teardown } from './harness';

describe('Admin API key lifecycle (integration)', () => {
  let module: TestingModule;
  let issueUc: IssueAdminApiKeyUseCase;
  let revokeUc: RevokeAdminApiKeyUseCase;

  beforeAll(async () => {
    module = await Test.createTestingModule({
      imports: [AdminModule],
    }).compile();
    issueUc = module.get(IssueAdminApiKeyUseCase);
    revokeUc = module.get(RevokeAdminApiKeyUseCase);
  });

  afterAll(async () => {
    await module.close();
    await teardown();
  });

  it('issues a key + revokes it idempotently', async () => {
    // The revoke guard refuses to revoke the LAST active admin key
    // (`admin.key.last_active`), so a test that issues exactly one
    // key and revokes it depends on leftover keys from other suites
    // — an ordering accident. Keep a sibling key alive so the guard
    // sees two actives; it expires via its TTL.
    const sibling = await issueUc.execute({
      name: 'ci-test-sibling',
      createdBy: 'ci@cerberus.local',
      ttlSeconds: 3600,
      permissions: ['*'],
      grantorPermissions: null,
    });

    // 1. Issue.
    const issued = await issueUc.execute({
      name: 'ci-test-key',
      createdBy: 'ci@cerberus.local',
      ttlSeconds: 3600,
      permissions: ['*'],
      grantorPermissions: null,
    });
    expect(issued.key.id).toBeTruthy();
    expect(issued.plaintextToken).toBeTruthy();
    expect(issued.key.permissions).toEqual(['*']);
    // New-format key: the id is inside the token.
    expect(issued.plaintextToken).toMatch(/^cerb_admin_[0-9a-f]{32}_/);
    expect(issued.key.revokedAt).toBeNull();

    // 2. First revoke — succeeds (sibling keeps the guard happy).
    await revokeUc.execute(issued.key.id);

    // 3. Second revoke — idempotent (no throw, just no-op).
    await revokeUc.execute(issued.key.id);

    void sibling;
  });

  it('rejects invalid ttlSeconds', async () => {
    await expect(
      issueUc.execute({
        name: 'bad-ttl',
        createdBy: 'ci@cerberus.local',
        ttlSeconds: 0,
        permissions: ['*'],
        grantorPermissions: null,
      }),
    ).rejects.toMatchObject({
      code: 'admin.api_key.ttl_non_positive',
    });
  });

  it('rejects an unknown keyId on revoke', async () => {
    await expect(
      revokeUc.execute('00000000-0000-4000-8000-000000000000'),
    ).rejects.toMatchObject({
      code: 'admin.api_key.not_found',
    });
  });

  it('refuses to revoke the last ACTIVE admin key (409 admin.key.last_active)', async () => {
    // 2026-10-19 audit (admin LOW): revoking the last active key
    // locks everyone out of the admin surface. The check counts ALL
    // alive keys in the table, so we drain every other active key
    // (loop — parallel suites may issue keys concurrently) until k2
    // is the only active one, then assert the refusal.
    const { PrismaClient } = await import('@prisma/client');
    const prisma = new PrismaClient();
    await prisma.$connect();
    try {
      const k2 = await issueUc.execute({
        name: `last-active-${Date.now()}`,
        createdBy: 'ci@cerberus.local',
        ttlSeconds: 3600,
        permissions: ['*'],
        grantorPermissions: null,
      });
      // Drain all other active keys.
      for (;;) {
        const actives = await prisma.adminApiKey.findMany({
          where: { revokedAt: null, expiresAt: { gt: new Date() } },
        });
        const others = actives.filter((k) => k.id !== k2.key.id);
        if (others.length === 0) break;
        await revokeUc.execute(others[0].id);
      }

      // k2 is now the last ACTIVE key — revoking it must 409.
      await expect(revokeUc.execute(k2.key.id)).rejects.toMatchObject({
        code: 'admin.key.last_active',
      });

      // k2 is STILL active (the revoke was refused).
      const k2Row = await prisma.adminApiKey.findUnique({
        where: { id: k2.key.id },
      });
      expect(k2Row?.revokedAt).toBeNull();
    } finally {
      await prisma.$disconnect();
    }
  });
});
