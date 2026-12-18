import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import type { INestApplicationContext } from '@nestjs/common';
import { parseArgs } from 'node:util';
import { AdminModule } from '../administration/administration.module';
import { IssueAdminApiKeyUseCase } from '../administration/application/use-cases/issue-admin-api-key.use-case';
import { RotateSigningKeyUseCase } from '../authorization/application/use-cases/rotate-signing-key.use-case';
import { SigningKeyLifecycleService } from '../authorization/application/services/signing-key-lifecycle.service';
import { CreateOrganizationUseCase } from '../identity/application/use-cases/create-organization.use-case';
import { AssignOrganizationOwnerUseCase } from '../identity/application/use-cases/assign-organization-owner.use-case';
import {
  ORGANIZATION_REPOSITORY,
  type OrganizationRepository,
} from '../identity/domain/ports/organization.repository.port';
import { OrgSlug } from '../identity/domain/value-objects/org-slug';
import {
  TRANSACTION_RUNNER,
  type TransactionRunner,
} from '../shared/domain/persistence/transaction-runner.port';

const USAGE = `
cerberus bootstrap — first-run setup (the first admin key cannot come from
the admin API, which itself needs one).

  node dist/cli/bootstrap.js [options]

Always: makes sure a current signing key exists (an empty JWKS means no
service can verify Cerberus tokens).

  --rotate-signing-key       rotate now (the old key keeps verifying for the
                             longest token lifetime). Scheduled rotation
                             happens on its own (SIGNING_KEY_ROTATION_DAYS).
  --compromised              with --rotate-signing-key: the old keys expire
                             NOW — every token they signed stops verifying
  --org-slug <slug>          create this organization if it does not exist
  --org-name <name>          its display name (with --org-slug)
  --assign-owner <email>     make this existing user the OWNER of --org-slug
                             (registering never grants ownership of an
                             existing org; the user moves into it)
  --issue-admin-key <name>   mint an admin API key — needed to register apps in
                             production (POST /v1/apps) and for the admin
                             listener. Send it as Authorization: Bearer <key>.
  --admin-key-ttl-days <n>   admin key lifetime in days (default 90)
  --admin-key-permissions <list>
                             comma-separated permissions (default *, all)

Day-to-day operations (orgs, apps, keys) live in the admin CLI:
  npm run admin -- help

The admin key is printed ONCE. Store it immediately.
Run it where the service's own environment is available
(DATABASE_URL, REDIS_URL, ADMIN_LOOKUP_SECRET, ...), e.g. inside the
deployed container or with your platform's "run with env" command.
`;

const DAY = 24 * 60 * 60;

async function withContext<T>(
  module: unknown,
  fn: (ctx: INestApplicationContext) => Promise<T>,
): Promise<T> {
  const ctx = await NestFactory.createApplicationContext(module as never, {
    logger: ['error', 'warn'],
  });
  try {
    return await fn(ctx);
  } finally {
    await ctx.close();
  }
}

async function main(): Promise<void> {
  const { values } = parseArgs({
    options: {
      'org-slug': { type: 'string' },
      'org-name': { type: 'string' },
      'assign-owner': { type: 'string' },
      'rotate-signing-key': { type: 'boolean' },
      compromised: { type: 'boolean' },
      'issue-admin-key': { type: 'string' },
      'admin-key-ttl-days': { type: 'string' },
      'admin-key-permissions': { type: 'string' },
      help: { type: 'boolean' },
    },
  });
  if (values.help) {
    console.log(USAGE);
    return;
  }
  if (values['assign-owner'] && !values['org-slug']) {
    throw new Error('--assign-owner needs --org-slug');
  }
  if (values.compromised && !values['rotate-signing-key']) {
    throw new Error('--compromised needs --rotate-signing-key');
  }

  // Admin context: signing key, organization, admin key.
  await withContext(AdminModule, async (ctx) => {
    const tx = ctx.get<TransactionRunner>(TRANSACTION_RUNNER);
    const lifecycle = ctx.get(SigningKeyLifecycleService, { strict: false });
    // A compromised rotation discards every stored key, so it must not
    // need to read them first — it is also the way out when the
    // encryption key is lost and the keys can't be opened.
    if (!values.compromised) {
      const resealed = await lifecycle.resealPrivateKeys();
      if (resealed > 0) {
        console.log(`signing keys: sealed ${resealed} private key(s)`);
      }
    }
    if (values['rotate-signing-key']) {
      const compromised = values.compromised === true;
      const rotated = await ctx
        .get(RotateSigningKeyUseCase, { strict: false })
        .execute({ compromised, actor: 'cli:bootstrap' });
      console.log(
        `signing key: ROTATED${compromised ? ' (compromised — old keys expired now)' : ''} (kid ${rotated.kid}${rotated.retiredKid ? `, replaced ${rotated.retiredKid}` : ''})`,
      );
    } else {
      const { kid, created } = await lifecycle.ensureActiveKey();
      console.log(
        `signing key: ${created ? 'CREATED' : 'present'} (kid ${kid})`,
      );
    }

    const slugRaw = values['org-slug'];
    if (slugRaw) {
      const orgs = ctx.get<OrganizationRepository>(ORGANIZATION_REPOSITORY, {
        strict: false,
      });
      const slug = OrgSlug.create(slugRaw);
      const exists = await tx.run((t) => orgs.existsWithSlug(t, slug));
      if (exists) {
        console.log(`organization: present (${slugRaw})`);
      } else {
        await ctx.get(CreateOrganizationUseCase, { strict: false }).execute({
          slug: slugRaw,
          name: values['org-name'] ?? slugRaw,
          callerKeyId: 'cli:bootstrap',
        });
        console.log(`organization: CREATED (${slugRaw})`);
      }

      const ownerEmail = values['assign-owner'];
      if (ownerEmail) {
        await ctx
          .get(AssignOrganizationOwnerUseCase, { strict: false })
          .execute({
            email: ownerEmail,
            organizationSlug: slugRaw,
            actor: 'cli:bootstrap',
          });
        console.log(`owner: ${ownerEmail} is now OWNER of ${slugRaw}`);
      }
    }

    const adminKeyName = values['issue-admin-key'];
    if (adminKeyName) {
      const { key, plaintextToken } = await ctx
        .get(IssueAdminApiKeyUseCase, { strict: false })
        .execute({
          name: adminKeyName,
          createdBy: 'cli:bootstrap',
          ttlSeconds: Number(values['admin-key-ttl-days'] ?? 90) * DAY,
          // The bootstrap key is the root operator key; narrower keys can
          // be issued from it (`npm run admin -- admin-keys issue`).
          permissions: (values['admin-key-permissions'] ?? '*').split(','),
          grantorPermissions: null,
        });
      console.log(
        `admin key: CREATED (id ${key.id}, permissions ${key.permissions.join(',')})`,
      );
      console.log(`  Authorization: Bearer ${plaintextToken}`);
    }
  });
}

main().then(
  () => process.exit(0),
  (error: unknown) => {
    console.error(`bootstrap failed: ${(error as Error).message}`);
    process.exit(1);
  },
);
