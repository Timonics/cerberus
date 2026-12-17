import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import type { INestApplicationContext } from '@nestjs/common';
import { parseArgs } from 'node:util';
import { AdminModule } from '../administration/administration.module';
import { IssueAdminApiKeyUseCase } from '../administration/application/use-cases/issue-admin-api-key.use-case';
import { RotateSigningKeyUseCase } from '../authorization/application/use-cases/rotate-signing-key.use-case';
import {
  SIGNING_KEY_REPOSITORY,
  type SigningKeyRepository,
} from '../authorization/domain/ports/signing-key.repository.port';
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

  --org-slug <slug>          create this organization if it does not exist
  --org-name <name>          its display name (with --org-slug)
  --assign-owner <email>     make this existing user the OWNER of --org-slug
                             (registering never grants ownership of an
                             existing org; the user moves into it)
  --issue-admin-key <name>   mint an admin API key — needed to register apps in
                             production (POST /v1/apps) and for the admin
                             listener. Send it as Authorization: Bearer <key>.
  --admin-key-ttl-days <n>   admin key lifetime in days (default 90)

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
      'issue-admin-key': { type: 'string' },
      'admin-key-ttl-days': { type: 'string' },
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

  // Admin context: signing key, organization, admin key.
  await withContext(AdminModule, async (ctx) => {
    const tx = ctx.get<TransactionRunner>(TRANSACTION_RUNNER);
    const keys = ctx.get<SigningKeyRepository>(SIGNING_KEY_REPOSITORY);
    const current = await tx.run((t) => keys.getCurrent(t).catch(() => null));
    if (current) {
      console.log(`signing key: present (kid ${current.kid})`);
    } else {
      const { newKey } = await ctx
        .get(RotateSigningKeyUseCase, { strict: false })
        .execute();
      console.log(`signing key: CREATED (kid ${newKey.kid})`);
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
        });
      console.log(`admin key: CREATED (id ${key.id})`);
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
