import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import type { INestApplicationContext } from '@nestjs/common';
import { parseArgs } from 'node:util';
import { AdminModule } from '../administration/administration.module';
import { IssueAdminApiKeyUseCase } from '../administration/application/use-cases/issue-admin-api-key.use-case';
import { RevokeAdminApiKeyUseCase } from '../administration/application/use-cases/revoke-admin-api-key.use-case';
import {
  ListAdminApiKeysUseCase,
  adminApiKeyView,
} from '../administration/application/use-cases/list-admin-api-keys.use-case';
import { AdminDisableUserMfaUseCase } from '../administration/application/use-cases/admin-disable-user-mfa.use-case';
import { ADMIN_PERMISSIONS } from '../administration/domain/value-objects/admin-permission';
import { appView } from '../administration/interfaces/http/apps-admin.controller';
import { RotateSigningKeyUseCase } from '../authorization/application/use-cases/rotate-signing-key.use-case';
import {
  SIGNING_KEY_REPOSITORY,
  type SigningKeyRepository,
} from '../authorization/domain/ports/signing-key.repository.port';
import { RegisterAppUseCase } from '../apps/application/use-cases/register-app.use-case';
import { RevokeAppUseCase } from '../apps/application/use-cases/revoke-app.use-case';
import { ListAppsUseCase } from '../apps/application/use-cases/list-apps.use-case';
import { CreateOrganizationUseCase } from '../identity/application/use-cases/create-organization.use-case';
import { AssignOrganizationOwnerUseCase } from '../identity/application/use-cases/assign-organization-owner.use-case';
import {
  TRANSACTION_RUNNER,
  type TransactionRunner,
} from '../shared/domain/persistence/transaction-runner.port';

const DAY = 24 * 60 * 60;
const ACTOR = 'cli:admin';

const USAGE = `
cerberus admin — operator commands, run where the service's environment is
available (e.g. inside the container: \`railway ssh\`, then the command).

  npm run admin -- <group> <command> [options]
  (in the production image: node dist/cli/admin.js <group> <command> …)

signing-keys
  list                                   every key, its status and dates
  rotate [--compromised]                 rotate now; --compromised expires the
                                         old keys at once (all users log in again)

orgs
  create --slug <slug> --name <name>
  assign-owner --slug <slug> --email <email>
                                         make an existing user the org's OWNER

apps
  register --name <name> --contact-email <email> [--org <slug>]
           [--scopes a,b] [--ttl-days <n, default 365>] [--description <text>]
                                         prints the app id and API key ONCE
  list
  revoke --id <app id>

admin-keys
  issue --name <name> --permissions <a,b|*> [--ttl-days <n, default 90>]
                                         prints the key ONCE
  list
  revoke --id <key id>

users
  disable-mfa --id <user id> --reason <text>

Admin key permissions: ${ADMIN_PERMISSIONS.join(', ')}, or * for all.
Add --json to any list command for machine-readable output.
`;

type Flags = Record<string, string | boolean | undefined>;

function required(flags: Flags, name: string): string {
  const value = flags[name];
  if (typeof value !== 'string' || value.trim() === '') {
    throw new Error(`--${name} is required`);
  }
  return value.trim();
}

function list(flags: Flags, name: string): string[] | undefined {
  const value = flags[name];
  return typeof value === 'string'
    ? value
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s)
    : undefined;
}

function days(flags: Flags, name: string, fallback: number): number {
  const value = flags[name];
  const n = typeof value === 'string' ? Number(value) : fallback;
  if (!Number.isInteger(n) || n <= 0) {
    throw new Error(`--${name} must be a positive whole number of days`);
  }
  return n * DAY;
}

function table(rows: ReadonlyArray<Record<string, unknown>>, json: boolean) {
  if (json) {
    console.log(JSON.stringify(rows, null, 2));
  } else if (rows.length === 0) {
    console.log('(none)');
  } else {
    console.table(rows);
  }
}

type Command = (ctx: INestApplicationContext, flags: Flags) => Promise<void>;

const COMMANDS: Record<string, Record<string, Command>> = {
  'signing-keys': {
    list: async (ctx, flags) => {
      const tx = ctx.get<TransactionRunner>(TRANSACTION_RUNNER);
      const repo = ctx.get<SigningKeyRepository>(SIGNING_KEY_REPOSITORY, {
        strict: false,
      });
      const keys = await tx.run((t) => repo.findAll(t));
      table(
        keys.map((k) => ({
          kid: k.kid,
          status: k.status,
          activatedAt: k.activatedAt?.toISOString() ?? null,
          retiredAt: k.retiredAt?.toISOString() ?? null,
          expiresAt: k.expiresAt?.toISOString() ?? null,
        })),
        flags.json === true,
      );
    },
    rotate: async (ctx, flags) => {
      const compromised = flags.compromised === true;
      const result = await ctx
        .get(RotateSigningKeyUseCase, { strict: false })
        .execute({ compromised, actor: ACTOR });
      console.log(
        `rotated${compromised ? ' (compromised: old keys expired now)' : ''}: kid ${result.kid} signs${result.retiredKid ? `, replaced ${result.retiredKid}` : ''}`,
      );
    },
  },
  orgs: {
    create: async (ctx, flags) => {
      const { organization } = await ctx
        .get(CreateOrganizationUseCase, { strict: false })
        .execute({
          slug: required(flags, 'slug'),
          name: required(flags, 'name'),
          callerKeyId: ACTOR,
        });
      console.log(
        `organization created: ${organization.slug.value} (id ${organization.id.value})`,
      );
    },
    'assign-owner': async (ctx, flags) => {
      const slug = required(flags, 'slug');
      const email = required(flags, 'email');
      await ctx
        .get(AssignOrganizationOwnerUseCase, { strict: false })
        .execute({ email, organizationSlug: slug, actor: ACTOR });
      console.log(`${email} is now OWNER of ${slug}`);
    },
  },
  apps: {
    register: async (ctx, flags) => {
      const { app, plaintextApiKey } = await ctx
        .get(RegisterAppUseCase, { strict: false })
        .execute({
          name: required(flags, 'name'),
          contactEmail: required(flags, 'contact-email'),
          defaultOrgSlug:
            typeof flags.org === 'string' ? flags.org.trim() : undefined,
          description:
            typeof flags.description === 'string'
              ? flags.description
              : undefined,
          initialScopes: list(flags, 'scopes')?.join(','),
          ttlSeconds: days(flags, 'ttl-days', 365),
        });
      console.log(`app registered: ${app.name}`);
      console.log(`  client_id (X-Cerberus-App-Id):         ${app.id}`);
      console.log(
        `  client_secret (X-Cerberus-App-Secret): ${plaintextApiKey}`,
      );
      console.log('  The secret is shown ONCE. Store it now.');
    },
    list: async (ctx, flags) => {
      const now = new Date();
      const apps = await ctx.get(ListAppsUseCase, { strict: false }).execute();
      table(
        apps.map((a) => {
          const v = appView(a, now);
          return {
            id: v.id,
            name: v.name,
            org: v.defaultOrgSlug,
            scopes: v.allowedScopes,
            revoked: v.revokedAt !== null,
            keyExpires: v.currentKey?.expiresAt ?? null,
          };
        }),
        flags.json === true,
      );
    },
    revoke: async (ctx, flags) => {
      const id = required(flags, 'id');
      await ctx.get(RevokeAppUseCase, { strict: false }).execute(id);
      console.log(`app revoked: ${id}`);
    },
  },
  'admin-keys': {
    issue: async (ctx, flags) => {
      const permissions = list(flags, 'permissions');
      if (!permissions) throw new Error('--permissions is required');
      const { key, plaintextToken } = await ctx
        .get(IssueAdminApiKeyUseCase, { strict: false })
        .execute({
          name: required(flags, 'name'),
          createdBy: ACTOR,
          ttlSeconds: days(flags, 'ttl-days', 90),
          permissions,
          grantorPermissions: null,
        });
      console.log(
        `admin key issued: ${key.name} (id ${key.id}, permissions ${key.permissions.join(',')})`,
      );
      console.log(`  Authorization: Bearer ${plaintextToken}`);
      console.log('  The key is shown ONCE. Store it now.');
    },
    list: async (ctx, flags) => {
      const now = new Date();
      const keys = await ctx
        .get(ListAdminApiKeysUseCase, { strict: false })
        .execute();
      table(
        keys.map((k) => {
          const v = adminApiKeyView(k, now);
          return {
            id: v.id,
            name: v.name,
            status: v.status,
            permissions: v.permissions.join(','),
            format: v.format,
            expiresAt: v.expiresAt,
            lastUsedAt: v.lastUsedAt,
          };
        }),
        flags.json === true,
      );
    },
    revoke: async (ctx, flags) => {
      const id = required(flags, 'id');
      await ctx.get(RevokeAdminApiKeyUseCase, { strict: false }).execute(id);
      console.log(`admin key revoked: ${id}`);
    },
  },
  users: {
    'disable-mfa': async (ctx, flags) => {
      const result = await ctx
        .get(AdminDisableUserMfaUseCase, { strict: false })
        .execute({
          userId: required(flags, 'id'),
          callerUserId: null,
          adminKeyId: ACTOR,
          reason: required(flags, 'reason'),
        });
      console.log(`MFA disabled for user ${result.userId}`);
    },
  },
};

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      slug: { type: 'string' },
      name: { type: 'string' },
      email: { type: 'string' },
      'contact-email': { type: 'string' },
      org: { type: 'string' },
      scopes: { type: 'string' },
      description: { type: 'string' },
      'ttl-days': { type: 'string' },
      permissions: { type: 'string' },
      id: { type: 'string' },
      reason: { type: 'string' },
      compromised: { type: 'boolean' },
      json: { type: 'boolean' },
      help: { type: 'boolean' },
    },
  });
  const [group, command] = positionals;
  const run = group && command ? COMMANDS[group]?.[command] : undefined;
  const wantsHelp = values.help === true || group === 'help';
  if (wantsHelp || !run) {
    console.log(USAGE);
    if (!wantsHelp && (group || command)) {
      throw new Error(`unknown command: ${[group, command].join(' ')}`);
    }
    return;
  }

  const ctx = await NestFactory.createApplicationContext(AdminModule, {
    logger: ['error', 'warn'],
  });
  try {
    await run(ctx, values);
  } finally {
    await ctx.close();
  }
}

main().then(
  () => process.exit(0),
  (error: unknown) => {
    console.error(`admin: ${(error as Error).message}`);
    process.exit(1);
  },
);
