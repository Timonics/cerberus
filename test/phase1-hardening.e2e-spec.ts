/**
 * Phase 1 hardening — full integration (HTTP + real Postgres/Redis).
 *
 *   1. GraphQL enforces the same scopes as REST: a token holding only
 *      `auth:read` can read `me` but not `changePassword` (FORBIDDEN).
 *      (GraphQL used to accept any valid token on every resolver.)
 *   2. The OAuth `refresh_token` grant rotates the refresh token and a
 *      replay of the spent token, outside the retry grace window,
 *      revokes the session — exactly like POST /v1/auth/refresh. (It
 *      used to hand the same token back and never detect reuse.)
 *   3. Rotating the signing key gives the retired key an expiry, and
 *      the JWKS stops publishing a retired key once it has expired.
 *      (Retired keys used to verify, and stay published, forever.)
 */

import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication, ValidationPipe } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import request from 'supertest';
import { PrismaClient } from '@prisma/client';
import { PublicTestModule } from './public-test.module';
import { GraphqlDomainErrorFilter } from '../src/graphql/graphql-domain-error.filter';
import { teardown, uniqueEmail } from './harness';
import { JwtSignerService } from '../src/authorization/infrastructure/crypto/jwt-signer.service';
import {
  SIGNING_KEY_REPOSITORY,
  SigningKeyRepository,
} from '../src/authorization/domain/ports/signing-key.repository.port';
import { TRANSACTION_RUNNER, TransactionRunner } from '../src/shared/domain';
import { RotateSigningKeyUseCase } from '../src/authorization/application/use-cases/rotate-signing-key.use-case';
import {
  RSA_KEY_PAIR_GENERATOR,
  RsaKeyPairGenerator,
} from '../src/authorization/infrastructure/crypto/jose-rsa-key-pair-generator';

describe('Phase 1 hardening (integration)', () => {
  let module: TestingModule;
  let app: INestApplication;
  let prisma: PrismaClient;
  const password = 'correct horse battery 42!';
  const insertedKeyIds: string[] = [];

  const register = async (prefix: string) => {
    const email = uniqueEmail(prefix);
    const res = await request(app.getHttpServer())
      .post('/v1/identity/register')
      .send({ email, password });
    expect(res.status).toBe(201);
    return { email, userId: (res.body as { userId: string }).userId };
  };

  const login = async (email: string) => {
    const res = await request(app.getHttpServer())
      .post('/v1/auth/login')
      .send({ email, password });
    expect(res.status).toBe(200);
    return res.body as {
      accessToken: string;
      refreshToken: string;
      sessionId: string;
    };
  };

  const gql = (query: string, token: string) =>
    request(app.getHttpServer())
      .post('/graphql')
      .set('Authorization', `Bearer ${token}`)
      .send({ query });

  beforeAll(async () => {
    module = await Test.createTestingModule({
      imports: [PublicTestModule],
    }).compile();
    app = module.createNestApplication();
    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        forbidNonWhitelisted: true,
        transform: true,
      }),
    );
    app.setGlobalPrefix('v1', {
      exclude: [
        { path: 'health', method: 0 },
        { path: 'ready', method: 0 },
        { path: '.well-known/jwks.json', method: 0 },
        'graphql',
      ],
    });
    app.useGlobalFilters(new GraphqlDomainErrorFilter());
    await app.init();
    prisma = new PrismaClient();
    await prisma.$connect();
  });

  afterAll(async () => {
    if (insertedKeyIds.length > 0) {
      await prisma.signingKey.deleteMany({
        where: { id: { in: insertedKeyIds } },
      });
    }
    await prisma.$disconnect().catch(() => undefined);
    await app.close();
    await module.close();
    await teardown();
  });

  it('GraphQL requires the declared scope: auth:read alone cannot changePassword', async () => {
    const { userId } = await register('p1-scopes');

    // Mint a genuine, correctly signed user token that holds ONLY
    // auth:read — so the only thing that can stop it is the scope check.
    const config = app.get(ConfigService);
    const txRunner = app.get<TransactionRunner>(TRANSACTION_RUNNER);
    const keyRepo = app.get<SigningKeyRepository>(SIGNING_KEY_REPOSITORY);
    const key = await txRunner.run((tx) => keyRepo.getCurrent(tx));
    const readOnlyToken = await app.get(JwtSignerService).sign({
      payload: {
        typ: 'user',
        sub: userId,
        org: null,
        role: 'MEMBER',
        scope: 'auth:read',
        jti: `p1-${Date.now()}`,
      },
      privatePem: key.privatePem,
      kid: key.kid,
      issuer: config.getOrThrow<string>('jwt.issuer'),
      audience: config.getOrThrow<string>('jwt.audienceDefault'),
      ttlSeconds: 300,
    });

    const me = await gql('{ me { id } }', readOnlyToken);
    expect(me.body.errors).toBeUndefined();
    expect(me.body.data.me.id).toBe(userId);

    const change = await gql(
      `mutation { changePassword(input:{currentPassword:"${password}",newPassword:"a different long pass 7!"}) }`,
      readOnlyToken,
    );
    expect(change.body.errors[0].extensions.code).toBe('FORBIDDEN');
  });

  it('OAuth refresh_token grant rotates, and a late replay of the spent token revokes the session', async () => {
    const { email } = await register('p1-grant');
    const session = await login(email);

    const grant = await request(app.getHttpServer())
      .post('/v1/oauth/token')
      .type('form')
      .send({
        grant_type: 'refresh_token',
        refresh_token: session.refreshToken,
      });
    expect(grant.status).toBe(200);
    const rotated = (grant.body as { refresh_token: string }).refresh_token;
    expect(rotated).toBeTruthy();
    expect(rotated).not.toBe(session.refreshToken);
    expect((grant.body as { access_token: string }).access_token).toBeTruthy();

    // Step outside the 60 s retry-grace window, then replay the spent token.
    await prisma.session.update({
      where: { id: session.sessionId },
      data: { lastRotatedAt: new Date(Date.now() - 5 * 60 * 1000) },
    });
    const replay = await request(app.getHttpServer())
      .post('/v1/oauth/token')
      .type('form')
      .send({
        grant_type: 'refresh_token',
        refresh_token: session.refreshToken,
      });
    expect(replay.status).toBe(401);

    const row = await prisma.session.findUniqueOrThrow({
      where: { id: session.sessionId },
    });
    expect(row.revokedAt).not.toBeNull();
    expect(row.revokeReason).toBe('FAMILY_COMPROMISED');

    // The rotated token died with the session.
    const after = await request(app.getHttpServer())
      .post('/v1/oauth/token')
      .type('form')
      .send({ grant_type: 'refresh_token', refresh_token: rotated });
    expect(after.status).toBe(401);
  });

  it('rotation gives the retired key a bounded expiry', async () => {
    const before = Date.now();
    const result = await app.get(RotateSigningKeyUseCase).execute();
    // A concurrent rotation by another suite can win; then there is no
    // retired key of ours to inspect.
    if (!result.retiredKeyId) return;

    const retired = await prisma.signingKey.findUniqueOrThrow({
      where: { id: result.retiredKeyId },
    });
    expect(retired.isCurrent).toBe(false);
    expect(retired.expiresAt).not.toBeNull();
    // Longest token TTL (access 900 s / MFA-pending 600 s by default)
    // plus 300 s of clock skew — never "forever".
    const config = app.get(ConfigService);
    const longest = Math.max(
      config.getOrThrow<number>('jwt.accessTokenTtl'),
      config.getOrThrow<number>('mfa.pendingTokenTtlSeconds'),
    );
    const expectedMs = (longest + 300) * 1000;
    const delta = retired.expiresAt!.getTime() - before;
    expect(delta).toBeGreaterThan(expectedMs - 60_000);
    expect(delta).toBeLessThan(expectedMs + 60_000);
  });

  it('the JWKS publishes a retired key until it expires, and not after', async () => {
    const generator = app.get<RsaKeyPairGenerator>(RSA_KEY_PAIR_GENERATOR);
    const insertRetired = async (expiresAt: Date) => {
      const pair = await generator.generate();
      const row = await prisma.signingKey.create({
        data: {
          kid: pair.kid,
          algorithm: 'RS256',
          privatePem: pair.privatePem,
          publicPem: pair.publicPem,
          isCurrent: false,
          retiredAt: new Date(Date.now() - 60 * 60 * 1000),
          expiresAt,
        },
      });
      insertedKeyIds.push(row.id);
      return pair.kid;
    };
    const stillValid = await insertRetired(
      new Date(Date.now() + 10 * 60 * 1000),
    );
    const expired = await insertRetired(new Date(Date.now() - 60 * 1000));

    const jwks = await request(app.getHttpServer()).get(
      '/.well-known/jwks.json',
    );
    expect(jwks.status).toBe(200);
    const kids = (jwks.body as { keys: Array<{ kid: string }> }).keys.map(
      (k) => k.kid,
    );
    expect(kids).toContain(stillValid);
    expect(kids).not.toContain(expired);
  });
});
