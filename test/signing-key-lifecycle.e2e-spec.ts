/**
 * Signing-key lifecycle — integration (real Postgres, HTTP).
 *
 *   1. Private keys are stored sealed: after `resealPrivateKeys` no row
 *      holds a PEM in clear.
 *   2. The JWKS is cacheable (Cache-Control max-age) and publishes public
 *      parameters only.
 *   3. A normal rotation keeps tokens signed by the old key valid, and new
 *      tokens carry the new kid.
 *   4. A token signed by an EXPIRED key (what an emergency rotation
 *      leaves behind) is refused.
 *
 * The emergency rotation itself is not run here: the database is shared
 * with suites running in parallel, and expiring the active key would
 * invalidate their tokens. Its state changes are unit-tested in
 * `signing-key-lifecycle.service.spec.ts`.
 */

import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication, ValidationPipe } from '@nestjs/common';
import request from 'supertest';
import { PrismaClient } from '@prisma/client';
import { SignJWT, decodeProtectedHeader, importPKCS8 } from 'jose';
import { ConfigService } from '@nestjs/config';
import { PublicTestModule } from './public-test.module';
import { teardown, uniqueEmail } from './harness';
import { SigningKeyLifecycleService } from '../src/authorization/application/services/signing-key-lifecycle.service';
import { RotateSigningKeyUseCase } from '../src/authorization/application/use-cases/rotate-signing-key.use-case';
import {
  RSA_KEY_PAIR_GENERATOR,
  RsaKeyPairGenerator,
} from '../src/authorization/infrastructure/crypto/jose-rsa-key-pair-generator';
import {
  PRIVATE_KEY_CIPHER,
  PrivateKeyCipher,
} from '../src/authorization/domain/ports/private-key-cipher.port';

describe('Signing-key lifecycle (integration)', () => {
  let module: TestingModule;
  let app: INestApplication;
  let prisma: PrismaClient;
  const password = 'correct horse battery 42!';
  const insertedKids: string[] = [];

  const loginToken = async () => {
    const email = uniqueEmail('sk-life');
    await request(app.getHttpServer())
      .post('/v1/identity/register')
      .send({ email, password })
      .expect(201);
    const res = await request(app.getHttpServer())
      .post('/v1/auth/login')
      .send({ email, password })
      .expect(200);
    return (res.body as { accessToken: string }).accessToken;
  };

  const me = (token: string) =>
    request(app.getHttpServer())
      .get('/v1/identity/me')
      .set('Authorization', `Bearer ${token}`);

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
    await app.init();
    prisma = new PrismaClient();
    await prisma.$connect();
  });

  afterAll(async () => {
    if (insertedKids.length > 0) {
      await prisma.signingKey.deleteMany({
        where: { kid: { in: insertedKids } },
      });
    }
    await prisma.$disconnect().catch(() => undefined);
    await app.close();
    await module.close();
    await teardown();
  });

  it('stores private keys sealed, never in clear', async () => {
    await app.get(SigningKeyLifecycleService).resealPrivateKeys();
    const rows = await prisma.signingKey.findMany({
      where: { OR: [{ expiresAt: null }, { expiresAt: { gt: new Date() } }] },
    });
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) {
      expect(row.privatePem.startsWith('sk1:')).toBe(true);
      expect(row.privatePem).not.toContain('PRIVATE KEY');
    }
  });

  it('serves a cacheable JWKS with public parameters only', async () => {
    const res = await request(app.getHttpServer())
      .get('/.well-known/jwks.json')
      .expect(200);
    expect(res.headers['cache-control']).toMatch(/public, max-age=\d+/);
    const keys = (res.body as { keys: Array<Record<string, unknown>> }).keys;
    expect(keys.length).toBeGreaterThan(0);
    for (const key of keys) {
      expect(key.kty).toBe('RSA');
      expect(key.d).toBeUndefined(); // no private exponent
    }
  });

  it('a normal rotation keeps old tokens valid and signs new ones with the new key', async () => {
    const before = await loginToken();
    const oldKid = decodeProtectedHeader(before).kid;

    const result = await app
      .get(RotateSigningKeyUseCase)
      .execute({ actor: 'test' });
    expect(result.retiredKid).toBe(oldKid);

    await me(before).expect(200);

    const after = await loginToken();
    expect(decodeProtectedHeader(after).kid).toBe(result.kid);
    await me(after).expect(200);
  });

  it('refuses a token signed by an expired key', async () => {
    const generator = app.get<RsaKeyPairGenerator>(RSA_KEY_PAIR_GENERATOR);
    const cipher = app.get<PrivateKeyCipher>(PRIVATE_KEY_CIPHER);
    const pair = await generator.generate();
    await prisma.signingKey.create({
      data: {
        kid: pair.kid,
        algorithm: 'RS256',
        privatePem: cipher.seal(pair.privatePem, pair.kid),
        publicPem: pair.publicPem,
        status: 'RETIRED',
        activatedAt: new Date(Date.now() - 2 * 60 * 60 * 1000),
        retiredAt: new Date(Date.now() - 60 * 60 * 1000),
        expiresAt: new Date(Date.now() - 60 * 1000),
      },
    });
    insertedKids.push(pair.kid);

    // A perfectly formed token, except that its key has expired.
    const config = app.get(ConfigService);
    const token = await new SignJWT({
      typ: 'user',
      sub: '00000000-0000-0000-0000-000000000000',
      scope: 'auth:read',
    })
      .setProtectedHeader({ alg: 'RS256', kid: pair.kid, typ: 'JWT' })
      .setIssuer(config.getOrThrow<string>('jwt.issuer'))
      .setAudience(config.getOrThrow<string>('jwt.audienceDefault'))
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(await importPKCS8(pair.privatePem, 'RS256'));

    await me(token).expect(401);
  });
});
