/**
 * Public app registration gate — full integration.
 *
 * Registering an app is an operator action. The public `POST /v1/apps`
 * (and GraphQL `registerApp`) exist for development and are controlled by
 * PUBLIC_APP_REGISTRATION (default: on outside production, off in
 * production). In production apps are registered on the admin plane
 * (`POST /admin/apps`, `npm run admin -- apps register`, covered by
 * admin-plane.e2e-spec.ts); admin keys are never accepted on the public
 * port.
 */

import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication, ValidationPipe } from '@nestjs/common';
import request from 'supertest';
import { PublicTestModule } from './public-test.module';
import { GraphqlDomainErrorFilter } from '../src/graphql/graphql-domain-error.filter';
import { teardown } from './harness';

async function boot(): Promise<{
  module: TestingModule;
  app: INestApplication;
}> {
  const module = await Test.createTestingModule({
    imports: [PublicTestModule],
  }).compile();
  const app = module.createNestApplication();
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
    }),
  );
  app.setGlobalPrefix('v1', { exclude: ['graphql'] });
  app.useGlobalFilters(new GraphqlDomainErrorFilter());
  await app.init();
  return { module, app };
}

const body = () => ({
  name: `gate-${Date.now()}`,
  contactEmail: 'ops@cerberus.local',
  ttlSeconds: 3600,
});

describe('Public app registration: disabled (production setting)', () => {
  let module: TestingModule;
  let app: INestApplication;

  beforeAll(async () => {
    process.env.PUBLIC_APP_REGISTRATION = 'false';
    ({ module, app } = await boot());
  });

  afterAll(async () => {
    await app.close();
    await module.close();
    delete process.env.PUBLIC_APP_REGISTRATION;
    await teardown();
  });

  it('refuses POST /v1/apps (403 app.registration.disabled)', async () => {
    const res = await request(app.getHttpServer())
      .post('/v1/apps')
      .send(body());
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('app.registration.disabled');
  });

  it('refuses it even with an admin-looking bearer token (admin keys are not accepted here)', async () => {
    const res = await request(app.getHttpServer())
      .post('/v1/apps')
      .set(
        'Authorization',
        `Bearer cerb_admin_${'0'.repeat(32)}_${'a'.repeat(43)}`,
      )
      .send(body());
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('app.registration.disabled');
  });

  it('refuses GraphQL registerApp', async () => {
    const res = await request(app.getHttpServer())
      .post('/graphql')
      .send({
        query: `mutation { registerApp(input:{name:"gate-gql-${Date.now()}",contactEmail:"ops@cerberus.local"}) { app { id } } }`,
      });
    expect(res.body.data).toBeNull();
    expect(res.body.errors[0].extensions.domainCode).toBe(
      'app.registration.disabled',
    );
  });
});

describe('Public app registration: enabled (development default)', () => {
  let module: TestingModule;
  let app: INestApplication;

  beforeAll(async () => {
    delete process.env.PUBLIC_APP_REGISTRATION;
    ({ module, app } = await boot());
  });

  afterAll(async () => {
    await app.close();
    await module.close();
    await teardown();
  });

  it('registers an app and returns a cerb_app_ key once', async () => {
    const res = await request(app.getHttpServer())
      .post('/v1/apps')
      .send(body());
    expect(res.status).toBe(201);
    expect(res.body.apiKey).toMatch(/^cerb_app_[A-Za-z0-9_-]{43}$/);
  });
});
