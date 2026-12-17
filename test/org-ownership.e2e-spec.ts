/**
 * Organization ownership — integration (real Postgres).
 *
 *   1. Registering into an existing org (through an app bound to it)
 *      makes the user a MEMBER — even when the org has no members yet.
 *      (The first registrant into an empty, operator-created org used
 *      to become its OWNER.)
 *   2. `AssignOrganizationOwnerUseCase` (operator / bootstrap CLI) makes
 *      an existing user OWNER: a member of the org is promoted in
 *      place; a user from another org is moved in. Both are audited.
 */

import { Test, TestingModule } from '@nestjs/testing';
import { PrismaClient } from '@prisma/client';
import { PublicTestModule } from './public-test.module';
import { teardown, uniqueEmail } from './harness';
import { CreateOrganizationUseCase } from '../src/identity/application/use-cases/create-organization.use-case';
import { RegisterUserUseCase } from '../src/identity/application/use-cases/register-user.use-case';
import { AssignOrganizationOwnerUseCase } from '../src/identity/application/use-cases/assign-organization-owner.use-case';

describe('Organization ownership (integration)', () => {
  let module: TestingModule;
  let prisma: PrismaClient;
  let createOrg: CreateOrganizationUseCase;
  let registerUser: RegisterUserUseCase;
  let assignOwner: AssignOrganizationOwnerUseCase;
  const password = 'correct horse battery 42!';

  const membershipOf = (userId: string) =>
    prisma.membership.findFirstOrThrow({ where: { userId } });

  beforeAll(async () => {
    module = await Test.createTestingModule({
      imports: [PublicTestModule],
    }).compile();
    await module.init();
    createOrg = module.get(CreateOrganizationUseCase);
    registerUser = module.get(RegisterUserUseCase);
    assignOwner = module.get(AssignOrganizationOwnerUseCase);
    prisma = new PrismaClient();
    await prisma.$connect();
  });

  afterAll(async () => {
    await prisma.$disconnect().catch(() => undefined);
    await module.close();
    await teardown();
  });

  it('the first user to join an empty operator-created org is a MEMBER, not its OWNER', async () => {
    const slug = `owner-${Date.now().toString(36)}`;
    const org = await createOrg.execute({
      slug,
      name: 'Operator Org',
      callerKeyId: 'test',
    });

    const first = await registerUser.execute({
      email: uniqueEmail('own-first'),
      password,
      appDefaultOrgSlug: slug, // as if registering through an app bound to it
    });
    expect(first.organizationId).toBe(org.organization.id.value);
    expect(first.autoCreatedOrg).toBe(false);
    expect((await membershipOf(first.userId)).role).toBe('MEMBER');
  });

  it('assigns an owner: promotes a member in place, or moves a user in', async () => {
    const slug = `assign-${Date.now().toString(36)}`;
    const org = await createOrg.execute({
      slug,
      name: 'Assign Org',
      callerKeyId: 'test',
    });
    const orgId = org.organization.id.value;

    // A member of the org is promoted in place.
    const memberEmail = uniqueEmail('own-member');
    const member = await registerUser.execute({
      email: memberEmail,
      password,
      appDefaultOrgSlug: slug,
    });
    const promoted = await assignOwner.execute({
      email: memberEmail,
      organizationSlug: slug,
      actor: 'test',
    });
    expect(promoted.previousOrganizationId).toBeNull();
    expect(await membershipOf(member.userId)).toMatchObject({
      organizationId: orgId,
      role: 'OWNER',
    });

    // A user from their own personal org is moved in as OWNER.
    const outsiderEmail = uniqueEmail('own-outsider');
    const outsider = await registerUser.execute({
      email: outsiderEmail,
      password,
    });
    expect(outsider.autoCreatedOrg).toBe(true);
    const moved = await assignOwner.execute({
      email: outsiderEmail,
      organizationSlug: slug,
      actor: 'test',
    });
    expect(moved.previousOrganizationId).toBe(outsider.organizationId);
    expect(await membershipOf(outsider.userId)).toMatchObject({
      organizationId: orgId,
      role: 'OWNER',
    });
    const user = await prisma.user.findUniqueOrThrow({
      where: { id: outsider.userId },
    });
    expect(user.organizationId).toBe(orgId);

    const audit = await prisma.auditLog.findFirst({
      where: {
        userId: outsider.userId,
        eventType: 'admin.organization.owner_assigned',
      },
    });
    expect(audit).not.toBeNull();
  });

  it('refuses unknown users and orgs', async () => {
    await expect(
      assignOwner.execute({
        email: uniqueEmail('own-nobody'),
        organizationSlug: 'does-not-matter',
        actor: 'test',
      }),
    ).rejects.toMatchObject({ code: 'identity.user.not_found' });

    const { email } = { email: uniqueEmail('own-noorg') };
    await registerUser.execute({ email, password });
    await expect(
      assignOwner.execute({
        email,
        organizationSlug: `missing-${Date.now().toString(36)}`,
        actor: 'test',
      }),
    ).rejects.toMatchObject({ code: 'identity.organization.not_found' });
  });
});
