import { Inject, Injectable } from '@nestjs/common';
import {
  CLOCK,
  Clock,
  DomainError,
  ID_GENERATOR,
  IdGenerator,
  TRANSACTION_RUNNER,
  TransactionRunner,
  Tx,
} from '../../../shared/domain';
import { Membership } from '../../domain/aggregates/membership';
import { OrgSlug } from '../../domain/value-objects/org-slug';
import { Role } from '../../domain/value-objects/role';
import {
  MEMBERSHIP_REPOSITORY,
  MembershipRepository,
} from '../../domain/ports/membership.repository.port';
import {
  ORGANIZATION_REPOSITORY,
  OrganizationRepository,
} from '../../domain/ports/organization.repository.port';
import {
  USER_REPOSITORY,
  UserRepository,
} from '../../domain/ports/user.repository.port';
import { RecordAuditEventUseCase } from '../../../engagement/application/use-cases/record-audit-event.use-case';

export interface AssignOrganizationOwnerInput {
  /** Email of an existing user. */
  email: string;
  /** Slug of an existing organization. */
  organizationSlug: string;
  /** Who did it, for the audit log (e.g. `cli:bootstrap`). */
  actor: string;
}

export interface AssignOrganizationOwnerResult {
  userId: string;
  organizationId: string;
  /** The org the user belonged to before, when it was a different one. */
  previousOrganizationId: string | null;
}

/**
 * Operator action: make an existing user the OWNER of an organization.
 *
 * Registration never grants ownership of an existing org (knowing its
 * slug must not be enough), so an org created by an operator gets its
 * owner here. V1 is single-membership: a user who belongs to another
 * org (typically their auto-created personal one) is moved, exactly as
 * `CreateOwnOrganizationUseCase` moves a founder.
 */
@Injectable()
export class AssignOrganizationOwnerUseCase {
  public constructor(
    @Inject(TRANSACTION_RUNNER) private readonly txRunner: TransactionRunner,
    @Inject(CLOCK) private readonly clock: Clock,
    @Inject(ID_GENERATOR) private readonly idGenerator: IdGenerator,
    @Inject(USER_REPOSITORY) private readonly userRepo: UserRepository,
    @Inject(ORGANIZATION_REPOSITORY)
    private readonly organizationRepo: OrganizationRepository,
    @Inject(MEMBERSHIP_REPOSITORY)
    private readonly membershipRepo: MembershipRepository,
    private readonly recordAuditEventUc: RecordAuditEventUseCase,
  ) {}

  public async execute(
    input: AssignOrganizationOwnerInput,
  ): Promise<AssignOrganizationOwnerResult> {
    const slug = OrgSlug.create(input.organizationSlug);
    const email = input.email.trim().toLowerCase();

    const result = await this.txRunner.run<AssignOrganizationOwnerResult>(
      async (tx: Tx) => {
        const user = await this.userRepo.findByEmail(tx, email);
        if (!user) {
          throw new DomainError(
            'identity.user.not_found',
            'No user with that email exists',
          );
        }
        const organization = await this.organizationRepo.findBySlug(tx, slug);
        if (!organization) {
          throw new DomainError(
            'identity.organization.not_found',
            'No organization with that slug exists',
            { slug: slug.value },
          );
        }

        const current = await this.membershipRepo.findByUserId(tx, user.id);
        if (current && current.organizationId.equals(organization.id)) {
          await this.membershipRepo.save(
            tx,
            current.changeRole(Role.create('OWNER'), this.clock),
          );
          return {
            userId: user.id.value,
            organizationId: organization.id.value,
            previousOrganizationId: null,
          };
        }

        if (current) {
          await this.membershipRepo.delete(tx, current.id);
        }
        await this.membershipRepo.save(
          tx,
          Membership.create({
            id: this.idGenerator.generate(),
            clock: this.clock,
            userId: user.id,
            organizationId: organization.id,
            role: Role.create('OWNER'),
          }),
        );
        await this.userRepo.save(
          tx,
          user.moveToOrganization(this.clock, organization.id),
        );
        return {
          userId: user.id.value,
          organizationId: organization.id.value,
          previousOrganizationId: user.organizationId.value,
        };
      },
    );

    await this.recordAuditEventUc.execute({
      userId: result.userId,
      eventType: 'admin.organization.owner_assigned',
      payload: {
        organizationId: result.organizationId,
        slug: slug.value,
        previousOrganizationId: result.previousOrganizationId,
        actor: input.actor,
      },
    });
    return result;
  }
}
