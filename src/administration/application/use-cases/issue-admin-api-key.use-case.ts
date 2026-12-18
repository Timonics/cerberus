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
import {
  AdminApiKey,
  generateAdminApiKeyPlaintext,
} from '../../domain/aggregates/admin-api-key';
import {
  ADMIN_API_KEY_REPOSITORY,
  AdminApiKeyRepository,
} from '../../domain/ports/admin-api-key.repository.port';
import {
  grantsPermission,
  parseAdminPermissions,
} from '../../domain/value-objects/admin-permission';
import { hashApiSecret } from '../../../shared/infrastructure/security/api-secret-hash';
import { RecordAuditEventUseCase } from '../../../engagement/application/use-cases/record-audit-event.use-case';

export interface IssueAdminApiKeyInput {
  name: string;
  createdBy: string;
  ttlSeconds: number;
  /** What the new key may do (AdminPermission names, or `*`). */
  permissions: ReadonlyArray<string>;
  notes?: string;
  /**
   * The permissions of the admin key making the request. A key can only
   * grant what it holds itself. Null for the operator CLI, which runs
   * with the service's own authority.
   */
  grantorPermissions: ReadonlyArray<string> | null;
}

export interface IssueAdminApiKeyResult {
  key: AdminApiKey;
  /** Shown once; never stored or retrievable again. */
  plaintextToken: string;
}

@Injectable()
export class IssueAdminApiKeyUseCase {
  public constructor(
    @Inject(TRANSACTION_RUNNER) private readonly txRunner: TransactionRunner,
    @Inject(CLOCK) private readonly clock: Clock,
    @Inject(ID_GENERATOR) private readonly idGenerator: IdGenerator,
    @Inject(ADMIN_API_KEY_REPOSITORY)
    private readonly repo: AdminApiKeyRepository,
    private readonly recordAuditEventUc: RecordAuditEventUseCase,
  ) {}

  public async execute(
    input: IssueAdminApiKeyInput,
  ): Promise<IssueAdminApiKeyResult> {
    const permissions = parseAdminPermissions(input.permissions);
    if (input.grantorPermissions !== null) {
      const grantor = input.grantorPermissions;
      const beyond = permissions.filter((p) =>
        p === '*' ? !grantor.includes('*') : !grantsPermission(grantor, p),
      );
      if (beyond.length > 0) {
        throw new DomainError(
          'admin.permission.escalation',
          `This key cannot grant permissions it does not hold: ${beyond.join(', ')}`,
          { beyond },
        );
      }
    }

    const id = this.idGenerator.generate();
    const plaintextToken = generateAdminApiKeyPlaintext(id);
    const key = await this.txRunner.run<AdminApiKey>((tx: Tx) =>
      this.repo.save(
        tx,
        AdminApiKey.issue({
          id,
          name: input.name,
          keyHash: hashApiSecret(plaintextToken),
          permissions,
          createdBy: input.createdBy,
          clock: this.clock,
          ttlSeconds: input.ttlSeconds,
          notes: input.notes,
        }),
      ),
    );

    await this.recordAuditEventUc.execute({
      userId: null,
      eventType: 'admin.api_key.issued',
      payload: {
        keyId: key.id,
        name: key.name,
        permissions: [...key.permissions],
        createdBy: key.createdBy,
      },
    });
    return { key, plaintextToken };
  }
}
