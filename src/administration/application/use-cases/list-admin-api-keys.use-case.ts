import { Inject, Injectable } from '@nestjs/common';
import {
  TRANSACTION_RUNNER,
  TransactionRunner,
  Tx,
} from '../../../shared/domain';
import { AdminApiKey } from '../../domain/aggregates/admin-api-key';
import {
  ADMIN_API_KEY_REPOSITORY,
  AdminApiKeyRepository,
} from '../../domain/ports/admin-api-key.repository.port';

/** Every admin key (live, expired, revoked), newest first. No secrets. */
@Injectable()
export class ListAdminApiKeysUseCase {
  public constructor(
    @Inject(TRANSACTION_RUNNER) private readonly txRunner: TransactionRunner,
    @Inject(ADMIN_API_KEY_REPOSITORY)
    private readonly repo: AdminApiKeyRepository,
  ) {}

  public execute(): Promise<ReadonlyArray<AdminApiKey>> {
    return this.txRunner.run((tx: Tx) => this.repo.listAll(tx));
  }
}

/** The operator-facing view of a key: never the hash or lookup token. */
export function adminApiKeyView(key: AdminApiKey, now: Date) {
  return {
    id: key.id,
    name: key.name,
    permissions: [...key.permissions],
    status:
      key.revokedAt !== null
        ? 'revoked'
        : key.isAliveAt(now)
          ? 'active'
          : 'expired',
    format: key.lookupToken === null ? 'cerb_admin' : 'legacy',
    createdAt: key.createdAt.toISOString(),
    createdBy: key.createdBy,
    lastUsedAt: key.lastUsedAt?.toISOString() ?? null,
    expiresAt: key.expiresAt.toISOString(),
    revokedAt: key.revokedAt?.toISOString() ?? null,
    notes: key.notes,
  };
}
