import { Inject, Injectable } from '@nestjs/common';
import {
  CLOCK,
  Clock,
  DomainError,
  TRANSACTION_RUNNER,
  TransactionRunner,
  Tx,
} from '../../../shared/domain';
import {
  AdminApiKey,
  adminApiKeyIdFrom,
} from '../../domain/aggregates/admin-api-key';
import {
  ADMIN_API_KEY_REPOSITORY,
  AdminApiKeyRepository,
} from '../../domain/ports/admin-api-key.repository.port';
import { AdminApiKeyLookupTokenService } from '../../infrastructure/security/admin-api-key-lookup-token.service';
import { verifyApiSecret } from '../../../shared/infrastructure/security/api-secret-hash';

export interface VerifyAdminApiKeyInput {
  plaintextToken: string;
}

export interface VerifyAdminApiKeyResult {
  adminKeyId: string;
  permissions: ReadonlyArray<string>;
}

/**
 * Authenticate an admin API key.
 *
 *   * `cerb_admin_<id>_<secret>`: the row is found by the id inside the
 *     token, then the whole token is checked against its SHA-256 hash.
 *   * Legacy keys (no prefix): found by HMAC lookup token, then checked
 *     against their argon2 hash.
 *
 * Returns null for an unknown key or a wrong secret. A known key that is
 * revoked or expired gets a distinct error (operators can tell "rotated
 * away" from "typo"; both are 401). Successful use updates `lastUsedAt`.
 */
@Injectable()
export class VerifyAdminApiKeyUseCase {
  public constructor(
    @Inject(TRANSACTION_RUNNER) private readonly txRunner: TransactionRunner,
    @Inject(CLOCK) private readonly clock: Clock,
    @Inject(ADMIN_API_KEY_REPOSITORY)
    private readonly repo: AdminApiKeyRepository,
    private readonly lookupTokenSvc: AdminApiKeyLookupTokenService,
  ) {}

  public async execute(
    input: VerifyAdminApiKeyInput,
  ): Promise<VerifyAdminApiKeyResult | null> {
    const plaintext = input.plaintextToken?.trim();
    if (!plaintext) return null;

    const id = adminApiKeyIdFrom(plaintext);
    const key = await this.txRunner.run<AdminApiKey | null>((tx: Tx) =>
      id
        ? this.repo.findById(tx, id)
        : this.repo.findByLookupToken(
            tx,
            this.lookupTokenSvc.compute(plaintext),
          ),
    );
    if (!key || !(await verifyApiSecret(key.keyHash, plaintext))) {
      return null;
    }

    const now = this.clock.now();
    if (key.revokedAt !== null) {
      throw new DomainError(
        'admin.api_key.revoked',
        'Admin API key has been revoked',
      );
    }
    if (!key.isAliveAt(now)) {
      throw new DomainError(
        'admin.api_key.expired',
        'Admin API key has expired',
      );
    }

    await this.txRunner.run((tx: Tx) => this.repo.markUsed(tx, key.id, now));
    return { adminKeyId: key.id, permissions: key.permissions };
  }
}
