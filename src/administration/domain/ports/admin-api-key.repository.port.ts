import { Tx } from '../../../shared/domain';
import { AdminApiKey } from '../aggregates/admin-api-key';

export abstract class AdminApiKeyRepository {
  public abstract findById(tx: Tx, id: string): Promise<AdminApiKey | null>;

  /** Legacy keys only: find by HMAC lookup token, whatever its state. */
  public abstract findByLookupToken(
    tx: Tx,
    lookupToken: string,
  ): Promise<AdminApiKey | null>;

  public abstract save(tx: Tx, key: AdminApiKey): Promise<AdminApiKey>;

  /** Every key, newest first. */
  public abstract listAll(tx: Tx): Promise<ReadonlyArray<AdminApiKey>>;

  public abstract markUsed(tx: Tx, id: string, when: Date): Promise<void>;
}

export const ADMIN_API_KEY_REPOSITORY = Symbol('AdminApiKeyRepository');
