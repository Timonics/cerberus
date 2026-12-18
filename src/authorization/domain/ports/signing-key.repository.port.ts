import { Tx } from '../../../shared/domain/persistence/tx';
import { SigningKey } from '../aggregates/signing-key';

/**
 * Persistence for signing keys.
 *
 * Lifecycle changes (create, activate, retire) are made by
 * `SigningKeyLifecycleService` only, inside one transaction that first
 * takes `lockLifecycle` — so two processes (replicas, the admin app, the
 * CLI) can never rotate at the same time. The partial unique indexes
 * (one ACTIVE, one NEXT) are the database-level backstop.
 */
export abstract class SigningKeyRepository {
  /** Serialize lifecycle changes: a transaction-scoped advisory lock. */
  public abstract lockLifecycle(tx: Tx): Promise<void>;

  /** The key that signs new tokens, if any. */
  public abstract findActive(tx: Tx): Promise<SigningKey | null>;

  /** The pre-published key waiting to become active, if any. */
  public abstract findNext(tx: Tx): Promise<SigningKey | null>;

  public abstract findByKid(tx: Tx, kid: string): Promise<SigningKey | null>;

  /** Keys published / verifying at `when` (NEXT, ACTIVE, unexpired RETIRED). */
  public abstract findVerifyingAt(
    tx: Tx,
    when: Date,
  ): Promise<ReadonlyArray<SigningKey>>;

  /** Every key, for re-sealing private keys. */
  public abstract findAll(tx: Tx): Promise<ReadonlyArray<SigningKey>>;

  /** Insert or update the whole row. */
  public abstract save(tx: Tx, key: SigningKey): Promise<SigningKey>;
}

export const SIGNING_KEY_REPOSITORY = Symbol('SigningKeyRepository');
