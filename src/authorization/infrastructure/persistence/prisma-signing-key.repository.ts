import {
  Prisma,
  PrismaClient,
  SigningKey as SigningKeyRow,
} from '@prisma/client';
import { Injectable } from '@nestjs/common';
import { Tx } from '../../../shared/domain/persistence/tx';
import { SigningKey } from '../../domain/aggregates/signing-key';
import { SigningKeyRepository } from '../../domain/ports/signing-key.repository.port';

type PrismaTx = Prisma.TransactionClient | PrismaClient;

/**
 * Arbitrary, fixed advisory-lock id for signing-key lifecycle changes
 * ("cerberus" in ASCII, as a bigint). Only this repository uses it.
 */
const LIFECYCLE_LOCK_ID = 0x6365726265727573n;

/** Prisma adapter for `SigningKeyRepository`. */
@Injectable()
export class PrismaSigningKeyRepository extends SigningKeyRepository {
  public async lockLifecycle(tx: Tx): Promise<void> {
    const client = tx as PrismaTx;
    // Transaction-scoped: released automatically at commit/rollback.
    await client.$executeRaw`SELECT pg_advisory_xact_lock(${LIFECYCLE_LOCK_ID})`;
  }

  public async findActive(tx: Tx): Promise<SigningKey | null> {
    const row = await (tx as PrismaTx).signingKey.findFirst({
      where: { status: 'ACTIVE' },
    });
    return row ? toDomain(row) : null;
  }

  public async findNext(tx: Tx): Promise<SigningKey | null> {
    const row = await (tx as PrismaTx).signingKey.findFirst({
      where: { status: 'NEXT' },
    });
    return row ? toDomain(row) : null;
  }

  public async findByKid(tx: Tx, kid: string): Promise<SigningKey | null> {
    const row = await (tx as PrismaTx).signingKey.findUnique({
      where: { kid },
    });
    return row ? toDomain(row) : null;
  }

  public async findVerifyingAt(
    tx: Tx,
    when: Date,
  ): Promise<ReadonlyArray<SigningKey>> {
    const rows = await (tx as PrismaTx).signingKey.findMany({
      where: { OR: [{ expiresAt: null }, { expiresAt: { gt: when } }] },
      orderBy: { createdAt: 'desc' },
    });
    return rows.map(toDomain);
  }

  public async findAll(tx: Tx): Promise<ReadonlyArray<SigningKey>> {
    const rows = await (tx as PrismaTx).signingKey.findMany({
      orderBy: { createdAt: 'asc' },
    });
    return rows.map(toDomain);
  }

  public async save(tx: Tx, key: SigningKey): Promise<SigningKey> {
    const data = {
      privatePem: key.sealedPrivateKey,
      status: key.status,
      activatedAt: key.activatedAt,
      retiredAt: key.retiredAt,
      expiresAt: key.expiresAt,
    };
    const row = await (tx as PrismaTx).signingKey.upsert({
      where: { kid: key.kid },
      create: {
        id: key.id,
        kid: key.kid,
        algorithm: key.algorithm,
        publicPem: key.publicPem,
        createdAt: key.createdAt,
        ...data,
      },
      update: data,
    });
    return toDomain(row);
  }
}

function toDomain(row: SigningKeyRow): SigningKey {
  return SigningKey.fromPersistence({
    id: row.id,
    kid: row.kid,
    algorithm: row.algorithm,
    sealedPrivateKey: row.privatePem,
    publicPem: row.publicPem,
    createdAt: row.createdAt,
    status: row.status,
    activatedAt: row.activatedAt,
    retiredAt: row.retiredAt,
    expiresAt: row.expiresAt,
  });
}
