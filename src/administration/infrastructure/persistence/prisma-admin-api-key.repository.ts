import { Injectable } from '@nestjs/common';
import {
  AdminApiKey as AdminApiKeyRow,
  Prisma,
  PrismaClient,
} from '@prisma/client';
import { Tx } from '../../../shared/domain/persistence/tx';
import { AdminApiKey } from '../../domain/aggregates/admin-api-key';
import { AdminApiKeyRepository } from '../../domain/ports/admin-api-key.repository.port';

type PrismaTx = Prisma.TransactionClient | PrismaClient;

@Injectable()
export class PrismaAdminApiKeyRepository extends AdminApiKeyRepository {
  public async findById(tx: Tx, id: string): Promise<AdminApiKey | null> {
    const row = await (tx as PrismaTx).adminApiKey.findUnique({
      where: { id },
    });
    return row ? toDomain(row) : null;
  }

  public async findByLookupToken(
    tx: Tx,
    lookupToken: string,
  ): Promise<AdminApiKey | null> {
    const row = await (tx as PrismaTx).adminApiKey.findUnique({
      where: { lookupToken },
    });
    return row ? toDomain(row) : null;
  }

  public async save(tx: Tx, key: AdminApiKey): Promise<AdminApiKey> {
    const row = await (tx as PrismaTx).adminApiKey.upsert({
      where: { id: key.id },
      create: {
        id: key.id,
        name: key.name,
        keyHash: key.keyHash,
        lookupToken: key.lookupToken,
        permissions: [...key.permissions],
        createdAt: key.createdAt,
        createdBy: key.createdBy,
        lastUsedAt: key.lastUsedAt,
        expiresAt: key.expiresAt,
        revokedAt: key.revokedAt,
        notes: key.notes,
      },
      update: { lastUsedAt: key.lastUsedAt, revokedAt: key.revokedAt },
    });
    return toDomain(row);
  }

  public async listAll(tx: Tx): Promise<ReadonlyArray<AdminApiKey>> {
    const rows = await (tx as PrismaTx).adminApiKey.findMany({
      orderBy: { createdAt: 'desc' },
    });
    return rows.map(toDomain);
  }

  public async markUsed(tx: Tx, id: string, when: Date): Promise<void> {
    await (tx as PrismaTx).adminApiKey.update({
      where: { id },
      data: { lastUsedAt: when },
    });
  }
}

function toDomain(row: AdminApiKeyRow): AdminApiKey {
  return AdminApiKey.fromPersistence({
    id: row.id,
    name: row.name,
    keyHash: row.keyHash,
    lookupToken: row.lookupToken,
    permissions: row.permissions,
    createdAt: row.createdAt,
    createdBy: row.createdBy,
    lastUsedAt: row.lastUsedAt,
    expiresAt: row.expiresAt,
    revokedAt: row.revokedAt,
    notes: row.notes,
  });
}
