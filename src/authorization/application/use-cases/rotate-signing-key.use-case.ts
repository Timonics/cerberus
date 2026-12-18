import { Injectable } from '@nestjs/common';
import {
  RotationResult,
  SigningKeyLifecycleService,
} from '../services/signing-key-lifecycle.service';
import { JwtSignerService } from '../../infrastructure/crypto/jwt-signer.service';
import { RecordAuditEventUseCase } from '../../../engagement/application/use-cases/record-audit-event.use-case';

export interface RotateSigningKeyInput {
  /**
   * The current key (and any pre-published one) is believed exposed:
   * expire it immediately, so every token it signed stops verifying,
   * instead of retiring it with the usual grace.
   */
  compromised?: boolean;
  /** Who asked, for the audit log (admin key id, `cli:bootstrap`, …). */
  actor: string;
}

/**
 * Operator rotation of the JWT signing key (admin listener, CLI).
 * Scheduled rotation runs without this, from the lifecycle scheduler.
 */
@Injectable()
export class RotateSigningKeyUseCase {
  public constructor(
    private readonly lifecycle: SigningKeyLifecycleService,
    private readonly jwtSigner: JwtSignerService,
    private readonly recordAuditEventUc: RecordAuditEventUseCase,
  ) {}

  public async execute(input: RotateSigningKeyInput): Promise<RotationResult> {
    const compromised = input.compromised === true;
    const result = await this.lifecycle.rotateNow({ compromised });
    this.jwtSigner.invalidateCache();
    await this.recordAuditEventUc.execute({
      userId: null,
      eventType: 'authorization.signing_key.rotated',
      payload: {
        kid: result.kid,
        retiredKid: result.retiredKid,
        compromised,
        actor: input.actor,
      },
    });
    return result;
  }
}
