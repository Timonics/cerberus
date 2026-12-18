import {
  Injectable,
  Logger,
  OnApplicationBootstrap,
  OnModuleDestroy,
} from '@nestjs/common';
import { SigningKeyLifecycleService } from './signing-key-lifecycle.service';

/** How often the rotation schedule is checked. */
const TICK_INTERVAL_MS = 60_000;

/**
 * Runs the signing-key lifecycle inside the public app:
 *
 *   * at boot (before the listener accepts traffic): seal any legacy
 *     plaintext private keys, then make sure a key is active — a fresh
 *     deployment can issue tokens without a manual bootstrap step;
 *   * every minute: `tick()` pre-publishes and promotes keys on the
 *     rotation schedule (SIGNING_KEY_ROTATION_DAYS).
 *
 * Several replicas may run this; the lifecycle's advisory lock makes
 * concurrent ticks harmless.
 */
@Injectable()
export class SigningKeyScheduler
  implements OnApplicationBootstrap, OnModuleDestroy
{
  private readonly logger = new Logger(SigningKeyScheduler.name);
  private timer: NodeJS.Timeout | null = null;
  private running = false;

  public constructor(private readonly lifecycle: SigningKeyLifecycleService) {}

  public async onApplicationBootstrap(): Promise<void> {
    await this.lifecycle.resealPrivateKeys();
    const { kid, created } = await this.lifecycle.ensureActiveKey();
    this.logger.log(
      created
        ? `Created the first signing key kid=${kid}`
        : `Active signing key kid=${kid}`,
    );
    this.timer = setInterval(() => void this.tick(), TICK_INTERVAL_MS);
    this.timer.unref();
  }

  public onModuleDestroy(): void {
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  private async tick(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      await this.lifecycle.tick();
    } catch (err) {
      this.logger.error('Signing-key lifecycle tick failed', err as Error);
    } finally {
      this.running = false;
    }
  }
}
