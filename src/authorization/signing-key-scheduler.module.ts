import { Module } from '@nestjs/common';
import { AuthorizationModule } from './authorization.module';
import { SigningKeyScheduler } from './application/services/signing-key.scheduler';

/**
 * Boot-time key setup + scheduled rotation. Imported by the public
 * `AppModule` only: the admin app and the CLI use the lifecycle service
 * directly and must not start their own timers.
 */
@Module({
  imports: [AuthorizationModule],
  providers: [SigningKeyScheduler],
})
export class SigningKeySchedulerModule {}
