import { CanActivate, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { AppConfig } from '../../../config/configuration';
import { DomainError } from '../../../shared/domain';

/**
 * Gate for self-service app registration on the PUBLIC API
 * (`POST /v1/apps`, GraphQL `registerApp`).
 *
 * Registering an app is an operator action: in production it happens on
 * the admin plane (`POST /admin/apps`, or `npm run admin -- apps
 * register`). The public route exists for local development and tests,
 * and is off unless PUBLIC_APP_REGISTRATION is true (default: on outside
 * production, off in production). Admin keys are never accepted on the
 * public port.
 */
@Injectable()
export class PublicAppRegistrationGuard implements CanActivate {
  public constructor(private readonly config: ConfigService) {}

  public canActivate(): boolean {
    const enabled =
      this.config.getOrThrow<AppConfig['apps']>('apps').publicRegistration;
    if (!enabled) {
      throw new DomainError(
        'app.registration.disabled',
        'App registration is an operator action: use the admin API (POST /admin/apps) or `npm run admin -- apps register`',
      );
    }
    return true;
  }
}
