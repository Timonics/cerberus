import { SetMetadata } from '@nestjs/common';
import type { AdminPermission } from '../../domain/value-objects/admin-permission';

export const ADMIN_PERMISSION_KEY = 'admin-permission';

/**
 * The permission an admin route requires. `AdminApiKeyGuard` refuses
 * routes that don't declare one, so a new operator route can't be
 * exposed to every admin key by forgetting it.
 */
export const RequireAdminPermission = (permission: AdminPermission) =>
  SetMetadata(ADMIN_PERMISSION_KEY, permission);
