import { IsEmail, IsOptional, IsString, Length } from 'class-validator';

/**
 * Request body for `POST /v1/identity/register`.
 *
 * Where the new user lands:
 *
 *   * With valid `X-Cerberus-App-Id` / `X-Cerberus-App-Secret` headers,
 *     in the app's default organization, as MEMBER.
 *   * Otherwise in a new personal organization, as OWNER. Once the
 *     email is verified, an organization that owns the email's domain
 *     is joined as well.
 *
 * There is deliberately no `organizationSlug` field: knowing an org's
 * slug must not be enough to join it. (The global ValidationPipe
 * rejects unknown fields, so sending one is a 400.)
 *
 * `displayName` is always optional.
 *
 * `password` is 12–128 chars (composition + breach-list checks happen in
 * the domain layer; the length cap is the same on both sides for safety).
 */
export class RegisterUserDto {
  @IsEmail({}, { message: 'email must be a valid email address' })
  public email!: string;

  @IsString()
  @Length(12, 128, { message: 'password must be 12–128 characters' })
  public password!: string;

  @IsOptional()
  @IsString()
  @Length(1, 120, { message: 'displayName must be ≤120 characters' })
  public displayName?: string;
}
