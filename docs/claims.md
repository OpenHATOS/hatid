# Human scopes and claims

These rules apply to newly issued human tokens across authorization code, refresh and device grants. The table describes granted scopes. Requesting a scope does not guarantee it is granted. ID tokens are snapshots at issue or refresh. UserInfo reads current user information on each call.

| Granted scope | ID token | UserInfo | Access token / authority |
| --- | --- | --- | --- |
| `openid` | `iss`, `sub`, `aud`, `iat`, `exp`, `auth_time`, plus `nonce` and `sid` when applicable. No `preferred_username` by itself. | `sub` | Enables ID token and UserInfo. |
| `profile` | With `openid`, `preferred_username`, and `name` if a display name is set. | With `openid`, the current username and display name if set. | No profile fields. |
| `email` | With `openid`, `email` and `email_verified` when email is set. | With `openid`, the same rule, read currently. | No email fields. |
| `groups` | With `openid`, group names at issuance, possibly empty. | With `openid`, current group names, possibly empty. | No `groups` claim. |
| `offline_access` | No additional user claim. | No additional user claim. | Permits a refresh token. |
| `hatid:admin` | No additional user claim. | No additional user claim. | Scope permits administration only while the user is currently an administrator. |

With both `openid` and `email`, a verified address is shared with `email_verified=true` and an unverified address with `email_verified=false`. If no email is set, both claims are omitted.

Without `openid`, no ID token is issued and UserInfo returns HTTP 403 `insufficient_scope`, even if other scopes were granted. Human access tokens contain `iss`, `sub`, `aud`, `exp`, `iat`, `scope`, `client_id`, `jti` and `access_generation`. `sid` and `grant` are present when applicable. They identify a user and carry technical identifiers, but no profile, email or group fields.

The server's UserInfo and admin endpoints check current user state, token generation and revocation. Admin also checks `hatid:admin` and current `hatid-admins` membership. Offline verification cannot see later changes. An already issued ID token retains its snapshot until expiry. See [token lifetimes](../README.md#lifetimes-of-tokens).

New tokens from refresh retain the original approved scope. A supplied refresh scope parameter does not add or reduce it. User data in a new ID token is read again when it is issued. Removing a registered scope included in the grant blocks code redemption and refresh without spending the code or refresh token. Restore that scope or sign in again for reduced permissions.

For device grants, a non-administrator requesting `hatid:admin` may approve a grant without it if all other requested permissions remain valid and at least one remains. The grant never silently gains permissions. If an originally requested scope is removed from the client registration or the device grant is removed before display, the prompt offers only Deny, regardless of user status. If permission is withdrawn after display, approval can be refused. Denial remains possible with a valid pending confirmation and live session. If a scope is dropped after approval, polling fails with `invalid_scope`.

## Upgrade and relying parties

New ID tokens carry `preferred_username` only with `profile`. Relying parties that relied on the previous `openid`-only behavior must register and request `profile` and obtain a new authorization. Refresh cannot add it. Existing ID tokens remain valid until ordinary expiry. During a staggered upgrade, all issuers must have the fix for this guarantee. Subject and audience remain stable. Use issuer plus `sub` as the stable account key. [OpenID Core §5.4](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims) groups the username under `profile`. [§5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) describes issuer and subject stability. The narrowing is hatid policy.

The CLI requests `profile` and treats claims as opaque. The checked-in [Grafana example](../deploy/compose/rp/README.md) requests `profile` for `preferred_username`.

## Introspection

`POST /introspect` follows [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2) and is governed by the [V1 audience decision](api-audiences.md#v1-introspection-and-lifecycle). An active answer carries token metadata only and adds no user attribute. It omits `jti`, `username`, `sid`, `grant`, `access_generation`, and all profile, email and group data. An active access token carries `active`, the issuer, `sub`, `aud`, `client_id`, `scope`, `token_type`, `iat` and `exp`. An active refresh token carries `active`, the issuer, `sub`, `client_id`, `scope` and `exp` only, with no `aud`, `token_type` or `iat`. ID tokens are never active. Every other token that is not active gets HTTP 200 with exactly `{"active":false}`. HTTP errors, including 401, 429 and 500, mean the token was not verified and are never active. The exact fields are listed in the [introspection response](api-audiences.md#introspection-response).

Keep diagnostics free of credentials, token values and user claims.
