# Human scopes and claims

This describes the #67 policy for newly issued tokens across authorization code, refresh and device grants. Scopes below are granted scopes; requesting one does not guarantee it is granted. ID tokens are snapshots at issue or refresh. UserInfo reads current user information on each call.

| Granted scope | ID token | UserInfo | Access token / authority |
| --- | --- | --- | --- |
| `openid` | `iss`, `sub`, `aud`, `iat`, `exp`, `auth_time`; `nonce` and `sid` when applicable. No `preferred_username` by itself. | `sub` | Enables ID token and UserInfo; access token fields are described below. |
| `profile` | With `openid`: `preferred_username`, and `name` if a display name is set. | With `openid`: the same fields, read currently. | No profile fields. |
| `email` | With `openid` and an email set: `email` and `email_verified`, whether verified or unverified. If absent, both claims are omitted. | With `openid`: the same rule, read currently. | No email fields. |
| `groups` | With `openid`: group names at issuance. | With `openid`: current group names. | No `groups` claim. |
| `offline_access` | No additional user claim. | No additional user claim. | Permits a refresh token. |
| `hatid:admin` | No additional user claim. | No additional user claim. | Scope permits administration only while the user is currently an administrator. |

Without `openid`, no ID token is issued and UserInfo refuses access, even if other scopes were granted. Human access tokens contain `iss`, `sub`, `aud`, `exp`, `iat`, `scope`, `client_id`, `jti` and `access_generation`; `sid` and `grant` are present when applicable. They identify a user and carry technical identifiers, but no profile, email or group fields.

The server's UserInfo and admin endpoints check current user state, token generation and revocation. Admin also checks `hatid:admin` and current `hatid-admins` membership. Offline verification cannot see later changes: an already issued ID token retains its snapshot until expiry. See [token lifetimes](../README.md#lifetimes-of-tokens).

Refresh retains the original approved scope; a supplied refresh scope parameter does not add or reduce it. Removing a registered scope blocks code redemption and refresh without spending the code or refresh token; restore the scope or sign in again for reduced permissions. Before device approval, a reduction that changes the displayed permissions leaves Deny as the only choice. A scope removed after approval can cause polling to fail with `invalid_scope`.

## Upgrade and relying parties

New ID tokens carry `preferred_username` only with `profile`. Relying parties that relied on the previous `openid`-only behavior must register and request `profile` and obtain a new authorization; refresh cannot add it. Existing ID tokens remain valid until ordinary expiry. During a staggered upgrade, all issuers must have the fix for this guarantee. Subject and audience remain stable. Use issuer plus `sub` as the account key, not username or email. [OpenID Core §5.4](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims) groups the username under `profile`; [§5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) describes issuer and subject stability. The narrowing is hatid policy.

The CLI requests `profile` and treats claims as opaque. The checked-in [Grafana example](../deploy/compose/rp/README.md) requests `profile` and uses `preferred_username`; this is configuration evidence, not a new live test.

## Future introspection

Introspection is future work in [#24](https://github.com/OpenHATOS/hatid/issues/24), governed by the [V1 audience decision](api-audiences.md#v1-introspection-and-lifecycle) and informed by [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2). The target exposes active human token metadata only, with no additional user attributes; ID tokens are not accepted, and inactive responses contain only `active: false`. #24 will define the wire details.

Keep diagnostics free of credentials, token values and user claims.
