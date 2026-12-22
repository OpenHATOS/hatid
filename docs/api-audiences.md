# V1 API audiences

This record describes machine credentials, the V1 audience policy and token introspection. The external SDK remains future work under [#31](https://github.com/OpenHATOS/hatid/issues/31).

## Current human behavior

Human access and ID tokens use the application's client ID as `aud` and a user UUID as `sub`. Browser, device, refresh and built-in CLI behavior remains unchanged and needs no migration. New human registrations default to `authorization_code` and `refresh_token` grants and the `openid`, `profile`, `email`, `groups` and `offline_access` scopes. Device is an optional grant and `hatid:admin` is an explicit scope.

Human access and ID tokens last 10 minutes. Refresh tokens last 30 days from issuance and rotate on use. Native admin and UserInfo checks continue to accept an otherwise valid human access token after its issuing client is deleted, until the token expires. Introspection does not: it answers 401 to the deleted application, which is the only caller entitled to that token, as described in [V1 introspection and lifecycle](#v1-introspection-and-lifecycle). See [application deletion](../README.md#updating-deleting-and-the-built-in-client) and [token revocation](../README.md#revoking-a-token-revoke).

## V1 target and issuance

Each confidential machine-only client has one immutable target within the same issuer. Caller A points to a different eligible confidential API registration B by B's server-generated application UUID. B may be an existing confidential relying party or a resource-only registration. It must have a usable secret and no target. Neither the built-in CLI nor another machine caller is eligible. A needs no dummy redirect. Requests cannot retarget A. Changing the target requires deleting A and creating a new registration. Deletion and recreation produces a new UUID.

A requests `api:read`. The issuer signs a 600-second access token with `sub=client:<A UUID>`, `client_id=A` and `aud=B`. B validates the signature, issuer, expiry, access-token structure, exact audience, subject/client relationship and required scope. API C has a different UUID and rejects the token. A2 may also target B, but that binding gives A2 no authority to inspect A's token.

| Token | Subject and audience | Shape and use |
| --- | --- | --- |
| Human access | User UUID, `aud=client_id` | Signed ES256 access token. Native admin requires an enabled user, current membership and `hatid:admin` scope. |
| Human ID | User UUID, `aud=client_id` | Signed ID token, with the application's ID token algorithm. It lacks `client_id`, `scope` and `jti` and cannot be used as an access token. |
| Human refresh | Owned by its issuing client | Opaque token for refresh, with a 30-day lifetime. It is not a bearer access token. |
| Machine access | `sub=client:<A UUID>`, `client_id=A`, `aud=B` | Signed ES256 access token, valid for 600 seconds. It has no human `access_generation`, `sid` or `grant`. It cannot use UserInfo or human administration. |

Machine issuance provides no ID or refresh token. The `client:` namespace cannot collide with a human UUID subject. An admin-looking machine token has no human administrative authority.

Access validation requires `iss`, `sub`, `aud`, `exp`, `iat`, `scope`, `client_id` and `jti`, along with the correct subject namespace. For legacy human access tokens, `access_generation` defaults to zero. Human `sid` and `grant` are optional. Consumers also validate the ES256 signature, issuer, time and audience. Fixture labels alone do not establish token kind.

## Signing algorithms and key rotation

Access tokens, human and machine, are signed with ES256 only. hatid refuses an RS256 access token even when its signature is valid, and a consumer that verifies an access token offline accepts only ES256. An ID token is signed with its application's ID token algorithm, which is ES256 unless the application selects RS256. See the [ID token algorithm](../README.md#id-token-algorithm) section of the README.

The client JSON gains the additive field `id_token_signed_response_alg`, whose value is `ES256` or `RS256`. A create request that omits it gets `ES256`, and an update that omits it keeps the current value. A consumer that reads a client from an older server, which omits the field, should treat it as `ES256`. Rust callers constructing `Client` or `CreateClientRequest` with struct literals must supply the field, using `"ES256"` for `Client` and `None` for `CreateClientRequest`.

A consumer selects the verification key by `kid` from `/jwks`. The key set carries `Cache-Control: public, max-age=300`. Whatever its cache life, a consumer that meets a token whose `kid` is not in its cached set must fetch `/jwks` again before it judges the token. It allows a small, fixed number of such refetches, and if the `kid` is still absent it rejects the token. It must not accept the token on a key it does not hold. A manual rotation gives no advance notice, so a new `kid` can appear at once. A key leaves `/jwks` 15 minutes after it stops signing, which is longer than the 10-minute life of any access or ID token that it signed. Keys rotate on a schedule, 90 days by default and 7 to 365 days when configured, and an administrator can rotate a key by hand at any time. The [logout after a key retires](../README.md#logout-after-a-key-retires) section covers the hints that outlive a key's place in `/jwks`.

## Machine registration and scopes

A is confidential and machine-only, has no redirects and has exactly the `client_credentials` grant. Public registrations and combined human and machine registrations are ineligible. A has a nonempty explicit allowlist of application scopes. A scope contains 1–64 ASCII characters, starts with a lowercase letter and otherwise uses lowercase letters, digits, `:`, `.`, `_` or `-`. An allowlist contains at most 32 distinct scopes. `api:read` is an example. A machine or resource registration has no ID token algorithm to choose. The field is refused on it, as the [ID token algorithm](../README.md#id-token-algorithm) section explains.

Wildcards, `openid`, `profile`, `email`, `offline_access`, `groups` and `hatid:*` are forbidden at registration and request. Every request explicitly names a nonempty subset of the allowlist, separated by exactly one ASCII space with no duplicates. An omitted or out-of-policy scope yields `invalid_scope`. This decision grants no new human permissions.

## Registration and operation

The CLI creates a resource with `hatid app add <name> --resource-only` and a caller with `hatid app add <name> --target <ID> --scope api:read`. Repeat `--scope` for additional allowed scopes. Neither form accepts `--grant`. Human app creation still requires `--redirect` and retains its existing defaults. Protect the one-time secret output and deliver it through a secure secret store. Do not put secrets or tokens in command arguments, logs or shell history.

The resource API request requires explicit empty `redirect_uris`, `grant_types` and `scopes` arrays. It is confidential, has no post-logout URIs and omits `target_client_id`. The caller has `client_type` confidential, explicit `redirect_uris: []`, exactly `["client_credentials"]`, explicit scopes and no post-logout URIs and a canonical UUID `target_client_id`. Both normalize `skip_consent` to false. Invalid fields including a noncanonical target yield HTTP 422. A missing or ineligible target on an otherwise valid create yields HTTP 409. The target must be different and in the same tenant.

Kinds and caller targets are immutable. A resource can be renamed, rotated or deleted. A resource scope PATCH is rejected. A caller can rename and replace its allowed scopes. Grant, redirect, consent and post-logout edits are rejected for either kind. A human registration cannot be converted to either kind. Deleting B leaves A readable, rotatable and deletable, but A cannot issue tokens until a new caller is registered against an eligible target. There is no active disable feature.

At `/token`, authenticate using HTTP Basic or form credentials and request `grant_type=client_credentials` with the explicit scope. Public clients receive `invalid_client` with HTTP 401. A confidential client without the grant or an eligible target receives `unauthorized_client`. A `resource` or `audience` retarget attempt receives `invalid_request`. Discovery advertises `client_credentials`. Responses carry no ID or refresh token. Use a client library or protected input channel for credentials and tokens rather than command-line arguments, and prevent HTTP tracing from logging them.

Issuance rechecks credentials, caller policy, scopes, target and expiry under database locks before recording and committing the audit. The JWT keeps `exp = iat + 600`. After commit, the response field `expires_in` reports the remaining whole seconds. If the token has already expired, the server returns no token. A committed issuance does not guarantee network delivery. Rotation immediately invalidates the old credential, while already issued tokens retain their lifetime. The authenticated owner alone can revoke its machine token at `/revoke`, with the immutable target verified as its audience. Revocation remains possible after target deletion or scope removal. Service issuance and access revocation audit actions are `token.service_issued` and `token.access_revoked`. Their actor is absent and their details contain only `client_id` and `target_client_id`. No user identity is invented.

Token, revoke and introspection requests share the existing per-address and per-client rate limits described in the [README](../README.md#rate-limits). Successful revocation runs bounded expiry cleanup on each of the three revocation tables in independent commits. Cleanup is not a strict retention deadline. All three cleanups are attempted. After partial success the first error is returned and the existing caller logs the failure. A total count is returned only when all three succeed.

The additive `target_client_id` field is omitted from human and resource JSON when absent. Rust callers constructing `Client` or `CreateClientRequest` with struct literals must supply the new optional field, normally `None` for those registrations. Upgrade all server replicas before relying on the new behavior. Old servers do not implement this contract, and mixed-version operation against the upgraded schema is unsupported. The introspection endpoint follows the same rule: advertise and use it only after every replica serves it. Back up before upgrading and follow the [operator guide](../deploy/compose/README.md).

## V1 introspection and lifecycle

`POST /introspect` implements [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html#section-2). It authenticates the caller before it evaluates the token, so the caller's identity and the inspected token's identity are judged separately. An authentication refusal reveals nothing about the token, and no token is examined before the caller authenticates. The endpoint has no client status flag, because clients have no disabled state. Users can be disabled. Introspection changes no state and writes no audit event. Its only side effects are the rate-limit charges described in the [README](../README.md#rate-limits).

### Caller and token decision table

| Caller | Token presented | Answer |
| --- | --- | --- |
| Unknown, deleted, wrong-secret, rotated-secret, missing-credential or public caller, including the built-in CLI | Any token, or none | HTTP 401 `invalid_client`. The token is not examined. |
| Confidential caller, with `token` missing or empty | None | HTTP 400 `invalid_request`. Only an authenticated confidential caller reaches this check. |
| Confidential human client X | X's own human access token, with `aud` = X | Active |
| Confidential human client X | Another client's human access token, with `aud` other than X | `{"active":false}` |
| Confidential machine-only client A | A's own machine token, with `client_id` = A and `aud` = B | Active |
| B, the exact audience | A's machine token, with `aud` = B | Active |
| Unrelated confidential client, such as A2 or C | A's machine token, with `aud` = B | `{"active":false}` |
| Owner | Its own refresh token, whatever `token_type_hint` is sent | Active when rule 1 holds |
| Any other confidential client | A refresh token it does not own | `{"active":false}` |
| Any confidential client | ID token, forged or foreign-issuer token, or a malformed, expired or unknown token | `{"active":false}` |
| Machine-only client A | A's machine token after target B is deleted | `{"active":false}` |
| B | A's machine token after issuer A is deleted | `{"active":false}` |
| The deleted application, which is now unknown | Its own human access token | HTTP 401 `invalid_client`. No other caller is entitled to inspect that token. |

### Rules that decide activity

1. **Refresh tokens.** A refresh token is active only if `/token` would accept it now. It must be current and unexpired, its user must be enabled, and its client must still have the `refresh_token` grant and every scope on the token. Restoring the grant or scope makes the token active again. A rotated token is inactive. Inspecting it is not a replay, and it never ends the family. Only presenting it to `/token` does that. `token_type_hint` does not change the answer: an owner gets an active refresh answer even with a hint of `access_token`, and a consumer rejects that answer as a bearer token.
2. **Human access tokens.** A human access token is active while it is unexpired, its user exists and is enabled, and the token's access generation equals the user's current generation. Its `jti` and grant must not be revoked. If `sid` is present, that session must exist for the user and must not be revoked. Session expiry alone does not end the token. `active` reports token state, not authority. A client losing a scope or grant, and a user leaving `hatid-admins`, do not make the token inactive. The admin API still checks membership at its own endpoint.
3. **Machine access tokens.** A machine access token is active while it is unexpired and its issuing client still has the machine shape: confidential, machine-only, the `client_credentials` grant, and an allowlist that contains every scope on the token. Its target must still exist and be eligible, by the same rule as issuance. No service revocation may apply. The issuer's secret rotation does not matter. Scope removal, issuer deletion, target deletion and revocation each make the token inactive. The target may answer for it, and the issuer may too.
4. **The caller.** The caller must be a current confidential client with a usable credential. Authentication checks it before the snapshot begins. Inside the snapshot, the caller is checked again, and the token state reads share that same snapshot. If the caller is deleted, or its secret is rotated, between authentication and that recheck, the answer is 401 and not inactive. A caller gets an active answer only for tokens it is entitled to inspect: its own human access and refresh tokens, the machine tokens it issued, and machine tokens that target it. A public client never gets an active answer.
5. **Disclosure.** An active answer omits `jti`, `username`, `sid`, `grant`, `access_generation`, and all profile, email and group data. An inactive answer is always exactly `{"active":false}`. Its body is the same whatever the reason.
6. **Rate limits.** `/introspect` shares the token-address bucket and the caller's client bucket with `/token`, `/revoke` and `/device_authorization`. The defaults are 120 requests per client and 300 per client address, each per 15-minute window, and the configured values apply. A busy API that introspects through one client can reach 120 in one window. After that, that client's requests to `/token`, `/revoke`, `/device_authorization` and `/introspect` are refused until the window ends.

### Intentional differences from online authorization

- **Human application deletion.** Introspection refuses the deleted application's own tokens with 401, because the caller is gone. UserInfo and the admin API keep accepting an access token until it expires.
- **Refresh grant or scope removal.** An affected refresh token is inactive, which matches `/token` refusing it. It becomes active again when the grant or scope is restored.
- **Client scope or grant removal, and administrator removal.** A human access token stays active, matching UserInfo. Admin still checks current membership at its own endpoint.
- **Offline validation.** A relying party that verifies a signature and expiry alone sees none of these changes until the token expires. The 600-second access token and the 10-minute ID token are the outer limit.

| Change | Effect |
| --- | --- |
| Secret rotation | The old credential fails authentication immediately, so introspection with it returns 401. Issued access tokens remain active, and the target binding stays unchanged. |
| Machine scope removal | [#23](https://github.com/OpenHATOS/hatid/issues/23) rejects future requests outside the current allowlist. `/introspect` reports an existing token that contains a removed scope as inactive. |
| Revocation or deletion | Online checks apply the inactive rules above. An offline consumer cannot observe revocation, deletion or scope removal and may accept a token until expiry. Machine access lasts at most 600 seconds. |
| Re-registration | A new server-generated ID is issued. The old binding is not restored. |

The authenticated issuing client may revoke its own access token or refresh family through `/revoke`. An unrelated client, including B, cannot revoke A's token. ID tokens are not revocable there. Owner-only access revocation includes machine tokens. Introspecting A's token as B does not give B any revocation authority. Session and user administration can also revoke human sessions and associated tokens as described in the [README](../README.md#ending-browser-sessions).

### Introspection response

| Answer | Exact fields |
| --- | --- |
| Active human or machine access token | `active`, `iss`, `sub`, `aud`, `client_id`, `scope`, `token_type` (always `Bearer`), `iat`, `exp` |
| Active refresh token | `active`, `iss`, `sub`, `client_id`, `scope`, `exp` |
| Any other token that is not active, with HTTP 200 | Exactly `{"active":false}`. An HTTP error, including 401, 429 and 500, is never an inactive answer. |

`sub` is the user UUID for a human token and `client:<UUID>` for a machine token. Refresh `exp` is the stored expiry floored to a whole Unix second. A refresh answer has no `token_type` or `aud`. Every answer carries `Cache-Control: no-store`.

The discovery document advertises `introspection_endpoint` as `{issuer}/introspect`. Its `introspection_endpoint_auth_methods_supported` are `client_secret_basic` and `client_secret_post`. It does not advertise `none`.

**Consumer rule.** Accept a token only when `active` is `true`, `token_type` is `Bearer`, `aud` is the API's own identifier and `scope` contains what the call needs. A refresh answer lacks `token_type` and `aud`, so it fails both checks, and a refresh token is never accepted as an API bearer token. Treat any HTTP error, including 401, 429 and 500, as not verified, and never as inactive. A consumer that verifies an access token offline accepts only ES256, and selects its key by `kid`. Caching an active answer delays revocation for as long as the cache holds it, so keep the cache short.

## Alternatives and sources

[RFC 6749 §4.4](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4) confines client credentials to confidential clients. [RFC 8707 §2](https://www.rfc-editor.org/rfc/rfc8707.html#section-2) offers explicit resource selection. V1 defers it to avoid per-request target binding, at the cost of a registration per caller and target pair.

[RFC 9068 §2](https://www.rfc-editor.org/rfc/rfc9068.html#section-2), [§5](https://www.rfc-editor.org/rfc/rfc9068.html#section-5) and [RFC 9700 §4.15](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.15) inform subject and token separation, since a resource server must not mistake a client's subject for a resource owner's. [RFC 9700 §4.10.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.10.2) recommends audience-restricted access tokens. This decision makes no profile conformance claim. [RFC 7662 §2.1](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.1), [§2.2](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2) and [§2.3](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.3) inform the request, the response and the error answers. The exact audience, scope, lifetime and disclosure rules above are local V1 policy. The RFCs do not prescribe all of them.

## Fixtures and live ownership

The [shared synthetic fixture](../crates/hatid/tests/fixtures/api-audiences-v1.json) can be included relative to issuer and SDK test sources or read as JSON. Its registration catalog, named claim examples, fixed clock, scope cases and expected decisions need independent verification against live behavior. Credential labels describe synthetic states. The fixture contains no real JWTs, keys or user data. Its disabled state is a model that hatid does not implement. The two cases that depend on it, `disabled_caller` and `disabled_issuer`, are the only named exclusions from the live introspection check.

| Owner | Live assertions |
| --- | --- |
| [#23](https://github.com/OpenHATOS/hatid/issues/23) | Registration, scopes, issuance, rotation, deletion, revocation and discovery on both stores. Recipient tests independently verify JWKS and signature, issuer, expiry, scope, subject and audience for B versus C, plus UserInfo and admin refusal. Live introspection is covered under #24, and SDK integration remains with #31. |
| [#24](https://github.com/OpenHATOS/hatid/issues/24) | Introspection on both stores: caller authentication, disclosure, token kinds, expiry, revocation and online lifecycle, including [#22](https://github.com/OpenHATOS/hatid/issues/22) device and #23 service grants. |
| [#31](https://github.com/OpenHATOS/hatid/issues/31) | External live follow-up for access and ID validation, signature, JWKS rotation and cache behavior, wrong audience, web login and external consumers. |
| [#29](https://github.com/OpenHATOS/hatid/issues/29) | Human admin authorization and API contract coverage. |
| [#67](https://github.com/OpenHATOS/hatid/issues/67) | Human scope and claim matrix, refresh and membership changes. |
| [#25](https://github.com/OpenHATOS/hatid/issues/25) and [#63](https://github.com/OpenHATOS/hatid/issues/63) | Signing-key rollover, including RS256 ID tokens, and external feature combinations, respectively. |

The #31 live follow-up remains future work under its owner.
