# V1 API audiences

This record describes machine credentials and the V1 audience policy. Introspection and the external SDK remain future work under [#24](https://github.com/OpenHATOS/hatid/issues/24) and [#31](https://github.com/OpenHATOS/hatid/issues/31).

## Current human behavior

Human access and ID tokens use the application's client ID as `aud` and a user UUID as `sub`. Browser, device, refresh and built-in CLI behavior remains unchanged and needs no migration. New human registrations default to `authorization_code` and `refresh_token` grants and the `openid`, `profile`, `email`, `groups` and `offline_access` scopes. Device is an optional grant and `hatid:admin` is an explicit scope.

Human access and ID tokens last 10 minutes. Refresh tokens last 30 days from issuance and rotate on use. Native admin and UserInfo checks continue to accept an otherwise valid human access token after its issuing client is deleted, until the token expires. See [application deletion](../README.md#updating-deleting-and-the-built-in-client) and [token revocation](../README.md#revoking-a-token-revoke).

## V1 target and issuance

Each confidential machine-only client has one immutable target within the same issuer. Caller A points to a different eligible confidential API registration B by B's server-generated application UUID. B may be an existing confidential relying party or a resource-only registration. It must have a usable secret and no target. Neither the built-in CLI nor another machine caller is eligible. A needs no dummy redirect. Requests cannot retarget A. Changing the target requires deleting A and creating a new registration. Deletion and recreation produces a new UUID.

A requests `api:read`. The issuer signs a 600-second access token with `sub=client:<A UUID>`, `client_id=A` and `aud=B`. B validates the signature, issuer, expiry, access-token structure, exact audience, subject/client relationship and required scope. API C has a different UUID and rejects the token. A2 may also target B, but that binding gives A2 no authority to inspect A's token.

| Token | Subject and audience | Shape and use |
| --- | --- | --- |
| Human access | User UUID, `aud=client_id` | Signed access token. Native admin requires an enabled user, current membership and `hatid:admin` scope. |
| Human ID | User UUID, `aud=client_id` | Signed ID token. It lacks `client_id`, `scope` and `jti` and cannot be used as an access token. |
| Human refresh | Owned by its issuing client | Opaque token for refresh, with a 30-day lifetime. It is not a bearer access token. |
| Machine access | `sub=client:<A UUID>`, `client_id=A`, `aud=B` | Signed access token, valid for 600 seconds. It has no human `access_generation`, `sid` or `grant`. It cannot use UserInfo or human administration. |

Machine issuance provides no ID or refresh token. The `client:` namespace cannot collide with a human UUID subject. An admin-looking machine token has no human administrative authority.

Access validation requires `iss`, `sub`, `aud`, `exp`, `iat`, `scope`, `client_id` and `jti`, along with the correct subject namespace. For legacy human access tokens, `access_generation` defaults to zero. Human `sid` and `grant` are optional. Consumers also validate signature, issuer, time and audience. Fixture labels alone do not establish token kind.

## Machine registration and scopes

A is confidential and machine-only, has no redirects and has exactly the `client_credentials` grant. Public registrations and combined human and machine registrations are ineligible. A has a nonempty explicit allowlist of application scopes. A scope contains 1–64 ASCII characters, starts with a lowercase letter and otherwise uses lowercase letters, digits, `:`, `.`, `_` or `-`. An allowlist contains at most 32 distinct scopes. `api:read` is an example.

Wildcards, `openid`, `profile`, `email`, `offline_access`, `groups` and `hatid:*` are forbidden at registration and request. Every request explicitly names a nonempty subset of the allowlist, separated by exactly one ASCII space with no duplicates. An omitted or out-of-policy scope yields `invalid_scope`. This decision grants no new human permissions.

## Registration and operation

The CLI creates a resource with `hatid app add <name> --resource-only` and a caller with `hatid app add <name> --target <ID> --scope api:read`. Repeat `--scope` for additional allowed scopes. Neither form accepts `--grant`. Human app creation still requires `--redirect` and retains its existing defaults. Protect the one-time secret output and deliver it through a secure secret store. Do not put secrets or tokens in command arguments, logs or shell history.

The resource API request requires explicit empty `redirect_uris`, `grant_types` and `scopes` arrays. It is confidential, has no post-logout URIs and omits `target_client_id`. The caller has `client_type` confidential, explicit `redirect_uris: []`, exactly `["client_credentials"]`, explicit scopes and no post-logout URIs and a canonical UUID `target_client_id`. Both normalize `skip_consent` to false. Invalid fields including a noncanonical target yield HTTP 422. A missing or ineligible target on an otherwise valid create yields HTTP 409. The target must be different and in the same tenant.

Kinds and caller targets are immutable. A resource can be renamed, rotated or deleted. A resource scope PATCH is rejected. A caller can rename and replace its allowed scopes. Grant, redirect, consent and post-logout edits are rejected for either kind. A human registration cannot be converted to either kind. Deleting B leaves A readable, rotatable and deletable, but A cannot issue tokens until a new caller is registered against an eligible target. There is no active disable feature.

At `/token`, authenticate using HTTP Basic or form credentials and request `grant_type=client_credentials` with the explicit scope. Public clients receive `invalid_client` with HTTP 401. A confidential client without the grant or an eligible target receives `unauthorized_client`. A `resource` or `audience` retarget attempt receives `invalid_request`. Discovery advertises `client_credentials`. Responses carry no ID or refresh token. Use a client library or protected input channel for credentials and tokens rather than command-line arguments, and prevent HTTP tracing from logging them.

Issuance rechecks credentials, caller policy, scopes, target and expiry under database locks before recording and committing the audit. The JWT keeps `exp = iat + 600`. After commit, the response field `expires_in` reports the remaining whole seconds. If the token has already expired, the server returns no token. A committed issuance does not guarantee network delivery. Rotation immediately invalidates the old credential, while already issued tokens retain their lifetime. The authenticated owner alone can revoke its machine token at `/revoke`, with the immutable target verified as its audience. Revocation remains possible after target deletion or scope removal. Service issuance and access revocation audit actions are `token.service_issued` and `token.access_revoked`. Their actor is absent and their details contain only `client_id` and `target_client_id`. No user identity is invented.

Token and revoke requests share the existing per-address and per-client rate limits described in the [README](../README.md#rate-limits). Successful revocation runs bounded expiry cleanup on each of the three revocation tables in independent commits. Cleanup is not a strict retention deadline. All three cleanups are attempted. After partial success the first error is returned and the existing caller logs the failure. A total count is returned only when all three succeed.

The additive `target_client_id` field is omitted from human and resource JSON when absent. Rust callers constructing `Client` or `CreateClientRequest` with struct literals must supply the new optional field, normally `None` for those registrations. Upgrade all server replicas before relying on the new behavior. Old servers do not implement this contract, and mixed-version operation against the upgraded schema is unsupported. Back up before upgrading and follow the [operator guide](../deploy/compose/README.md).

## V1 introspection and lifecycle

[#24](https://github.com/OpenHATOS/hatid/issues/24) will authenticate the caller before evaluating a token. There is no client status flag or active disable feature.

| Caller and token | V1 response |
| --- | --- |
| Public, bad-credential or deleted caller | HTTP 401 `invalid_client` |
| Current confidential owner of an active access token | Active details |
| Current confidential B inspecting an active access token with exact audience B | Active details |
| A2 or C inspecting A's B-audience token | HTTP 200 `{"active":false}` with no token details |
| Current confidential owner of an active refresh token | Active details |
| Any other caller inspecting a refresh token | HTTP 200 `{"active":false}` with no token details |
| Any authenticated caller inspecting an ID, invalid, expired, revoked or unknown token | HTTP 200 `{"active":false}` with no token details |
| Authenticated caller inspecting a token whose issuing client is deleted or whose target is missing | HTTP 200 `{"active":false}` with no token details |

The fixture also models a hypothetical future disabled state. A disabled caller would receive `invalid_client`, and a token from a disabled issuer would be inactive. Disabled is distinct from deleted and #23 has no disable feature.

These introspection rules apply to current online state. Native human admin and UserInfo retain the existing client-deletion behavior described above. Current user state, membership, session termination, reset and refresh-family reuse also affect online decisions. [#24](https://github.com/OpenHATOS/hatid/issues/24) and [#67](https://github.com/OpenHATOS/hatid/issues/67) own the human lifecycle and claim details.

| Change | Effect |
| --- | --- |
| Secret rotation | The old credential fails authentication immediately. Issued access tokens remain valid and the target binding stays unchanged. |
| Machine scope removal | [#23](https://github.com/OpenHATOS/hatid/issues/23) rejects future requests outside the current allowlist. [#24](https://github.com/OpenHATOS/hatid/issues/24) treats an existing token containing a removed scope as inactive. |
| Revocation or deletion | Online checks apply the inactive rules above. An offline consumer cannot observe revocation, deletion or scope removal and may accept a token until expiry. Machine access lasts at most 600 seconds. |
| Re-registration | A new server-generated ID is issued. The old binding is not restored. |

The authenticated issuing client may revoke its own access token or refresh family through `/revoke`. An unrelated client, including B, cannot revoke A's token. ID tokens are not revocable there. Owner-only access revocation includes machine tokens. B's introspection permission does not grant revocation authority. Session and user administration can also revoke human sessions and associated tokens as described in the [README](../README.md#ending-browser-sessions).

## Alternatives and sources

[RFC 6749 §4.4](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4) confines client credentials to confidential clients. [RFC 8707 §2](https://www.rfc-editor.org/rfc/rfc8707.html#section-2) offers explicit resource selection. V1 defers it to avoid per-request target binding, at the cost of a registration per caller and target pair.

[RFC 9068 §2](https://www.rfc-editor.org/rfc/rfc9068.html#section-2), [§5](https://www.rfc-editor.org/rfc/rfc9068.html#section-5) and [RFC 9700 §4.15](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.15) inform subject and token separation. This decision makes no profile conformance claim. [RFC 7662 §2.1](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.1), [§2.2](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2) and [§2.3](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.3) inform introspection. The exact audience, scope, lifetime and disclosure rules above are local V1 policy. The RFCs do not prescribe all of them.

## Fixtures and live ownership

The [shared synthetic fixture](../crates/hatid/tests/fixtures/api-audiences-v1.json) can be included relative to issuer and SDK test sources or read as JSON. Its registration catalog, named claim examples, fixed clock, scope cases and expected decisions need independent verification against live behavior. Credential labels describe synthetic states. The fixture contains no real JWTs, keys or user data.

| Owner | Live assertions |
| --- | --- |
| [#23](https://github.com/OpenHATOS/hatid/issues/23) | Registration, scopes, issuance, rotation, deletion, revocation and discovery on both stores. Recipient tests independently verify JWKS and signature, issuer, expiry, scope, subject and audience for B versus C, plus UserInfo and admin refusal. Live introspection and SDK integration remain with #24 and #31. |
| [#24](https://github.com/OpenHATOS/hatid/issues/24) | Caller authentication, disclosure, token kinds, expiry, revocation and online lifecycle on both stores, including [#22](https://github.com/OpenHATOS/hatid/issues/22) device and #23 service grants. |
| [#31](https://github.com/OpenHATOS/hatid/issues/31) | External live follow-up for access and ID validation, signature, JWKS rotation and cache behavior, wrong audience, web login and external consumers. |
| [#29](https://github.com/OpenHATOS/hatid/issues/29) | Human admin authorization and API contract coverage. |
| [#67](https://github.com/OpenHATOS/hatid/issues/67) | Human scope and claim matrix, refresh and membership changes. |
| [#25](https://github.com/OpenHATOS/hatid/issues/25) and [#63](https://github.com/OpenHATOS/hatid/issues/63) | Signing-key rollover and external feature combinations, respectively. |

The #24 and #31 live follow-ups remain future work under their owners.
