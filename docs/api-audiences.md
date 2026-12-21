# V1 API audiences

This record sets a target for [#23](https://github.com/OpenHATOS/hatid/issues/23), [#24](https://github.com/OpenHATOS/hatid/issues/24) and [#31](https://github.com/OpenHATOS/hatid/issues/31). Machine credentials, introspection and the SDK described here are future work. This decision makes no runtime changes.

## Current human behavior

Human access and ID tokens use the application's client ID as `aud` and a user UUID as `sub`. Browser, device, refresh and built-in CLI behavior remains unchanged and needs no migration. New human registrations default to `authorization_code` and `refresh_token` grants and the `openid`, `profile`, `email`, `groups` and `offline_access` scopes. Device is an optional grant and `hatid:admin` is an explicit scope.

Human access and ID tokens last 10 minutes. Refresh tokens last 30 days from issuance and rotate on use. Native admin and UserInfo checks continue to accept an otherwise valid human access token after its issuing client is deleted, until the token expires. See [application deletion](../README.md#updating-deleting-and-the-built-in-client) and [token revocation](../README.md#revoking-a-token-revoke).

## V1 target and issuance

Each confidential machine-only client has one immutable target within the same issuer. Caller A points to a different eligible confidential API registration B by B's server-generated application UUID. B may be an existing confidential relying party or a resource-only registration with no grants and no redirects. A needs no dummy redirect. The built-in CLI cannot be a target. Requests cannot retarget A. Changing the target requires deleting A and creating a new registration. Deletion and recreation produces a new UUID.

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

Wildcards, `openid`, `profile`, `email`, `offline_access`, `groups` and `hatid:*` are forbidden at registration and request. Every request explicitly names a nonempty subset of the allowlist. An omitted or out-of-policy scope yields `invalid_scope`. This decision grants no new human permissions.

## V1 introspection and lifecycle

[#24](https://github.com/OpenHATOS/hatid/issues/24) will authenticate the caller before evaluating a token. Disabled is a future eligibility state. There is no client status flag today.

| Caller and token | V1 response |
| --- | --- |
| Public, bad-credential, disabled or deleted caller | HTTP 401 `invalid_client` |
| Current confidential owner of an active access token | Active details |
| Current confidential B inspecting an active access token with exact audience B | Active details |
| A2 or C inspecting A's B-audience token | HTTP 200 `{"active":false}` with no token details |
| Current confidential owner of an active refresh token | Active details |
| Any other caller inspecting a refresh token | HTTP 200 `{"active":false}` with no token details |
| Any authenticated caller inspecting an ID, invalid, expired, revoked or unknown token | HTTP 200 `{"active":false}` with no token details |
| Authenticated caller inspecting a token whose issuing client is deleted or disabled, or whose target is missing | HTTP 200 `{"active":false}` with no token details |

These introspection rules apply to current online state. Native human admin and UserInfo retain the existing client-deletion behavior described above. Current user state, membership, session termination, reset and refresh-family reuse also affect online decisions. [#24](https://github.com/OpenHATOS/hatid/issues/24) and [#67](https://github.com/OpenHATOS/hatid/issues/67) own the human lifecycle and claim details.

| Change | Effect |
| --- | --- |
| Secret rotation | The old credential fails authentication immediately. Issued access tokens remain valid and the target binding stays unchanged. |
| Machine scope removal | [#23](https://github.com/OpenHATOS/hatid/issues/23) rejects future requests outside the current allowlist. [#24](https://github.com/OpenHATOS/hatid/issues/24) treats an existing token containing a removed scope as inactive. |
| Revocation or deletion | Online checks apply the inactive rules above. An offline consumer cannot observe revocation, deletion or scope removal and may accept a token until expiry. Machine access lasts at most 600 seconds. |
| Re-registration | A new server-generated ID is issued. The old binding is not restored. |

The authenticated issuing client may revoke its own access token or refresh family through `/revoke`. An unrelated client, including B, cannot revoke A's token. ID tokens are not revocable there. [#23](https://github.com/OpenHATOS/hatid/issues/23) owns extending owner-only access revocation to machine tokens. B's introspection permission does not grant revocation authority. Session and user administration can also revoke human sessions and associated tokens as described in the [README](../README.md#ending-browser-sessions).

## Alternatives and sources

[RFC 6749 §4.4](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4) confines client credentials to confidential clients. [RFC 8707 §2](https://www.rfc-editor.org/rfc/rfc8707.html#section-2) offers explicit resource selection. V1 defers it to avoid per-request target binding, at the cost of a registration per caller and target pair.

[RFC 9068 §2](https://www.rfc-editor.org/rfc/rfc9068.html#section-2), [§5](https://www.rfc-editor.org/rfc/rfc9068.html#section-5) and [RFC 9700 §4.15](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.15) inform subject and token separation. This decision makes no profile conformance claim. [RFC 7662 §2.1](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.1), [§2.2](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2) and [§2.3](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.3) inform introspection. The exact audience, scope, lifetime and disclosure rules above are local V1 policy. The RFCs do not prescribe all of them.

## Fixtures and live ownership

The [shared synthetic fixture](../crates/hatid/tests/fixtures/api-audiences-v1.json) can be included relative to issuer and SDK test sources or read as JSON. Its registration catalog, named claim examples, fixed clock, scope cases and expected decisions need independent verification against live behavior. Credential labels describe synthetic states. The fixture contains no real JWTs, keys or user data.

| Owner | Live assertions |
| --- | --- |
| [#23](https://github.com/OpenHATOS/hatid/issues/23) | Registration, scopes, issuance, rotation, deletion, revocation and discovery on both stores. Integrate with B, C, UserInfo, admin and #24. |
| [#24](https://github.com/OpenHATOS/hatid/issues/24) | Caller authentication, disclosure, token kinds, expiry, revocation and online lifecycle on both stores, including [#22](https://github.com/OpenHATOS/hatid/issues/22) device and #23 service grants. |
| [#31](https://github.com/OpenHATOS/hatid/issues/31) | Independent access and ID validation, signature, JWKS rotation and cache behavior, wrong audience, web login and external consumers. |
| [#29](https://github.com/OpenHATOS/hatid/issues/29) | Human admin authorization and API contract coverage. |
| [#67](https://github.com/OpenHATOS/hatid/issues/67) | Human scope and claim matrix, refresh and membership changes. |
| [#25](https://github.com/OpenHATOS/hatid/issues/25) and [#63](https://github.com/OpenHATOS/hatid/issues/63) | Signing-key rollover and external feature combinations, respectively. |

These live assertions remain future work under their owners.
