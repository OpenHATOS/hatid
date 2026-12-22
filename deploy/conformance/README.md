# OpenID Connect conformance spike

This opt-in Linux spike uses the OpenID Foundation suite at `release-v5.3.5` (commit `246b2c14b8562012b02d0ac462d667fe49e1a937`). It is not a certification run. The [official conformance profiles (2018 v3)](https://openid.net/wordpress-content/uploads/2018/06/OpenID-Connect-Conformance-Profiles.pdf) and the pinned [Basic plan](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCBasicTestPlan.java) and [Config plan](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCConfigTestPlan.java) define the profile inventory below. The observed outcomes are reported below. Predictions for the remaining inventory are based on source inspection.

The spike runs only Config `oidcc-discovery-endpoint-verification` and Basic `oidcc-server`. Config plan `oidcc-config-certification-test-plan` fixes discovery and static registration. Basic plan `oidcc-basic-certification-test-plan` selects discovery and static registration. It fixes the code response type and default response mode, with client secret basic except for the client secret post module. Do not override plan-fixed variants. The three dynamic-only modules below are excluded from the static plan. The created plan contains 35 Basic modules.

Hatid discovery advertises ES256 and RS256 for ID tokens, with authorization code, refresh token and device code grants. The observed outcomes below come from the earlier baseline, which advertised only ES256. The spike registers a confidential static client with `openid profile email`, code flow, explicit consent, and the suite alias callback. The selected Basic module requests only `openid` and exercises passkey sign-in, consent, token exchange and UserInfo. Config checks discovery and JWKS. The Config run failed its mandatory RS256 check because the baseline commit advertised only ES256. Follow [#25](https://github.com/OpenHATOS/hatid/issues/25) for the RS256 discovery failure and algorithm defaults. Follow [#32](https://github.com/OpenHATOS/hatid/issues/32) for claims metadata, POST support and the remaining profile automation and CI. Dynamic registration and implicit/hybrid flows are outside this spike.

## Mandatory inventory and applicability

Config has one mandatory module: [`oidcc-discovery-endpoint-verification`](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCDiscoveryEndpointVerification.java).

The Basic plan defines these 38 modules. “Active” means present in the selected static plan, not that the module was run. Predictions for modules outside the two observed cases are based on source inspection and require live confirmation. Address, phone and all remain in the plan but skip when discovery does not advertise the required scopes. Warnings and review are distinct from failures; future full-profile automation must distinguish these and legitimate skips. The two selected spike cases have no expected skips.

| Module testName | Pinned suite class | Applicability and source expectation |
| --- | --- | --- |
| `oidcc-server` | [OIDCCServerTest.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCServerTest.java) | Active. Authorization code, token exchange, UserInfo GET and signature verification. |
| `oidcc-response-type-missing` | [OIDCCResponseTypeMissing.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCResponseTypeMissing.java) | Active. Checks a missing `response_type` error. |
| `oidcc-idtoken-signature` | [OIDCCIdTokenSignature.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCIdTokenSignature.java) | Excluded for static clients. Checks the dynamic client default signature and `kid`. |
| `oidcc-idtoken-unsigned` | [OIDCCIdTokenUnsigned.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCIdTokenUnsigned.java) | Excluded for static clients. Also skips when discovery omits `none`. |
| `oidcc-userinfo-get` | [OIDCCUserInfoGet.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCUserInfoGet.java) | Active. Checks UserInfo GET. |
| `oidcc-userinfo-post-header` | [OIDCCUserInfoPostHeader.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCUserInfoPostHeader.java) | Active. Requires UserInfo POST with a bearer header. Hatid exposes GET only, so a failure is predicted. |
| `oidcc-userinfo-post-body` | [OIDCCUserInfoPostBody.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCUserInfoPostBody.java) | Active. Checks UserInfo POST with a form token. Hatid exposes GET only, so a warning is predicted. |
| `oidcc-ensure-request-without-nonce-succeeds-for-code-flow` | [OIDCCEnsureRequestWithoutNonceSucceedsForCodeFlow.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithoutNonceSucceedsForCodeFlow.java) | Active. Checks code flow without a nonce. |
| `oidcc-scope-profile` | [OIDCCScopeProfile.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCScopeProfile.java) | Active. Requests profile claims. |
| `oidcc-scope-email` | [OIDCCScopeEmail.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCScopeEmail.java) | Active. Requests email claims. |
| `oidcc-scope-address` | [OIDCCScopeAddress.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCScopeAddress.java) | Active in the plan. Predicted skip because discovery omits address. |
| `oidcc-scope-phone` | [OIDCCScopePhone.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCScopePhone.java) | Active in the plan. Predicted skip because discovery omits phone. |
| `oidcc-scope-all` | [OIDCCScopeAll.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCScopeAll.java) | Active in the plan. Predicted skip because discovery omits address and phone. |
| `oidcc-alternate-happy-flow` | [OIDCCAlternateHappyFlow.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCAlternateHappyFlow.java) | Active. Changes parameter and scope order. |
| `oidcc-display-page` | [OIDCCDisplayPage.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCDisplayPage.java) | Active. Requests page display. |
| `oidcc-display-popup` | [OIDCCDisplayPopup.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCDisplayPopup.java) | Active. Requests popup display. |
| `oidcc-prompt-login` | [OIDCCPromptLogin.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCPromptLogin.java) | Active. Requires a second sign-in and screenshot review. |
| `oidcc-prompt-none-not-logged-in` | [OIDCCPromptNoneNotLoggedIn.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCPromptNoneNotLoggedIn.java) | Active. Requires a fresh browser context and checks `login_required`. |
| `oidcc-prompt-none-logged-in` | [OIDCCPromptNoneLoggedIn.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCPromptNoneLoggedIn.java) | Active. Checks silent authorization in the same session. Consent configuration matters. |
| `oidcc-max-age-1` | [OIDCCMaxAge1.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCMaxAge1.java) | Active. Checks reauthentication after a short maximum age and requires screenshot review. |
| `oidcc-max-age-10000` | [OIDCCMaxAge10000.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCMaxAge10000.java) | Active. Checks maximum age in the same session. Consent configuration matters. |
| `oidcc-ensure-request-with-unknown-parameter-succeeds` | [OIDCCEnsureRequestWithUnknownParameterSucceeds.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithUnknownParameterSucceeds.java) | Active. Sends an unknown parameter. |
| `oidcc-id-token-hint` | [OIDCCIdTokenHint.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCIdTokenHint.java) | Active. Checks a silent request with an ID token hint. Consent configuration matters. |
| `oidcc-login-hint` | [OIDCCLoginHint.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCLoginHint.java) | Active. Sends a login hint. |
| `oidcc-ui-locales` | [OIDCCUiLocales.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCUiLocales.java) | Active. Sends UI locales. |
| `oidcc-claims-locales` | [OIDCCClaimsLocales.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCClaimsLocales.java) | Active. Sends claims locales. |
| `oidcc-ensure-request-with-acr-values-succeeds` | [OIDCCEnsureRequestWithAcrValuesSucceeds.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithAcrValuesSucceeds.java) | Active. A missing `acr` is predicted to produce a warning. |
| `oidcc-codereuse` | [OIDCCAuthCodeReuse.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCAuthCodeReuse.java) | Active. Checks immediate authorization code reuse. |
| `oidcc-codereuse-30seconds` | [OIDCCAuthCodeReuseAfter30Seconds.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCAuthCodeReuseAfter30Seconds.java) | Active. Checks reuse after 30 seconds. An unrevoked access token produces a warning. |
| `oidcc-ensure-registered-redirect-uri` | [OIDCCEnsureRegisteredRedirectUri.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCEnsureRegisteredRedirectUri.java) | Active. Checks an unregistered redirect URI and requires screenshot review. |
| `oidcc-ensure-post-request-succeeds` | [OIDCCEnsurePostRequestSucceeds.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCEnsurePostRequestSucceeds.java) | Active. Checks POST authorization. Hatid exposes GET only, so a warning is predicted after 30 seconds. |
| `oidcc-server-client-secret-post` | [OIDCCServerTestClientSecretPost.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCServerTestClientSecretPost.java) | Active. Requires a separate static client using `client_secret_post`. |
| `oidcc-request-uri-unsigned-supported-correctly-or-rejected-as-unsupported` | [OIDCCRequestUriUnsignedSupportedCorrectlyOrRejectedAsUnsupported.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsignedSupportedCorrectlyOrRejectedAsUnsupported.java) | Excluded for static clients. Discovery can also cause a skip when `none` is absent. |
| `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | [OIDCCUnsignedRequestObjectSupportedCorrectlyOrRejectedAsUnsupported.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCUnsignedRequestObjectSupportedCorrectlyOrRejectedAsUnsupported.java) | Active. Checks an unsigned request object. A warning about discovery metadata is predicted. |
| `oidcc-claims-essential` | [OIDCCClaimsEssential.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCClaimsEssential.java) | Active. Requests an essential UserInfo name. The code-flow check [`EnsureUserInfoContainsName`](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCClaimsEssential.java#L37-39) produces a warning if the name is absent. |
| `oidcc-ensure-request-object-with-redirect-uri` | [OIDCCEnsureRequestObjectWithRedirectUri.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestObjectWithRedirectUri.java) | Active. Checks a request object with a redirect URI and requires screenshot review. |
| `oidcc-refresh-token` | [OIDCCRefreshToken.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java) | Active. Requires a second client and consent for refresh token issuance. |
| `oidcc-ensure-request-with-valid-pkce-succeeds` | [OIDCCEnsureRequestWithValidPkceSucceeds.java](https://gitlab.com/openid/conformance-suite/-/blob/246b2c14b8562012b02d0ac462d667fe49e1a937/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithValidPkceSucceeds.java) | Active. Checks valid S256 PKCE. |

The full inventory needs additional static clients for `client_secret_post` and refresh, session management for multi-step cases, and screenshot handling for review cases. Silent authorization cases need suitable consent configuration; the spike deliberately requires consent. These requirements are not exercised by the two-case runner.

## Observed results

On 21 December 2026, a Linux amd64 run used Node 26.11.1, Playwright 1.62.1, Chrome 157.0.8103.50 and rootless Podman 6.2.1. Both the unmodified and hardened suite runs used the pinned suite and Mongo images and a normal non-test debug build of the Hatid standalone server at commit `23f4974fc7fe5a7fbc885d5d077a3dd57dd975b0`.

In both runs, Config `oidcc-discovery-endpoint-verification` finished **FAILED** because the mandatory signing algorithm check requires RS256. The suite also reported a warning for missing `claims_supported`. Basic `oidcc-server` finished **PASSED**, including virtual passkey sign-in, consent and callback. Each run exited 1 in 22 seconds including startup and verified cleanup. These results cover only those two modules and do not establish certification or compatibility with clients expecting default RS256. [#25](https://github.com/OpenHATOS/hatid/issues/25) tracks reproduction and algorithm defaults. [#32](https://github.com/OpenHATOS/hatid/issues/32) tracks the claims warning, POST support and the remaining matrix.

RS256 is advertised by the integrated version that adds [#25](https://github.com/OpenHATOS/hatid/issues/25) key support. Its rerun of these two modules is pending, so this section records no result for that version. The results above stand for commit `23f4974` only.

## Running the spike

Use Linux with rootless Podman configured for loopback port publishing, Node.js and a resolvable `playwright` package, Chromium, OpenSSL, `certutil` from NSS tools and Java `keytool`. Install these through your normal trusted package channels. The runner uses local TLS and a virtual authenticator. It starts temporary services and does not require a hosted tester. Use only a trusted single-user or disposable test runner. The suite development API is unauthenticated and listens on host loopback, so never run this spike where local processes are untrusted. Use synthetic data only and never use real data. The disposable Mongo database uses fresh per-run authentication. These measures do not protect the suite API from other local processes.

Pull the exact images before running. The runner uses `--pull=never`.

```sh
podman pull registry.gitlab.com/openid/conformance-suite@sha256:576ad9d6ea4230a6d58623a03c17c74e2ae1438cceec252f8721daa53a705961
podman pull docker.io/library/mongo@sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070
cargo build --release --locked -p hatid-server
```

From the repository root, point to the production server binary and Chromium. Set `NODE_PATH` if Playwright is installed outside Node's normal module search path. Choose a short, private temporary directory to avoid Unix socket path limits.

```sh
(
  umask 077 || exit 2
  TMPDIR="$(mktemp -d /tmp/hatid.XXXXXX)" || exit 2
  export TMPDIR
  export HATID_SERVER_BIN="$(pwd)/target/release/hatid-server"
  export CHROME_BIN=/path/to/chromium
  # export NODE_PATH=/path/to/node_modules
  rc=0
  node deploy/conformance/spike.cjs || rc=$?
  rmdir "$TMPDIR" || exit 2
  exit "$rc"
)
```

Adjust the binary path if `CARGO_TARGET_DIR` is set. Both `HATID_SERVER_BIN` and `CHROME_BIN` are required. For the two selected modules, exit 0 means both cases passed. Exit 1 means a completed known non-pass, including FAILED, WARNING or REVIEW. Exit 2 means a runner, infrastructure, unexpected state or cleanup failure. Interrupts return 130 or 143 unless cleanup fails. Successful cleanup is required. The runner removes its own containers, temporary data and keys. If interrupted, check for any owned resources left behind before removing the private directory.

The observed 22 seconds for each run used pre-pulled images and an existing debug build. The release build above is a reproduction option. A full static Basic run is estimated at 3–6 minutes sequentially plus 1–2 minutes for suite startup. Image pulls and the production build are additional and were not measured for this estimate. Re-measure in [#32](https://github.com/OpenHATOS/hatid/issues/32).

Keep artifacts private. Do not publish raw suite logs, responses, plans, configuration, authorization URLs, codes, tokens, cookies, credentials or identifiers. Report fixed phase markers and allowlisted classifications only.
