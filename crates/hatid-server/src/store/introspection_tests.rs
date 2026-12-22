//! Shared token-introspection store invariants: a caller is refused before any token state is read, each
//! token kind is active only while its owner's state holds, revocations and session ends take effect,
//! refresh judgment follows `/token`'s policy, and a judgment writes nothing. Every shared case runs against
//! SQLite and, when `HATID_TEST_POSTGRES_URL` is set, PostgreSQL. Identifiers, secrets and tokens here are
//! synthetic and are never printed: failures name the rule that broke.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use hatid::{ADMINS_GROUP, TenantId, UserId};
use serde_json::json;
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::sqlite::SqliteConnection;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::contract_tests::{
    create_postgres_schema, future, new_tenant, new_user_in, pg_lock_fixture_with,
};
use super::introspection::{Judged, human_user_current, settle};
use super::sqlite::{SqliteStore, StatementProbe};
use super::{
    AccessIdentity, AdminAuthority, AuditEvent, ClientCheck, ClientCredentialCheck, ClientPatch,
    ClientRow, DynStore, InspectedToken, Introspection, PasskeyRow, RefreshTokenRow, SecretHash,
    ServiceIssuance, SessionActor, SessionRow, StoreError, UserRow, grant_ref, hash_secret, now,
};

/// The outcome the tests compare, without the refresh facts or any identifier.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    ClientRefused,
    Inactive,
    Active,
    Refresh,
}

/// A caller as the HTTP layer authenticates it: a client identifier and the secret hash it presented, or no
/// secret for a public client. Synthetic. It has no `Debug`, so it cannot be printed.
struct Caller {
    id: String,
    secret: Option<String>,
}

impl Caller {
    fn cred(&self) -> ClientCredentialCheck<'_> {
        ClientCredentialCheck {
            client_id: &self.id,
            secret_hash: self.secret.as_deref(),
        }
    }
}

fn new_id() -> String {
    Uuid::new_v4().to_string()
}

/// The deterministic synthetic secret hash for `label`. Registrations and rotations both use it, so a
/// rotated credential is the same value a fresh registration would store.
fn secret_hash_for(label: &str) -> SecretHash {
    hash_secret(&format!("synthetic-introspection-secret:{label}"))
}

fn secret_for(label: &str) -> String {
    secret_hash_for(label).as_str().to_owned()
}

fn past() -> OffsetDateTime {
    now() - Duration::hours(1)
}

fn audit(action: &str, client_id: &str) -> AuditEvent {
    AuditEvent {
        actor: None,
        action: action.to_owned(),
        detail: json!({ "client_id": client_id }),
    }
}

/// A client patch that changes only the grant and scope lists it is given.
fn patch(grants: Option<String>, scopes: Option<String>) -> ClientPatch {
    ClientPatch {
        id_token_signed_response_alg: None,
        name: None,
        redirect_uris_json: None,
        grant_types_json: grants,
        scopes_json: scopes,
        skip_consent: None,
        post_logout_redirect_uris_json: None,
    }
}

fn lifecycle_audit(actor: &UserId, action: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: action.to_owned(),
        detail: json!({}),
    }
}

fn client_row(
    id: &str,
    client_type: &str,
    secret: Option<&str>,
    target: Option<&str>,
    grants: &[&str],
    scopes: &[&str],
    redirects: &[&str],
) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: target.map(str::to_owned),
        id: id.to_owned(),
        name: "Synthetic client".to_owned(),
        client_type: client_type.to_owned(),
        secret_hash: secret.map(str::to_owned),
        redirect_uris_json: json!(redirects).to_string(),
        grant_types_json: json!(grants).to_string(),
        scopes_json: json!(scopes).to_string(),
        skip_consent: false,
        post_logout_redirect_uris_json: "[]".to_owned(),
    }
}

async fn register(store: &DynStore, tenant: &TenantId, row: ClientRow) {
    let id = row.id.clone();
    store
        .create_client_audited(tenant, row, audit("client.create", &id))
        .await
        .expect("create client");
}

/// A resource target: confidential, with no grants, scopes or redirects, so it is only ever an audience.
async fn resource(store: &DynStore, tenant: &TenantId, label: &str) -> Caller {
    let id = new_id();
    let secret = secret_for(label);
    register(
        store,
        tenant,
        client_row(&id, "confidential", Some(&secret), None, &[], &[], &[]),
    )
    .await;
    Caller {
        id,
        secret: Some(secret),
    }
}

/// A machine caller whose immutable target is `target`, allowed `api:read` and `api:write`.
async fn machine(store: &DynStore, tenant: &TenantId, label: &str, target: &str) -> Caller {
    let id = new_id();
    let secret = secret_for(label);
    register(
        store,
        tenant,
        client_row(
            &id,
            "confidential",
            Some(&secret),
            Some(target),
            &["client_credentials"],
            &["api:read", "api:write"],
            &[],
        ),
    )
    .await;
    Caller {
        id,
        secret: Some(secret),
    }
}

/// A confidential human relying party with the authorization code and refresh grants.
async fn human(store: &DynStore, tenant: &TenantId, label: &str) -> Caller {
    let id = new_id();
    let secret = secret_for(label);
    register(
        store,
        tenant,
        client_row(
            &id,
            "confidential",
            Some(&secret),
            None,
            &["authorization_code", "refresh_token"],
            &["openid", "profile", "offline_access"],
            &["https://rp.example/callback"],
        ),
    )
    .await;
    Caller {
        id,
        secret: Some(secret),
    }
}

/// A public client: it has no secret and can never be a confidential caller.
async fn public_app(store: &DynStore, tenant: &TenantId) -> Caller {
    let id = new_id();
    register(
        store,
        tenant,
        client_row(
            &id,
            "public",
            None,
            None,
            &["authorization_code", "refresh_token"],
            &["openid"],
            &["https://rp.example/callback"],
        ),
    )
    .await;
    Caller { id, secret: None }
}

/// An enabled administrator with a passkey, at access generation 0.
async fn administrator(store: &DynStore, tenant: &TenantId) -> AdminAuthority {
    let admin = new_user_in(store, tenant, "root").await;
    store
        .add_passkey(
            tenant,
            PasskeyRow {
                id: Uuid::new_v4(),
                user_id: admin.id.clone(),
                credential_id: format!("synthetic-credential-{}", Uuid::new_v4()),
                passkey_json: "{}".to_owned(),
                name: "Synthetic passkey".to_owned(),
                created_at: now(),
                last_used_at: None,
            },
        )
        .await
        .expect("add administrator passkey");
    let group = store
        .ensure_group(tenant, ADMINS_GROUP)
        .await
        .expect("ensure administrators group");
    store
        .add_member(&group, &admin.id)
        .await
        .expect("add administrator membership");
    AdminAuthority {
        admin: admin.id,
        access_generation: 0,
        session: None,
        access: None,
    }
}

/// Creates a session for `user` and returns its hash and its public ID.
async fn open_session(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    raw: &str,
    expires_at: OffsetDateTime,
) -> (SecretHash, Uuid) {
    let hash = hash_secret(&format!("synthetic-introspection-session:{raw}"));
    store
        .create_session(SessionRow {
            id_hash: hash.clone(),
            tenant_id: tenant.clone(),
            user_id: user.clone(),
            created_at: now(),
            expires_at,
        })
        .await
        .expect("create session");
    let public = store
        .list_sessions(tenant, user, Some(&hash))
        .await
        .expect("list sessions")
        .into_iter()
        .find(|session| session.current)
        .expect("the new session is listed as current")
        .public_id;
    (hash, public)
}

fn access_for(client_id: &str, jti: &str, grant: Option<String>) -> AccessIdentity {
    AccessIdentity {
        client_id: client_id.to_owned(),
        jti: jti.to_owned(),
        grant_ref: grant,
        expires_at: future(),
    }
}

fn refresh_row(
    tenant: &TenantId,
    client_id: &str,
    user: &UserId,
    family: &str,
    raw: &str,
    expires_at: OffsetDateTime,
) -> RefreshTokenRow {
    RefreshTokenRow {
        token_hash: hash_secret(raw),
        tenant_id: tenant.clone(),
        client_id: client_id.to_owned(),
        user_id: user.clone(),
        family_id: family.to_owned(),
        scope: "openid offline_access".to_owned(),
        auth_time: now(),
        expires_at,
        revoked_at: None,
        session_public_id: None,
    }
}

async fn stored_refresh(store: &DynStore, tenant: &TenantId, raw: &str) -> RefreshTokenRow {
    store
        .peek_refresh_token(tenant, &hash_secret(raw))
        .await
        .expect("peek")
        .expect("the refresh token is current")
}

/// Rotates `origin_raw` to `next_raw` for the owning client, which presents its own secret. The successor
/// continues the origin's family, scope, authentication time and session, as the store requires.
async fn rotate(
    store: &DynStore,
    tenant: &TenantId,
    owner: &Caller,
    user: &UserId,
    origin_raw: &str,
    next_raw: &str,
) {
    let origin = stored_refresh(store, tenant, origin_raw).await;
    let successor = RefreshTokenRow {
        auth_time: origin.auth_time,
        scope: origin.scope.clone(),
        session_public_id: origin.session_public_id,
        ..refresh_row(
            tenant,
            &owner.id,
            user,
            &origin.family_id,
            next_raw,
            future(),
        )
    };
    let check = ClientCheck {
        client_id: &owner.id,
        grant: "refresh_token",
        secret_hash: owner.secret.as_deref(),
    };
    store
        .rotate_refresh_token(
            tenant,
            &hash_secret(origin_raw),
            check,
            Some(successor),
            lifecycle_audit(user, "token.issued"),
        )
        .await
        .expect("rotate")
        .expect("the current token rotates");
}

fn verdict(outcome: Result<Introspection, StoreError>) -> Verdict {
    let Ok(answer) = outcome else {
        panic!("the introspection returned a store error")
    };
    match answer {
        Introspection::ClientRefused => Verdict::ClientRefused,
        Introspection::Inactive => Verdict::Inactive,
        Introspection::Active => Verdict::Active,
        Introspection::ActiveRefresh(_) => Verdict::Refresh,
    }
}

async fn inspect(
    store: &DynStore,
    tenant: &TenantId,
    caller: &Caller,
    token: InspectedToken<'_>,
) -> Verdict {
    verdict(store.introspect_token(tenant, caller.cred(), token).await)
}

async fn inspect_human(
    store: &DynStore,
    tenant: &TenantId,
    caller: &Caller,
    user: &UserId,
    access: &AccessIdentity,
    access_generation: i64,
    session: Option<Uuid>,
) -> Verdict {
    inspect(
        store,
        tenant,
        caller,
        InspectedToken::Human {
            user,
            access,
            access_generation,
            session,
        },
    )
    .await
}

async fn inspect_service(
    store: &DynStore,
    tenant: &TenantId,
    caller: &Caller,
    issuer: &str,
    target: &str,
    jti: &str,
    scope: &str,
) -> Verdict {
    inspect(
        store,
        tenant,
        caller,
        InspectedToken::Service {
            client_id: issuer,
            target_client_id: target,
            jti,
            scope,
            expires_at: future(),
        },
    )
    .await
}

async fn inspect_refresh(
    store: &DynStore,
    tenant: &TenantId,
    caller: &Caller,
    raw: &str,
) -> Verdict {
    let hash = hash_secret(raw);
    inspect(
        store,
        tenant,
        caller,
        InspectedToken::Refresh { token_hash: &hash },
    )
    .await
}

/// The one machine scope the service tests grant and inspect.
const READ: &str = "api:read";

/// Every caller that is refused gets the same answer for each token kind, and the owner is active first.
async fn introspect_refuses_stale_missing_and_public_callers(store: DynStore) {
    let tenant = new_tenant(&store, "refusals").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let target = resource(&store, &tenant, "refusal-target").await;
    let issuer = machine(&store, &tenant, "refusal-issuer", &target.id).await;
    let app = human(&store, &tenant, "refusal-app").await;
    let public = public_app(&store, &tenant).await;
    let missing = Caller {
        id: new_id(),
        secret: Some(secret_for("missing")),
    };
    let wrong = Caller {
        id: app.id.clone(),
        secret: Some(secret_for("wrong")),
    };
    let access = access_for(&app.id, "jti-refusal", None);
    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &alice,
            "family-refusal",
            "rt-refusal",
            future(),
        ))
        .await
        .expect("create refresh token");

    // The owners are active with their current credentials, so each refusal below is the caller's alone.
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &access, 0, None).await,
        Verdict::Active,
        "the owner's access token is active before any refusal"
    );
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &issuer,
            &issuer.id,
            &target.id,
            "jti-svc-r",
            READ,
        )
        .await,
        Verdict::Active,
        "the issuer's service token is active before any refusal",
    );
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-refusal").await,
        Verdict::Refresh,
        "the owner's refresh token is active before any refusal"
    );

    for (label, caller) in [
        ("a missing caller", &missing),
        ("a wrong-secret caller", &wrong),
        ("a public caller", &public),
    ] {
        assert_eq!(
            inspect_human(&store, &tenant, caller, &alice, &access, 0, None).await,
            Verdict::ClientRefused,
            "{label} is refused for access tokens"
        );
        assert_eq!(
            inspect_service(
                &store,
                &tenant,
                caller,
                &issuer.id,
                &target.id,
                "jti-svc-r",
                READ
            )
            .await,
            Verdict::ClientRefused,
            "{label} is refused for service tokens"
        );
        assert_eq!(
            inspect_refresh(&store, &tenant, caller, "rt-refusal").await,
            Verdict::ClientRefused,
            "{label} is refused for refresh tokens"
        );
    }
}

async fn introspect_refuses_callers_with_rotated_secrets(store: DynStore) {
    let tenant = new_tenant(&store, "rotated-refusals").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let target = resource(&store, &tenant, "rotated-target").await;
    // The initial secrets use their own labels, so the rotations below change the secret for real.
    let mut issuer = machine(&store, &tenant, "rotated-issuer-initial", &target.id).await;
    let mut app = human(&store, &tenant, "rotated-app-initial").await;
    let access = access_for(&app.id, "jti-refusal", None);
    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &alice,
            "family-refusal",
            "rt-refusal",
            future(),
        ))
        .await
        .expect("create refresh token");

    // Rotating both confidential secrets makes the old credentials stale: refused, while the new ones work.
    let stale_app = Caller {
        id: app.id.clone(),
        secret: app.secret.clone(),
    };
    let stale_issuer = Caller {
        id: issuer.id.clone(),
        secret: issuer.secret.clone(),
    };
    store
        .rotate_client_secret_audited(
            &tenant,
            &app.id,
            &secret_hash_for("rotated-app"),
            audit("client.rotate", &app.id),
        )
        .await
        .expect("rotate app secret");
    store
        .rotate_client_secret_audited(
            &tenant,
            &issuer.id,
            &secret_hash_for("rotated-issuer"),
            audit("client.rotate", &issuer.id),
        )
        .await
        .expect("rotate issuer secret");
    assert_eq!(
        inspect_human(&store, &tenant, &stale_app, &alice, &access, 0, None).await,
        Verdict::ClientRefused,
        "a rotated secret is refused for access tokens"
    );
    assert_eq!(
        inspect_refresh(&store, &tenant, &stale_app, "rt-refusal").await,
        Verdict::ClientRefused,
        "a rotated secret is refused for refresh tokens"
    );
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &stale_issuer,
            &issuer.id,
            &target.id,
            "jti-svc-r",
            READ
        )
        .await,
        Verdict::ClientRefused,
        "a rotated secret is refused for service tokens"
    );
    app.secret = Some(secret_for("rotated-app"));
    issuer.secret = Some(secret_for("rotated-issuer"));
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &access, 0, None).await,
        Verdict::Active,
        "the rotated secret works for the owner's access token"
    );
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &issuer,
            &issuer.id,
            &target.id,
            "jti-svc-r",
            READ,
        )
        .await,
        Verdict::Active,
        "the rotated secret works for the issuer's service token",
    );
}

/// Human access follows the user, the session and the tombstones, judged on one snapshot.
async fn introspect_human_access_follows_user_session_and_tombstones(store: DynStore) {
    let tenant = new_tenant(&store, "human").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let bob = new_user_in(&store, &tenant, "bob").await.id;
    let app = human(&store, &tenant, "human-app").await;
    let other = human(&store, &tenant, "other-app").await;

    let (_, session_a) = open_session(&store, &tenant, &alice, "session-a", future()).await;
    let (_, bobs_session) = open_session(&store, &tenant, &bob, "session-bob", future()).await;

    let live = access_for(&app.id, "jti-live", None);
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &live, 0, Some(session_a)).await,
        Verdict::Active,
        "a live access token of a live session is active"
    );
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &live, 0, None).await,
        Verdict::Active,
        "an access token without a session is active while its user is current"
    );
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &live, 1, Some(session_a)).await,
        Verdict::Inactive,
        "a token from an earlier access generation is inactive"
    );
    assert_eq!(
        inspect_human(
            &store,
            &tenant,
            &app,
            &UserId(Uuid::new_v4()),
            &live,
            0,
            None
        )
        .await,
        Verdict::Inactive,
        "a token whose user does not exist is inactive"
    );
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &live, 0, Some(bobs_session)).await,
        Verdict::Inactive,
        "a session of another user does not revive the token"
    );
    assert_eq!(
        inspect_human(
            &store,
            &tenant,
            &app,
            &alice,
            &live,
            0,
            Some(Uuid::new_v4())
        )
        .await,
        Verdict::Inactive,
        "an unknown session is inactive"
    );
    assert_eq!(
        inspect_human(&store, &tenant, &other, &alice, &live, 0, Some(session_a)).await,
        Verdict::Inactive,
        "an unrelated confidential client learns nothing about the token"
    );
}

async fn introspect_human_tombstones_end_their_tokens(store: DynStore) {
    let tenant = new_tenant(&store, "human-tombstones").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "tombstone-app").await;
    let (a_hash, session_a) = open_session(&store, &tenant, &alice, "session-a", future()).await;
    let (_, session_b) = open_session(&store, &tenant, &alice, "session-b", future()).await;
    let live = access_for(&app.id, "jti-live", None);

    // A JTI tombstone ends only its own token.
    store
        .revoke_access_token(&tenant, &alice, app.cred(), "jti-revoked", future())
        .await
        .expect("revoke access token");
    let revoked = access_for(&app.id, "jti-revoked", None);
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &revoked, 0, None).await,
        Verdict::Inactive,
        "a JTI tombstone makes its access token inactive"
    );
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &live, 0, None).await,
        Verdict::Active,
        "a JTI tombstone leaves the user's other access tokens active"
    );

    // A grant tombstone ends every access token of its refresh family.
    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &alice,
            "family-b",
            "refresh-b",
            future(),
        ))
        .await
        .expect("create refresh token");
    store
        .revoke_refresh_family(&tenant, app.cred(), &hash_secret("refresh-b"))
        .await
        .expect("revoke refresh family");
    let granted = access_for(&app.id, "jti-granted", Some(grant_ref("family-b")));
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &granted, 0, None).await,
        Verdict::Inactive,
        "a grant tombstone makes access tokens of its family inactive"
    );

    // Ending one session ends only that session's tokens.
    store
        .revoke_session_audited(
            &tenant,
            &alice,
            session_b,
            SessionActor::SelfSession { current: &a_hash },
            lifecycle_audit(&alice, "session.revoke"),
        )
        .await
        .expect("revoke session b");
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &live, 0, Some(session_b)).await,
        Verdict::Inactive,
        "a token of an explicitly revoked session is inactive"
    );
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &live, 0, Some(session_a)).await,
        Verdict::Active,
        "a token of the other, live session stays active"
    );

    // A disabled user's token goes inactive: the disable also moves the user to a new generation.
    let carol = new_user_in(&store, &tenant, "carol").await.id;
    let carol_token = access_for(&app.id, "jti-carol", None);
    assert_eq!(
        inspect_human(&store, &tenant, &app, &carol, &carol_token, 0, None).await,
        Verdict::Active,
        "an enabled user's access token is active before the disable"
    );
    let admin = administrator(&store, &tenant).await;
    store
        .set_user_enabled_audited(
            &tenant,
            &carol,
            false,
            &admin,
            lifecycle_audit(&admin.admin, "user.disable"),
        )
        .await
        .expect("disable carol");
    assert_eq!(
        inspect_human(&store, &tenant, &app, &carol, &carol_token, 0, None).await,
        Verdict::Inactive,
        "a disabled user's access token is inactive"
    );
}

/// A machine token is active for its issuer and its exact audience, and for nobody else.
async fn introspect_service_access_is_for_owner_and_exact_target(store: DynStore) {
    let tenant = new_tenant(&store, "service-owner").await.id;
    let target = resource(&store, &tenant, "owner-target").await;
    let other_target = resource(&store, &tenant, "owner-other-target").await;
    let issuer = machine(&store, &tenant, "owner-issuer", &target.id).await;
    let peer = machine(&store, &tenant, "owner-peer", &target.id).await;
    let outcome = store
        .issue_service_token_audited(&tenant, issuer.cred(), &target.id, READ, future())
        .await
        .expect("issue service token");
    assert_eq!(
        outcome,
        ServiceIssuance::Issued,
        "the issuer receives its service token"
    );

    let jti = "jti-owner";
    assert_eq!(
        inspect_service(&store, &tenant, &issuer, &issuer.id, &target.id, jti, READ).await,
        Verdict::Active,
        "the issuer sees its own token as active",
    );
    assert_eq!(
        inspect_service(&store, &tenant, &target, &issuer.id, &target.id, jti, READ).await,
        Verdict::Active,
        "the exact audience sees the token as active",
    );
    assert_eq!(
        inspect_service(&store, &tenant, &peer, &issuer.id, &target.id, jti, READ).await,
        Verdict::Inactive,
        "a peer machine caller sees nothing about another machine caller's token",
    );
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &other_target,
            &issuer.id,
            &target.id,
            jti,
            READ,
        )
        .await,
        Verdict::Inactive,
        "an unrelated resource sees nothing about the token",
    );
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &issuer,
            &issuer.id,
            &other_target.id,
            jti,
            READ,
        )
        .await,
        Verdict::Inactive,
        "a claimed target other than the issuer's registered target is inactive for the issuer",
    );
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &target,
            &issuer.id,
            &other_target.id,
            jti,
            READ,
        )
        .await,
        Verdict::Inactive,
        "a claimed target other than the registered target is inactive for the audience",
    );
}

/// Machine token state follows its issuer's and target's registrations, and its own tombstones.
async fn introspect_service_access_follows_registration(store: DynStore) {
    let tenant = new_tenant(&store, "service-registration").await.id;

    // Scope removal and restoration, issuer secret rotation and a self-revocation, on one pair.
    let target = resource(&store, &tenant, "scope-target").await;
    let mut issuer = machine(&store, &tenant, "scope-issuer", &target.id).await;
    let scope = "api:read";
    assert_eq!(
        inspect_service(
            &store, &tenant, &issuer, &issuer.id, &target.id, "jti-s1", scope,
        )
        .await,
        Verdict::Active,
        "the issuer's token is active before any registration change",
    );
    store
        .update_client_audited(
            &tenant,
            &issuer.id,
            patch(None, Some(json!(["api:write"]).to_string())),
            audit("client.update", &issuer.id),
        )
        .await
        .expect("remove the read scope");
    assert_eq!(
        inspect_service(
            &store, &tenant, &issuer, &issuer.id, &target.id, "jti-s1", scope,
        )
        .await,
        Verdict::Inactive,
        "a token whose scope the issuer lost is inactive for the issuer",
    );
    assert_eq!(
        inspect_service(
            &store, &tenant, &target, &issuer.id, &target.id, "jti-s1", scope,
        )
        .await,
        Verdict::Inactive,
        "a token whose scope the issuer lost is inactive for the audience",
    );
    store
        .update_client_audited(
            &tenant,
            &issuer.id,
            patch(None, Some(json!(["api:read", "api:write"]).to_string())),
            audit("client.update", &issuer.id),
        )
        .await
        .expect("restore the read scope");
    assert_eq!(
        inspect_service(
            &store, &tenant, &target, &issuer.id, &target.id, "jti-s1", scope,
        )
        .await,
        Verdict::Active,
        "restoring the scope makes the token active again",
    );

    // The issuer's secret rotation does not end a token its target asks about.
    let rotated = secret_for("scope-issuer-rotated");
    store
        .rotate_client_secret_audited(
            &tenant,
            &issuer.id,
            &secret_hash_for("scope-issuer-rotated"),
            audit("client.rotate", &issuer.id),
        )
        .await
        .expect("rotate issuer secret");
    assert_eq!(
        inspect_service(
            &store, &tenant, &target, &issuer.id, &target.id, "jti-s1", scope,
        )
        .await,
        Verdict::Active,
        "the issuer's secret rotation leaves the audience's view of the token active",
    );
    issuer.secret = Some(rotated);
    assert_eq!(
        inspect_service(
            &store, &tenant, &issuer, &issuer.id, &target.id, "jti-s1", scope,
        )
        .await,
        Verdict::Active,
        "the issuer with its new secret still sees its token",
    );
}

async fn introspect_service_access_follows_self_revocation(store: DynStore) {
    let tenant = new_tenant(&store, "service-self-revocation").await.id;
    let scope = "api:read";
    let target = resource(&store, &tenant, "self-revocation-target").await;
    let issuer = machine(&store, &tenant, "self-revocation-issuer", &target.id).await;

    // A self-revocation ends exactly that token, for both sides.
    store
        .revoke_service_token(
            &tenant,
            issuer.cred(),
            &target.id,
            "jti-s-revoked",
            future(),
        )
        .await
        .expect("revoke service token");
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &target,
            &issuer.id,
            &target.id,
            "jti-s-revoked",
            scope,
        )
        .await,
        Verdict::Inactive,
        "a revoked service token is inactive for the audience",
    );
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &issuer,
            &issuer.id,
            &target.id,
            "jti-s-revoked",
            scope,
        )
        .await,
        Verdict::Inactive,
        "a revoked service token is inactive for the issuer",
    );
    assert_eq!(
        inspect_service(
            &store, &tenant, &target, &issuer.id, &target.id, "jti-s1", scope,
        )
        .await,
        Verdict::Active,
        "a different service token stays active after one is revoked",
    );
}

async fn introspect_service_access_follows_issuer_deletion(store: DynStore) {
    let tenant = new_tenant(&store, "service-issuer-deletion").await.id;
    let scope = "api:read";

    // Issuer deletion ends its tokens for the audience.
    let gone_target = resource(&store, &tenant, "gone-issuer-target").await;
    let gone_issuer = machine(&store, &tenant, "gone-issuer", &gone_target.id).await;
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &gone_target,
            &gone_issuer.id,
            &gone_target.id,
            "jti-g",
            scope,
        )
        .await,
        Verdict::Active,
        "the audience sees the token before the issuer is deleted",
    );
    store
        .delete_client_audited(
            &tenant,
            &gone_issuer.id,
            audit("client.delete", &gone_issuer.id),
        )
        .await
        .expect("delete issuer");
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &gone_target,
            &gone_issuer.id,
            &gone_target.id,
            "jti-g",
            scope,
        )
        .await,
        Verdict::Inactive,
        "a token whose issuer was deleted is inactive for the audience",
    );
}

async fn introspect_service_access_follows_target_deletion(store: DynStore) {
    let tenant = new_tenant(&store, "service-target-deletion").await.id;
    let scope = "api:read";

    // Target deletion ends the token for its issuer.
    let dropped_target = resource(&store, &tenant, "dropped-target").await;
    let issuer_of_dropped = machine(&store, &tenant, "dropped-issuer", &dropped_target.id).await;
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &issuer_of_dropped,
            &issuer_of_dropped.id,
            &dropped_target.id,
            "jti-d",
            scope,
        )
        .await,
        Verdict::Active,
        "the issuer sees the token before the target is deleted",
    );
    store
        .delete_client_audited(
            &tenant,
            &dropped_target.id,
            audit("client.delete", &dropped_target.id),
        )
        .await
        .expect("delete target");
    assert_eq!(
        inspect_service(
            &store,
            &tenant,
            &issuer_of_dropped,
            &issuer_of_dropped.id,
            &dropped_target.id,
            "jti-d",
            scope,
        )
        .await,
        Verdict::Inactive,
        "a token whose target was deleted is inactive for the issuer",
    );
}

/// Refresh judgment matches `/token`: the owner gets exact facts, and every rotation, expiry, revocation,
/// disable, grant or scope change is judged as `/token` would judge it.
async fn introspect_refresh_matches_rotation_policy(store: DynStore) {
    let tenant = new_tenant(&store, "refresh-policy").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "refresh-app").await;
    let other = human(&store, &tenant, "refresh-other").await;
    let machine_caller = machine(
        &store,
        &tenant,
        "refresh-machine",
        &resource(&store, &tenant, "refresh-target").await.id,
    )
    .await;

    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &alice,
            "family-1",
            "rt-1",
            future(),
        ))
        .await
        .expect("create refresh token");
    let stored = stored_refresh(&store, &tenant, "rt-1").await;

    // The owner gets exactly the stored facts, judged against the stored expiry.
    match store
        .introspect_token(
            &tenant,
            app.cred(),
            InspectedToken::Refresh {
                token_hash: &hash_secret("rt-1"),
            },
        )
        .await
    {
        Ok(Introspection::ActiveRefresh(facts)) => {
            assert!(facts.user_id == alice, "the facts name the token's user");
            assert!(
                facts.scope == "openid offline_access",
                "the facts carry the token's exact scope"
            );
            assert!(
                facts.expires_at == stored.expires_at,
                "the facts carry the stored expiry"
            );
        }
        _ => panic!("the owner's live refresh token is active with its facts"),
    }
    assert_eq!(
        inspect_refresh(&store, &tenant, &other, "rt-1").await,
        Verdict::Inactive,
        "another human client learns nothing about the refresh token"
    );
    assert_eq!(
        inspect_refresh(&store, &tenant, &machine_caller, "rt-1").await,
        Verdict::Inactive,
        "a machine caller learns nothing about the refresh token"
    );

    // The owner loses the refresh grant: inactive. Restoring it makes the token active again.
    let grants_without_refresh = json!(["authorization_code"]).to_string();
    let grants_with_refresh = json!(["authorization_code", "refresh_token"]).to_string();
    store
        .update_client_audited(
            &tenant,
            &app.id,
            patch(Some(grants_without_refresh), None),
            audit("client.update", &app.id),
        )
        .await
        .expect("remove the refresh grant");
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-1").await,
        Verdict::Inactive,
        "a client without the refresh grant has inactive refresh tokens"
    );
    store
        .update_client_audited(
            &tenant,
            &app.id,
            patch(Some(grants_with_refresh), None),
            audit("client.update", &app.id),
        )
        .await
        .expect("restore the refresh grant");
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-1").await,
        Verdict::Refresh,
        "restoring the refresh grant makes the token active again"
    );
}

async fn introspect_refresh_follows_token_scope(store: DynStore) {
    let tenant = new_tenant(&store, "refresh-scope").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "refresh-scope-app").await;
    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &alice,
            "family-1",
            "rt-1",
            future(),
        ))
        .await
        .expect("create refresh token");

    // The owner loses the token's scope: inactive. Restoring it makes the token active again.
    store
        .update_client_audited(
            &tenant,
            &app.id,
            patch(None, Some(json!(["openid", "profile"]).to_string())),
            audit("client.update", &app.id),
        )
        .await
        .expect("remove the offline scope");
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-1").await,
        Verdict::Inactive,
        "a client that lost a token scope has inactive refresh tokens"
    );
    store
        .update_client_audited(
            &tenant,
            &app.id,
            patch(
                None,
                Some(json!(["openid", "profile", "offline_access"]).to_string()),
            ),
            audit("client.update", &app.id),
        )
        .await
        .expect("restore the offline scope");
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-1").await,
        Verdict::Refresh,
        "restoring the token scope makes the token active again"
    );
}

async fn introspect_refresh_follows_rotation_and_expiry(store: DynStore) {
    let tenant = new_tenant(&store, "refresh-rotation").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "refresh-rotation-app").await;
    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &alice,
            "family-1",
            "rt-1",
            future(),
        ))
        .await
        .expect("create refresh token");

    // A rotated token is inactive; its successor is active.
    rotate(&store, &tenant, &app, &alice, "rt-1", "rt-2").await;
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-1").await,
        Verdict::Inactive,
        "a rotated refresh token is inactive"
    );
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-2").await,
        Verdict::Refresh,
        "the successor of a rotation is active"
    );

    // An expired token is inactive, as is a revoked one.
    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &alice,
            "family-3",
            "rt-3",
            past(),
        ))
        .await
        .expect("create expired refresh token");
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-3").await,
        Verdict::Inactive,
        "an expired refresh token is inactive"
    );
    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &alice,
            "family-4",
            "rt-4",
            future(),
        ))
        .await
        .expect("create refresh token");
    store
        .revoke_refresh_family(&tenant, app.cred(), &hash_secret("rt-4"))
        .await
        .expect("revoke refresh family");
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-4").await,
        Verdict::Inactive,
        "a revoked refresh token is inactive"
    );

    // A disabled user's refresh token is inactive.
    let carol = new_user_in(&store, &tenant, "carol").await.id;
    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &carol,
            "family-5",
            "rt-5",
            future(),
        ))
        .await
        .expect("create refresh token");
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-5").await,
        Verdict::Refresh,
        "an enabled user's refresh token is active before the disable"
    );
    let admin = administrator(&store, &tenant).await;
    store
        .set_user_enabled_audited(
            &tenant,
            &carol,
            false,
            &admin,
            lifecycle_audit(&admin.admin, "user.disable"),
        )
        .await
        .expect("disable carol");
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-5").await,
        Verdict::Inactive,
        "a disabled user's refresh token is inactive"
    );
}

/// Inspecting a rotated token ends nothing: the successor stays active and no audit event is written.
async fn introspect_rotated_refresh_does_not_end_the_family(store: DynStore) {
    let tenant = new_tenant(&store, "rotation-family").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "rotation-app").await;
    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &alice,
            "family-r",
            "rt-r1",
            future(),
        ))
        .await
        .expect("create refresh token");
    rotate(&store, &tenant, &app, &alice, "rt-r1", "rt-r2").await;

    let audit_before = store.list_audit(&tenant).await.expect("list audit").len();
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-r1").await,
        Verdict::Inactive,
        "the rotated token is reported inactive"
    );
    assert_eq!(
        inspect_refresh(&store, &tenant, &app, "rt-r2").await,
        Verdict::Refresh,
        "the successor stays active after the old token is inspected"
    );
    let audit_after = store.list_audit(&tenant).await.expect("list audit").len();
    assert_eq!(
        audit_after, audit_before,
        "inspection writes no audit event and so never reports a replay"
    );
    assert!(
        store
            .peek_refresh_token(&tenant, &hash_secret("rt-r2"))
            .await
            .expect("peek")
            .is_some(),
        "the successor is still current in storage"
    );
}

/// The same inputs under another tenant never see the first tenant's state.
async fn introspect_is_tenant_scoped(store: DynStore) {
    let tenant = new_tenant(&store, "scope-home").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "scope-app").await;
    let target = resource(&store, &tenant, "scope-target").await;
    let issuer = machine(&store, &tenant, "scope-issuer", &target.id).await;
    store
        .create_refresh_token(refresh_row(
            &tenant,
            &app.id,
            &alice,
            "family-scope",
            "rt-scope",
            future(),
        ))
        .await
        .expect("create refresh token");
    let access = access_for(&app.id, "jti-scope", None);
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &access, 0, None).await,
        Verdict::Active,
        "the owner is active in its own tenant"
    );

    // The same human client, with the same identifier and current secret, exists in the other tenant. Its
    // tokens from the first tenant are judged there on their own terms: the user and the refresh token are
    // absent, so the answer is exactly Inactive, not a refusal of the caller.
    let elsewhere = new_tenant(&store, "scope-elsewhere").await.id;
    register(
        &store,
        &elsewhere,
        client_row(
            &app.id,
            "confidential",
            app.secret.as_deref(),
            None,
            &["authorization_code", "refresh_token"],
            &["openid", "profile", "offline_access"],
            &["https://rp.example/callback"],
        ),
    )
    .await;
    assert_eq!(
        inspect_human(&store, &elsewhere, &app, &alice, &access, 0, None).await,
        Verdict::Inactive,
        "an access token of another tenant's user is exactly inactive for the same client there"
    );
    assert_eq!(
        inspect_refresh(&store, &elsewhere, &app, "rt-scope").await,
        Verdict::Inactive,
        "a refresh token of another tenant is exactly inactive for the same client there"
    );
    // The issuer is not registered in the other tenant, so its caller is refused there.
    assert_eq!(
        inspect_service(
            &store,
            &elsewhere,
            &issuer,
            &issuer.id,
            &target.id,
            "jti-scope",
            READ
        )
        .await,
        Verdict::ClientRefused,
        "an unregistered issuer is refused in the other tenant"
    );
}

/// The human user judgment: the user row must exist, be enabled, and be at the token's generation.
#[test]
fn human_user_is_current_only_when_enabled_at_the_token_generation() {
    let user = UserRow {
        id: UserId(Uuid::nil()),
        tenant_id: TenantId(Uuid::nil()),
        username: "pure-user".to_owned(),
        email: None,
        email_verified: false,
        display_name: None,
        created_at: now(),
        enabled: true,
        access_generation: 3,
    };
    assert!(
        human_user_current(Some(&user), 3),
        "an enabled user at the token's generation is current"
    );
    assert!(
        !human_user_current(Some(&user), 2),
        "a token from an earlier generation is not current"
    );
    let disabled = UserRow {
        enabled: false,
        ..user.clone()
    };
    assert!(
        !human_user_current(Some(&disabled), 3),
        "a disabled user is not current even at the token's generation"
    );
    assert!(
        !human_user_current(None, 3),
        "a missing user is not current"
    );
}

/// The judgment's expiry is settled on a clock read after the snapshot: active one nanosecond before
/// expiry, inactive at the expiry instant, for all three kinds.
#[test]
fn expiry_is_settled_on_the_clock_after_the_snapshot() {
    let expires_at = now() + Duration::hours(1);
    let just_before = expires_at - Duration::nanoseconds(1);
    assert!(
        matches!(
            settle(Judged::Active { expires_at }, just_before),
            Introspection::Active
        ),
        "an access token one nanosecond before expiry is active"
    );
    assert!(
        matches!(
            settle(Judged::Active { expires_at }, expires_at),
            Introspection::Inactive
        ),
        "an access token at its expiry instant is inactive"
    );
    let facts = || super::RefreshFacts {
        user_id: UserId(Uuid::nil()),
        scope: "openid".to_owned(),
        expires_at,
    };
    assert!(
        matches!(
            settle(Judged::Refresh(facts()), just_before),
            Introspection::ActiveRefresh(_)
        ),
        "a refresh token one nanosecond before expiry is active"
    );
    assert!(
        matches!(
            settle(Judged::Refresh(facts()), expires_at),
            Introspection::Inactive
        ),
        "a refresh token at its expiry instant is inactive"
    );
    assert!(
        matches!(
            settle(Judged::ClientRefused, just_before),
            Introspection::ClientRefused
        ),
        "a refused caller stays refused whatever the clock says"
    );
}

/// A service token whose registration cannot be read is a store fault, not an inactive answer. Sets up one
/// SQLite store, drops the tombstone table, and checks that only the service inspection fails.
#[tokio::test]
async fn sqlite_introspection_reports_a_store_fault() {
    let concrete = Arc::new(
        SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    let store: DynStore = concrete.clone();
    let tenant = new_tenant(&store, "fault").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "fault-app").await;
    let target = resource(&store, &tenant, "fault-target").await;
    let issuer = machine(&store, &tenant, "fault-issuer", &target.id).await;
    let access = access_for(&app.id, "jti-fault", None);
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &access, 0, None).await,
        Verdict::Active,
        "the access token is active before the fault"
    );

    sqlx::query("DROP TABLE service_token_revocations")
        .execute(concrete.pool_for_tests())
        .await
        .expect("drop the tombstone table");

    assert!(
        store
            .introspect_token(
                &tenant,
                issuer.cred(),
                InspectedToken::Service {
                    client_id: &issuer.id,
                    target_client_id: &target.id,
                    jti: "jti-fault",
                    scope: READ,
                    expires_at: future(),
                },
            )
            .await
            .is_err(),
        "a failed tombstone read is a store error, never an inactive answer"
    );
}

/// PostgreSQL variant of the store-fault check, on a fresh schema whose tombstone table is dropped.
#[tokio::test]
async fn postgres_introspection_reports_a_store_fault() {
    let Some((store, options)) = pg_lock_fixture_with("introspection-fault", &[]).await else {
        return;
    };
    let tenant = new_tenant(&store, "fault").await.id;
    let target = resource(&store, &tenant, "fault-target").await;
    let issuer = machine(&store, &tenant, "fault-issuer", &target.id).await;
    let mut admin = PgConnection::connect_with(&options)
        .await
        .expect("connect to the test schema");
    sqlx::query("DROP TABLE service_token_revocations")
        .execute(&mut admin)
        .await
        .expect("drop the tombstone table");

    assert!(
        store
            .introspect_token(
                &tenant,
                issuer.cred(),
                InspectedToken::Service {
                    client_id: &issuer.id,
                    target_client_id: &target.id,
                    jti: "jti-fault",
                    scope: READ,
                    expires_at: future(),
                },
            )
            .await
            .is_err(),
        "a failed tombstone read is a store error, never an inactive answer"
    );
}

/// Holds a rival's reserved, uncommitted secret rotation on SQLite (a file database and a second connection).
/// A reserved lock admits readers, so the inspection returns the state committed before the rival's write,
/// within five seconds, and after the commit the old credential is refused. This does not cover a rival's
/// exclusive lock, which `sqlite_introspection_reports_busy_during_an_exclusive_lock` checks.
#[tokio::test]
async fn sqlite_introspection_reads_past_an_uncommitted_reserved_write() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = file_url(dir.path());
    let store: DynStore = Arc::new(
        SqliteStore::open(&url)
            .await
            .expect("open file-backed SQLite"),
    );
    let tenant = new_tenant(&store, "writer").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "writer-app").await;
    let access = access_for(&app.id, "jti-writer", None);

    let mut rival = SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    let mut tx = rival
        .begin_with("BEGIN IMMEDIATE")
        .await
        .expect("rival begins");
    sqlx::query("UPDATE clients SET secret_hash = ?3 WHERE tenant_id = ?1 AND id = ?2")
        .bind(tenant.0.to_string())
        .bind(&app.id)
        .bind(secret_for("writer-rotated"))
        .execute(&mut *tx)
        .await
        .expect("rival rotates the secret without committing");

    let during = tokio::time::timeout(
        StdDuration::from_secs(5),
        store.introspect_token(
            &tenant,
            app.cred(),
            InspectedToken::Human {
                user: &alice,
                access: &access,
                access_generation: 0,
                session: None,
            },
        ),
    )
    .await
    .expect("the inspection returns within five seconds");
    assert_eq!(
        verdict(during),
        Verdict::Active,
        "the inspection sees the committed state while a rival's secret change is uncommitted"
    );

    tx.commit().await.expect("rival commits");
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &access, 0, None).await,
        Verdict::ClientRefused,
        "after the commit the old credential is refused"
    );
}

/// A `sqlite:` URL for `hatid.db` in `dir`. Backslashes become forward slashes, so the URL parses on every platform.
fn file_url(dir: &std::path::Path) -> String {
    format!(
        "sqlite://{}/hatid.db?mode=rwc",
        dir.to_string_lossy().replace('\\', "/")
    )
}

/// Whether a store error from the database is SQLite's busy result, primary code 5 with any extended code.
fn is_sqlite_busy(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Database(database) => database
            .code()
            .and_then(|code| code.parse::<i32>().ok())
            .is_some_and(|code| code & 0xff == 5),
        _ => false,
    }
}

/// Holds a rival's `BEGIN EXCLUSIVE` on a rollback-journal file database. The reader's only connection has
/// a zero busy timeout, so its shared lock fails at once with `SQLITE_BUSY`. That failure is a store error
/// and never an inactive answer. After the rival releases its lock, the same token is active again.
#[tokio::test]
async fn sqlite_introspection_reports_busy_during_an_exclusive_lock() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = file_url(dir.path());
    let concrete = Arc::new(
        SqliteStore::open_probed(&url, Arc::new(StatementProbe::default()))
            .await
            .expect("open file-backed SQLite through a one-connection pool"),
    );
    let store: DynStore = concrete.clone();

    let mut rival = SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode = DELETE")
        .fetch_one(&mut rival)
        .await
        .expect("select the rollback journal");
    assert!(
        mode == "delete",
        "the file uses the rollback journal, so a rival's exclusive lock blocks readers"
    );

    let tenant = new_tenant(&store, "busy").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "busy-app").await;
    let access = access_for(&app.id, "jti-busy", None);
    assert!(
        inspect_human(&store, &tenant, &app, &alice, &access, 0, None).await == Verdict::Active,
        "the access token is active before the rival takes its lock"
    );

    // The pool has one connection, the reader's only one. A zero busy timeout makes a blocked read fail at
    // once, so the test waits for nothing.
    let mut reader = concrete
        .pool_for_tests()
        .acquire()
        .await
        .expect("the reader's connection");
    sqlx::query("PRAGMA busy_timeout = 0")
        .execute(&mut *reader)
        .await
        .expect("set the reader's busy timeout");
    drop(reader);

    let lock = rival
        .begin_with("BEGIN EXCLUSIVE")
        .await
        .expect("rival takes the exclusive lock");

    let during = tokio::time::timeout(
        StdDuration::from_secs(5),
        store.introspect_token(
            &tenant,
            app.cred(),
            InspectedToken::Human {
                user: &alice,
                access: &access,
                access_generation: 0,
                session: None,
            },
        ),
    )
    .await
    .expect("the inspection returns within five seconds");
    assert!(
        matches!(&during, Err(StoreError::Db(error)) if is_sqlite_busy(error)),
        "a rival's exclusive lock makes the read fail with SQLITE_BUSY as a store error"
    );

    lock.commit().await.expect("rival releases its lock");
    let after = tokio::time::timeout(
        StdDuration::from_secs(5),
        inspect_human(&store, &tenant, &app, &alice, &access, 0, None),
    )
    .await
    .expect("the inspection returns within five seconds");
    assert!(
        after == Verdict::Active,
        "after the rival releases its lock the access token is active again"
    );
}

/// PostgreSQL variant: a rival's row lock on the caller does not stop a snapshot read, and the committed
/// state is returned within five seconds.
#[tokio::test]
async fn postgres_introspection_does_not_wait_for_a_writer() {
    let Some((store, options)) = pg_lock_fixture_with("introspection-writer", &[]).await else {
        return;
    };
    let tenant = new_tenant(&store, "writer").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "writer-app").await;
    let access = access_for(&app.id, "jti-writer", None);

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut tx = rival.begin().await.expect("rival begins");
    sqlx::query("UPDATE clients SET secret_hash = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.0)
        .bind(&app.id)
        .bind(secret_for("writer-rotated"))
        .execute(&mut *tx)
        .await
        .expect("rival rotates the secret without committing");

    let during = tokio::time::timeout(
        StdDuration::from_secs(5),
        store.introspect_token(
            &tenant,
            app.cred(),
            InspectedToken::Human {
                user: &alice,
                access: &access,
                access_generation: 0,
                session: None,
            },
        ),
    )
    .await
    .expect("the inspection returns within five seconds");
    assert_eq!(
        verdict(during),
        Verdict::Active,
        "the inspection sees the committed state while a rival's secret change is uncommitted"
    );

    tx.commit().await.expect("rival commits");
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &access, 0, None).await,
        Verdict::ClientRefused,
        "after the commit the old credential is refused"
    );
}

/// An expired session that was never revoked still judges its access token active. The public ID is recorded
/// while the session is live; then its expiry is set to its creation time by a raw update, so it has elapsed
/// without any sleep. The store lists only live sessions, so this setup needs the concrete SQLite store.
#[tokio::test]
async fn sqlite_expired_unrevoked_session_stays_active() {
    let concrete = Arc::new(
        SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    let store: DynStore = concrete.clone();
    let tenant = new_tenant(&store, "expired-session").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "expired-app").await;
    let (_, public) = open_session(&store, &tenant, &alice, "session-expired", future()).await;
    sqlx::query("UPDATE sessions SET expires_at = created_at WHERE public_id = ?1")
        .bind(public.to_string())
        .execute(concrete.pool_for_tests())
        .await
        .expect("expire the session");
    let expired_at: String =
        sqlx::query_scalar("SELECT expires_at FROM sessions WHERE public_id = ?1")
            .bind(public.to_string())
            .fetch_one(concrete.pool_for_tests())
            .await
            .expect("read the session expiry");
    assert!(
        expired_at <= super::sqlite::encode_ts(now()),
        "the session's expiry has elapsed at the time of inspection"
    );
    let access = access_for(&app.id, "jti-expired", None);
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &access, 0, Some(public)).await,
        Verdict::Active,
        "an expired but unrevoked session stays active: expiry is not revocation"
    );
}

/// PostgreSQL variant of the expired-session case, with the same raw expiry change on the test schema.
#[tokio::test]
async fn postgres_expired_unrevoked_session_stays_active() {
    let Some((store, options)) = pg_lock_fixture_with("introspection-expired", &[]).await else {
        return;
    };
    let tenant = new_tenant(&store, "expired-session").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let app = human(&store, &tenant, "expired-app").await;
    let (_, public) = open_session(&store, &tenant, &alice, "session-expired", future()).await;
    let mut admin = PgConnection::connect_with(&options)
        .await
        .expect("connect to the test schema");
    sqlx::query("UPDATE sessions SET expires_at = created_at WHERE public_id = $1")
        .bind(public)
        .execute(&mut admin)
        .await
        .expect("expire the session");
    let expired_at: OffsetDateTime =
        sqlx::query_scalar("SELECT expires_at FROM sessions WHERE public_id = $1")
            .bind(public)
            .fetch_one(&mut admin)
            .await
            .expect("read the session expiry");
    assert!(
        expired_at <= now(),
        "the session's expiry has elapsed at the time of inspection"
    );
    let access = access_for(&app.id, "jti-expired", None);
    assert_eq!(
        inspect_human(&store, &tenant, &app, &alice, &access, 0, Some(public)).await,
        Verdict::Active,
        "an expired but unrevoked session stays active: expiry is not revocation"
    );
}

async fn sqlite_test_store() -> Option<DynStore> {
    let store: DynStore = Arc::new(
        SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    Some(store)
}

async fn postgres_test_store() -> Option<DynStore> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL introspection tests: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options)
            .await
            .expect("open PostgreSQL store"),
    );
    Some(store)
}

macro_rules! introspection_cases {
    ($fresh:ident) => {
        introspection_cases!(@each $fresh;
            introspect_refuses_stale_missing_and_public_callers,
            introspect_refuses_callers_with_rotated_secrets,
            introspect_human_access_follows_user_session_and_tombstones,
            introspect_human_tombstones_end_their_tokens,
            introspect_service_access_is_for_owner_and_exact_target,
            introspect_service_access_follows_registration,
            introspect_service_access_follows_self_revocation,
            introspect_service_access_follows_issuer_deletion,
            introspect_service_access_follows_target_deletion,
            introspect_refresh_matches_rotation_policy,
            introspect_refresh_follows_token_scope,
            introspect_refresh_follows_rotation_and_expiry,
            introspect_rotated_refresh_does_not_end_the_family,
            introspect_is_tenant_scoped,
        );
    };
    (@each $fresh:ident; $($case:ident),+ $(,)?) => {
        $(
            #[tokio::test]
            async fn $case() {
                let Some(store) = $fresh().await else { return };
                super::$case(store).await;
            }
        )+
    };
}

mod sqlite {
    use super::*;

    introspection_cases!(sqlite_test_store);
}

mod postgres {
    use super::*;

    introspection_cases!(postgres_test_store);
}
