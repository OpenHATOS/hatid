//! Signing key rotation, erasure and sealing in the store, the pure signer selection, and the locked
//! ID token algorithm check. Each backend case runs on SQLite and, when `HATID_TEST_POSTGRES_URL` is
//! set, on PostgreSQL in a fresh schema. Key bytes here are synthetic, and the assertions compare them
//! without printing them.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use hatid::{TenantId, UserId};
use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use sqlx::sqlite::SqliteConnection;
use sqlx::{Connection, PgConnection};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::contract_tests::{
    new_tenant, pg_lock_fixture_with, postgres_store, sqlite_store, two_administrators,
    wait_for_lock_waiters,
};
use super::sqlite::encode_ts;
use super::*;
use crate::crypto::key_material::{self, SigningAlg};
use crate::crypto::master_key::MasterKey;
use crate::crypto::signing::{KEY_PREPUBLISH, KeyService};

const ES256: &str = "ES256";
const RS256: &str = "RS256";

/// A key of `alg` for `tenant` that starts signing at `activate_at`, with a synthetic private half and a
/// sealed public copy. Its JWK names only its own `kid`.
fn key(tenant: &TenantId, kid: &str, alg: &str, activate_at: OffsetDateTime) -> SigningKeyRow {
    SigningKeyRow {
        kid: kid.to_owned(),
        tenant_id: tenant.clone(),
        alg: alg.to_owned(),
        sealed_private_key: vec![7; 4],
        public_jwk_json: format!(r#"{{"kid":"{kid}"}}"#),
        created_at: activate_at,
        activate_at,
        retired_at: None,
        sealed_public_jwk: Some(vec![9; 4]),
    }
}

fn admin_authority(admin: &UserId) -> AdminAuthority {
    AdminAuthority {
        admin: admin.clone(),
        access_generation: 0,
        session: None,
        access: None,
    }
}

/// The `key.rotate` event a rotation writes. A manual rotation names its administrator as the actor.
fn rotate_audit(actor: Option<UserId>, kid: &str, previous: &str, trigger: &str) -> AuditEvent {
    AuditEvent {
        actor,
        action: "key.rotate".to_owned(),
        detail: json!({ "kid": kid, "alg": ES256, "previous_kid": previous, "trigger": trigger }),
    }
}

async fn snapshot(store: &DynStore, tenant: &TenantId) -> Vec<SigningKeyRow> {
    store
        .signing_keys(tenant, None)
        .await
        .expect("list signing keys")
}

fn row_of<'a>(rows: &'a [SigningKeyRow], kid: &str) -> &'a SigningKeyRow {
    rows.iter()
        .find(|row| row.kid == kid)
        .expect("the key is stored")
}

/// The IDs of the tenant's open keys of `alg`, in storage order.
async fn open_kids(store: &DynStore, tenant: &TenantId, alg: &str) -> Vec<String> {
    snapshot(store, tenant)
        .await
        .into_iter()
        .filter(|row| row.alg == alg && row.retired_at.is_none())
        .map(|row| row.kid)
        .collect()
}

/// The tenant's audit events with `action`, oldest first.
async fn events_of(store: &DynStore, tenant: &TenantId, action: &str) -> Vec<AuditRow> {
    store
        .list_audit(tenant)
        .await
        .expect("list audit events")
        .into_iter()
        .filter(|event| event.action == action)
        .collect()
}

/// One tenant with two administrators, an open ES256 signer `kid-old` and an open RS256 key `kid-rs`,
/// both begun an hour ago.
async fn administered_tenant(store: &DynStore) -> (TenantId, UserId, UserId) {
    let (tenant, root, carol) = two_administrators(store).await;
    let begun = now() - Duration::hours(1);
    store
        .add_signing_key(key(&tenant, "kid-old", ES256, begun))
        .await
        .expect("the ES256 signer");
    store
        .add_signing_key(key(&tenant, "kid-rs", RS256, begun))
        .await
        .expect("the RS256 key");
    (tenant, root, carol)
}

/// A manual rotation of `expected` to a successor named `kid`, judged under `authority`.
async fn manual_attempt(
    store: &DynStore,
    tenant: &TenantId,
    expected: &str,
    kid: &str,
    authority: &AdminAuthority,
) -> Result<KeyRotation, StoreError> {
    store
        .rotate_signing_key(
            tenant,
            expected,
            key(tenant, kid, ES256, now()),
            RotationMode::Now(authority),
            rotate_audit(Some(authority.admin.clone()), kid, expected, "manual"),
        )
        .await
}

/// Unwraps a rotation that must have happened.
fn rotated(outcome: KeyRotation) -> (SigningKeyRow, SigningKeyRow) {
    match outcome {
        KeyRotation::Rotated { key, replaced } => (*key, *replaced),
        KeyRotation::NotCurrent => panic!("the named key was not the signing key"),
    }
}

/// A manual rotation ends the signer where the successor starts, opens one key of its algorithm, leaves
/// other algorithms alone, and writes one rotation event and one erasure event, both by the administrator.
async fn rotation_closes_the_old_key_and_opens_one(store: DynStore) {
    let (tenant, root, _) = administered_tenant(&store).await;
    let before = now();
    let authority = admin_authority(&root);
    let (fresh, replaced) = rotated(
        manual_attempt(&store, &tenant, "kid-old", "kid-new", &authority)
            .await
            .expect("manual rotation"),
    );
    assert_eq!(replaced.kid, "kid-old");
    assert_eq!(
        replaced.retired_at,
        Some(fresh.activate_at),
        "the old key ends where the new one starts"
    );
    assert!(
        fresh.activate_at >= before,
        "the new key never starts before the commit clock"
    );
    assert!(fresh.retired_at.is_none(), "the new key is open");
    assert_eq!(open_kids(&store, &tenant, ES256).await, ["kid-new"]);
    assert_eq!(open_kids(&store, &tenant, RS256).await, ["kid-rs"]);

    let rotations = events_of(&store, &tenant, "key.rotate").await;
    assert_eq!(rotations.len(), 1, "one rotation event");
    assert_eq!(rotations[0].actor.as_ref(), Some(&root));
    let erasures = events_of(&store, &tenant, "key.retire").await;
    assert_eq!(
        erasures.len(),
        1,
        "the ended signer is erased with one event"
    );
    assert_eq!(erasures[0].actor.as_ref(), Some(&root));
    assert_eq!(
        erasures[0].detail,
        json!({ "kid": "kid-old", "alg": ES256 })
    );
}

/// A rotation of a key that is not signing, of another tenant's key, or of an unknown ID changes nothing.
/// A retired key cannot be rotated again.
async fn rotation_refuses_a_key_that_is_not_current(store: DynStore) {
    let (tenant, root, _) = administered_tenant(&store).await;
    let other = new_tenant(&store, "other").await;
    store
        .add_signing_key(key(
            &other.id,
            "kid-foreign",
            ES256,
            now() - Duration::hours(1),
        ))
        .await
        .expect("another tenant's signer");
    let before = snapshot(&store, &tenant).await;
    let other_before = snapshot(&store, &other.id).await;
    let authority = admin_authority(&root);
    for expected in ["kid-foreign", "kid-missing"] {
        let outcome = manual_attempt(&store, &tenant, expected, "kid-x", &authority)
            .await
            .expect("a refusal is not a database error");
        assert!(
            matches!(outcome, KeyRotation::NotCurrent),
            "{expected} is not this tenant's signing key"
        );
    }
    assert!(
        snapshot(&store, &tenant).await == before,
        "a refused rotation changes nothing"
    );
    assert!(
        snapshot(&store, &other.id).await == other_before,
        "another tenant's key is never closed"
    );
    assert_eq!(events_of(&store, &tenant, "key.rotate").await.len(), 0);

    manual_attempt(&store, &tenant, "kid-old", "kid-next", &authority)
        .await
        .expect("the signer rotates");
    let late = store
        .rotate_signing_key(
            &tenant,
            "kid-old",
            key(&tenant, "kid-late", ES256, now() + Duration::hours(25)),
            RotationMode::Scheduled,
            rotate_audit(None, "kid-late", "kid-old", "scheduled"),
        )
        .await
        .expect("a refusal is not a database error");
    assert!(
        matches!(late, KeyRotation::NotCurrent),
        "a retired key cannot be rotated again"
    );
}

/// Eight scheduled rotations of one signer have one winner, one `key.rotate` event and one open successor.
async fn concurrent_rotations_have_one_winner(store: DynStore) {
    let (tenant, _, _) = administered_tenant(&store).await;
    let mut racers = Vec::new();
    for index in 0..8 {
        let store = store.clone();
        let tenant = tenant.clone();
        let kid = format!("kid-race-{index}");
        let successor = key(&tenant, &kid, ES256, now() + Duration::hours(25));
        racers.push(tokio::spawn(async move {
            store
                .rotate_signing_key(
                    &tenant,
                    "kid-old",
                    successor,
                    RotationMode::Scheduled,
                    rotate_audit(None, &kid, "kid-old", "scheduled"),
                )
                .await
        }));
    }
    let mut winners = 0;
    let mut refused = 0;
    for racer in racers {
        match racer
            .await
            .expect("racer task")
            .expect("a racer is not a database error")
        {
            KeyRotation::Rotated { .. } => winners += 1,
            KeyRotation::NotCurrent => refused += 1,
        }
    }
    assert_eq!((winners, refused), (1, 7), "exactly one racer wins");
    assert_eq!(events_of(&store, &tenant, "key.rotate").await.len(), 1);
    let open = open_kids(&store, &tenant, ES256).await;
    assert_eq!(open.len(), 1, "one open ES256 key remains");
    assert!(open[0].starts_with("kid-race-"), "the winner's key is open");
}

/// A manual rotation by an administrator who is stale, or who has been disabled since the request was
/// authorized, is refused with `Forbidden`, and changes nothing. A current administrator still succeeds.
async fn rotation_rechecks_the_administrator(store: DynStore) {
    let (tenant, root, carol) = administered_tenant(&store).await;
    let stale = AdminAuthority {
        admin: carol.clone(),
        access_generation: 7,
        session: None,
        access: None,
    };
    let refused = manual_attempt(&store, &tenant, "kid-old", "kid-stale", &stale).await;
    assert!(
        matches!(refused, Err(StoreError::Forbidden)),
        "a stale generation is refused"
    );

    store
        .set_user_enabled_audited(
            &tenant,
            &carol,
            false,
            &admin_authority(&root),
            AuditEvent {
                actor: Some(root.clone()),
                action: "user.disable".to_owned(),
                detail: json!({}),
            },
        )
        .await
        .expect("the root administrator disables carol");
    let disabled = manual_attempt(
        &store,
        &tenant,
        "kid-old",
        "kid-disabled",
        &admin_authority(&carol),
    )
    .await;
    assert!(
        matches!(disabled, Err(StoreError::Forbidden)),
        "a disabled administrator is refused"
    );
    assert_eq!(open_kids(&store, &tenant, ES256).await, ["kid-old"]);
    assert_eq!(events_of(&store, &tenant, "key.rotate").await.len(), 0);

    let current = manual_attempt(
        &store,
        &tenant,
        "kid-old",
        "kid-current",
        &admin_authority(&root),
    )
    .await
    .expect("the current administrator rotates");
    assert!(matches!(current, KeyRotation::Rotated { .. }));
}

/// A manual rotation over a pending scheduled key: naming the signer succeeds and closes the pending key
/// unused. Naming the pending key is refused, since it is not signing yet.
async fn manual_rotation_over_a_pending_key(store: DynStore) {
    let (tenant, root, _) = administered_tenant(&store).await;
    let scheduled = store
        .rotate_signing_key(
            &tenant,
            "kid-old",
            key(&tenant, "kid-pending", ES256, now() + Duration::hours(25)),
            RotationMode::Scheduled,
            rotate_audit(None, "kid-pending", "kid-old", "scheduled"),
        )
        .await
        .expect("scheduled rotation");
    assert!(matches!(scheduled, KeyRotation::Rotated { .. }));
    let authority = admin_authority(&root);
    let early = manual_attempt(&store, &tenant, "kid-pending", "kid-early", &authority)
        .await
        .expect("a refusal is not a database error");
    assert!(
        matches!(early, KeyRotation::NotCurrent),
        "a pending key is not signing"
    );

    let (fresh, _) = rotated(
        manual_attempt(&store, &tenant, "kid-old", "kid-now", &authority)
            .await
            .expect("the signer rotates"),
    );
    let rows = snapshot(&store, &tenant).await;
    assert_eq!(
        row_of(&rows, "kid-pending").retired_at,
        Some(fresh.activate_at)
    );
    assert_eq!(row_of(&rows, "kid-pending").sealed_private_key.len(), 0);
    assert_eq!(row_of(&rows, "kid-old").retired_at, Some(fresh.activate_at));
    assert_eq!(open_kids(&store, &tenant, ES256).await, ["kid-now"]);
    assert_eq!(events_of(&store, &tenant, "key.retire").await.len(), 2);
}

/// A manual rotation erases the ended signer's private bytes in its own transaction. Its sealed public copy
/// stays, and other algorithms keep their rows exactly.
async fn manual_rotation_erases_in_its_transaction(store: DynStore) {
    let (tenant, root, _) = administered_tenant(&store).await;
    let before = snapshot(&store, &tenant).await;
    let public_before = row_of(&before, "kid-old").sealed_public_jwk.clone();
    manual_attempt(
        &store,
        &tenant,
        "kid-old",
        "kid-now",
        &admin_authority(&root),
    )
    .await
    .expect("manual rotation");
    let after = snapshot(&store, &tenant).await;
    let old = row_of(&after, "kid-old");
    assert!(
        old.sealed_private_key.is_empty(),
        "the ended signer's private bytes are erased"
    );
    assert!(
        old.sealed_public_jwk == public_before,
        "the sealed public copy is kept"
    );
    assert!(
        row_of(&before, "kid-rs") == row_of(&after, "kid-rs"),
        "other algorithms are untouched"
    );
}

/// A signer without a sealed public copy cannot be erased, so a manual rotation is refused and changes
/// nothing.
async fn manual_rotation_refuses_a_signer_without_a_public_copy(store: DynStore) {
    let (tenant, root, _) = two_administrators(&store).await;
    store
        .add_signing_key(SigningKeyRow {
            sealed_public_jwk: None,
            ..key(&tenant, "kid-bare", ES256, now() - Duration::hours(1))
        })
        .await
        .expect("a signer without its public copy");
    let before = snapshot(&store, &tenant).await;
    let refused = manual_attempt(
        &store,
        &tenant,
        "kid-bare",
        "kid-now",
        &admin_authority(&root),
    )
    .await;
    assert!(
        matches!(refused, Err(StoreError::Conflict(ref message)) if message == KEY_PUBLIC_COPY_MISSING),
        "the rotation is refused for the missing public copy"
    );
    assert_eq!(snapshot(&store, &tenant).await, before);
    assert_eq!(events_of(&store, &tenant, "key.rotate").await.len(), 0);
}

/// The public copy is sealed once: the first call stores it, a second call changes nothing, an unknown
/// key is `NotFound`, and an empty copy is refused.
async fn public_copy_is_sealed_once(store: DynStore) {
    let (tenant, _, _) = two_administrators(&store).await;
    store
        .add_signing_key(SigningKeyRow {
            sealed_public_jwk: None,
            ..key(&tenant, "kid-bare", ES256, now() - Duration::hours(1))
        })
        .await
        .expect("a key without its public copy");
    let first = store
        .seal_signing_key_public(&tenant, "kid-bare", &[1, 2, 3])
        .await
        .expect("the first seal");
    assert!(first, "the first seal stores the copy");
    let sealed = row_of(&snapshot(&store, &tenant).await, "kid-bare")
        .sealed_public_jwk
        .clone();
    assert!(sealed.is_some(), "the copy is stored");

    let second = store
        .seal_signing_key_public(&tenant, "kid-bare", &[4, 5, 6])
        .await
        .expect("the second seal");
    assert!(!second, "a second seal changes nothing");
    assert!(
        row_of(&snapshot(&store, &tenant).await, "kid-bare").sealed_public_jwk == sealed,
        "the first copy is kept"
    );
    assert!(matches!(
        store
            .seal_signing_key_public(&tenant, "kid-absent", &[1])
            .await,
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store
            .seal_signing_key_public(&tenant, "kid-bare", &[])
            .await,
        Err(StoreError::Conflict(_))
    ));
}

/// Activation never falls before the commit clock, in either mode. A successor named with a past
/// activation starts now, and a manual successor starts after the signer it replaces.
async fn activation_is_never_before_the_commit_clock(store: DynStore) {
    let (tenant, root, _) = administered_tenant(&store).await;
    let before = now();
    let past = now() - Duration::hours(2);
    let (scheduled, _) = rotated(
        store
            .rotate_signing_key(
                &tenant,
                "kid-old",
                key(&tenant, "kid-sched", ES256, past),
                RotationMode::Scheduled,
                rotate_audit(None, "kid-sched", "kid-old", "scheduled"),
            )
            .await
            .expect("scheduled rotation"),
    );
    assert!(
        scheduled.activate_at >= before + KEY_PREPUBLISH,
        "a past scheduled activation is raised to a full pre-publication period after the commit clock"
    );

    // The open key signs now. The scheduled key is still pending, so the manual rotation names the open key: it
    // starts at once, and it closes the pending key with it.
    let (manual, replaced) = rotated(
        manual_attempt(
            &store,
            &tenant,
            "kid-old",
            "kid-manual",
            &admin_authority(&root),
        )
        .await
        .expect("manual rotation of the signing key"),
    );
    assert!(
        manual.activate_at >= before,
        "a manual successor is never before the commit clock"
    );
    assert_eq!(replaced.kid, "kid-old");
    assert_eq!(replaced.retired_at, Some(manual.activate_at));
    let rows = snapshot(&store, &tenant).await;
    assert_eq!(
        row_of(&rows, "kid-sched").retired_at,
        Some(manual.activate_at),
        "the pending scheduled key ends with the manual rotation"
    );
}

/// A scheduled successor starts 24 hours after the lock is taken, even when the activation it was asked for was
/// computed earlier, before generation and the wait for the lock. A later request is kept exactly as asked.
async fn scheduled_successor_is_pre_published_from_the_lock(store: DynStore) {
    let (early_tenant, _, _) = administered_tenant(&store).await;
    let before = now();
    let (early, _) = rotated(
        store
            .rotate_signing_key(
                &early_tenant,
                "kid-old",
                key(
                    &early_tenant,
                    "kid-early",
                    ES256,
                    now() + Duration::hours(1),
                ),
                RotationMode::Scheduled,
                rotate_audit(None, "kid-early", "kid-old", "scheduled"),
            )
            .await
            .expect("scheduled rotation with a late-computed start"),
    );
    assert!(
        early.activate_at >= before + KEY_PREPUBLISH,
        "a scheduled successor is published for the full 24 hours from its lock"
    );

    let late_tenant = new_tenant(&store, "late").await.id;
    store
        .add_signing_key(key(
            &late_tenant,
            "kid-late-old",
            ES256,
            now() - Duration::hours(2),
        ))
        .await
        .expect("the late tenant's signer");
    let later = now() + Duration::days(30);
    let (late, _) = rotated(
        store
            .rotate_signing_key(
                &late_tenant,
                "kid-late-old",
                key(&late_tenant, "kid-late", ES256, later),
                RotationMode::Scheduled,
                rotate_audit(None, "kid-late", "kid-late-old", "scheduled"),
            )
            .await
            .expect("scheduled rotation with a later start"),
    );
    assert!(
        late.activate_at == later,
        "a later requested start is kept as asked"
    );
}

/// A key of `alg` whose sealed bytes open with `master`, so a test can read it through [`KeyService`].
fn real_key(
    master: &MasterKey,
    tenant: &TenantId,
    alg: SigningAlg,
    activate_at: OffsetDateTime,
) -> SigningKeyRow {
    let material = key_material::generate(alg, master).expect("synthetic key material");
    SigningKeyRow {
        kid: material.kid,
        tenant_id: tenant.clone(),
        alg: alg.as_str().to_owned(),
        sealed_private_key: material.sealed_private_key,
        public_jwk_json: material.public_jwk_json,
        created_at: activate_at,
        activate_at,
        retired_at: None,
        sealed_public_jwk: Some(material.sealed_public_jwk),
    }
}

fn master_key(dir: &std::path::Path) -> Arc<MasterKey> {
    Arc::new(MasterKey::load_or_create(dir, None).expect("master key"))
}

/// Once a scheduled signer has ended, the erasure removes its private bytes with one event, with no
/// actor. A second erasure finds nothing, and the open key keeps its bytes.
async fn scheduled_end_erases_once(store: DynStore) {
    let (tenant, _, _) = administered_tenant(&store).await;
    let (next, _) = rotated(
        store
            .rotate_signing_key(
                &tenant,
                "kid-old",
                key(&tenant, "kid-next", ES256, now()),
                RotationMode::Scheduled,
                rotate_audit(None, "kid-next", "kid-old", "scheduled"),
            )
            .await
            .expect("scheduled rotation"),
    );
    // The old key ends when its successor starts, which is 24 hours after the lock. Nothing has ended a moment
    // before that instant, and the erasure runs once it has.
    let ends = next.activate_at;
    let early = store
        .erase_ended_private_keys(&tenant, ends - Duration::microseconds(1))
        .await
        .expect("erasure before the end");
    assert!(early.is_empty(), "a key that has not ended keeps its bytes");
    let ended_by = ends;
    let first = store
        .erase_ended_private_keys(&tenant, ended_by)
        .await
        .expect("erasure");
    assert_eq!(first, ["kid-old"]);
    let second = store
        .erase_ended_private_keys(&tenant, ended_by)
        .await
        .expect("second erasure");
    assert!(second.is_empty(), "a second erasure finds nothing");

    let rows = snapshot(&store, &tenant).await;
    assert_eq!(row_of(&rows, "kid-old").sealed_private_key.len(), 0);
    assert_ne!(row_of(&rows, "kid-next").sealed_private_key.len(), 0);
    let erasures = events_of(&store, &tenant, "key.retire").await;
    assert_eq!(erasures.len(), 1, "one erasure event");
    assert_eq!(
        erasures[0].actor, None,
        "the scheduled erasure has no actor"
    );
}

/// A key that ended without a sealed public copy cannot be erased: the erasure is refused and nothing
/// changes.
async fn erase_refuses_a_key_without_a_public_copy(store: DynStore) {
    let (tenant, _, _) = two_administrators(&store).await;
    let ended = now() - Duration::hours(3);
    store
        .add_signing_key(SigningKeyRow {
            retired_at: Some(ended),
            sealed_public_jwk: None,
            ..key(&tenant, "kid-bare-old", ES256, ended - Duration::hours(1))
        })
        .await
        .expect("an ended key without its public copy");
    let before = snapshot(&store, &tenant).await;
    let refused = store.erase_ended_private_keys(&tenant, now()).await;
    assert!(matches!(refused, Err(StoreError::Conflict(_))));
    assert_eq!(snapshot(&store, &tenant).await, before);
    assert_eq!(events_of(&store, &tenant, "key.retire").await.len(), 0);
}

/// A successor that does not fit the rotation is refused before anything is written: another tenant, another
/// algorithm, an unsupported algorithm, a retired row, empty private bytes, no public copy, or a reused kid.
async fn rotation_refuses_an_invalid_successor(store: DynStore) {
    let (tenant, root, _) = administered_tenant(&store).await;
    let authority = admin_authority(&root);
    let before = snapshot(&store, &tenant).await;
    let invalid = [
        (
            "no public copy",
            SigningKeyRow {
                sealed_public_jwk: None,
                ..key(&tenant, "kid-a", ES256, now())
            },
        ),
        (
            "another tenant",
            SigningKeyRow {
                tenant_id: TenantId(Uuid::new_v4()),
                ..key(&tenant, "kid-b", ES256, now())
            },
        ),
        ("another algorithm", key(&tenant, "kid-c", RS256, now())),
        (
            "unsupported algorithm",
            key(&tenant, "kid-d", "EdDSA", now()),
        ),
        (
            "already retired",
            SigningKeyRow {
                retired_at: Some(now()),
                ..key(&tenant, "kid-e", ES256, now())
            },
        ),
        (
            "empty private bytes",
            SigningKeyRow {
                sealed_private_key: Vec::new(),
                ..key(&tenant, "kid-f", ES256, now())
            },
        ),
        ("a reused kid", key(&tenant, "kid-old", ES256, now())),
    ];
    for (label, successor) in invalid {
        let result = store
            .rotate_signing_key(
                &tenant,
                "kid-old",
                successor,
                RotationMode::Now(&authority),
                rotate_audit(Some(root.clone()), "kid-x", "kid-old", "manual"),
            )
            .await;
        assert!(
            matches!(result, Err(StoreError::Conflict(_))),
            "{label} is refused"
        );
        assert!(
            snapshot(&store, &tenant).await == before,
            "{label} changes nothing"
        );
    }
    assert_eq!(events_of(&store, &tenant, "key.rotate").await.len(), 0);
}

/// A human client's ID token algorithm is exactly `ES256` or `RS256`, checked under the write lock for create
/// and update. Any other value is refused and stores nothing.
async fn id_token_alg_is_exact_under_the_lock(store: DynStore) {
    let (tenant, root, _) = two_administrators(&store).await;
    let authority = admin_authority(&root);
    for alg in ["ES512", "rs256", ""] {
        let refused = store
            .create_client_audited_for_admin(
                &tenant,
                human_client("app-alg", alg),
                &authority,
                client_audit(&root, "client.create", "app-alg"),
            )
            .await;
        assert!(
            matches!(refused, Err(StoreError::Conflict(ref message)) if message == ID_TOKEN_ALG_UNSUPPORTED),
            "{alg:?} is not an ID token algorithm"
        );
    }
    store
        .create_client_audited_for_admin(
            &tenant,
            human_client("app-alg", ES256),
            &authority,
            client_audit(&root, "client.create", "app-alg"),
        )
        .await
        .expect("an ES256 human client is created");
    let rs = ClientPatch {
        id_token_signed_response_alg: Some(RS256.to_owned()),
        ..ClientPatch::default()
    };
    let updated = store
        .update_client_audited_for_admin(
            &tenant,
            "app-alg",
            rs,
            &authority,
            client_audit(&root, "client.update", "app-alg"),
        )
        .await
        .expect("a human client opts into RS256");
    assert_eq!(updated.id_token_signed_response_alg, RS256);
    let bad = ClientPatch {
        id_token_signed_response_alg: Some("ES512".to_owned()),
        ..ClientPatch::default()
    };
    let refused = store
        .update_client_audited_for_admin(
            &tenant,
            "app-alg",
            bad,
            &authority,
            client_audit(&root, "client.update", "app-alg"),
        )
        .await;
    assert!(matches!(refused, Err(StoreError::Conflict(_))));
    let stored = store
        .get_client(&tenant, "app-alg")
        .await
        .expect("read client")
        .expect("the client exists");
    assert_eq!(
        stored.id_token_signed_response_alg, RS256,
        "the stored value is unchanged"
    );
}

fn human_client(id: &str, alg: &str) -> ClientRow {
    ClientRow {
        id: id.to_owned(),
        name: "App".to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: json!(["https://app.example.test/callback"]).to_string(),
        grant_types_json: json!(["authorization_code", "refresh_token"]).to_string(),
        scopes_json: json!(["openid"]).to_string(),
        post_logout_redirect_uris_json: "[]".to_owned(),
        skip_consent: true,
        target_client_id: None,
        id_token_signed_response_alg: alg.to_owned(),
    }
}

fn client_audit(actor: &UserId, action: &str, client_id: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: action.to_owned(),
        detail: json!({ "client_id": client_id }),
    }
}

/// Expands each shared case into a `#[tokio::test]` in the calling module, against the backend's fresh store.
/// A case is skipped, with a notice, when the constructor returns `None`.
macro_rules! signing_key_cases {
    ($fresh:ident; $($case:ident),+ $(,)?) => {
        $(
            #[tokio::test]
            async fn $case() {
                let Some(store) = $fresh().await else { return };
                super::$case(store).await;
            }
        )+
    };
}

mod sqlite_cases {
    use super::*;

    signing_key_cases!(sqlite_store;
        rotation_closes_the_old_key_and_opens_one,
        rotation_refuses_a_key_that_is_not_current,
        concurrent_rotations_have_one_winner,
        rotation_rechecks_the_administrator,
        manual_rotation_over_a_pending_key,
        manual_rotation_erases_in_its_transaction,
        manual_rotation_refuses_a_signer_without_a_public_copy,
        public_copy_is_sealed_once,
        activation_is_never_before_the_commit_clock,
        scheduled_successor_is_pre_published_from_the_lock,
        scheduled_end_erases_once,
        erase_refuses_a_key_without_a_public_copy,
        rotation_refuses_an_invalid_successor,
        id_token_alg_is_exact_under_the_lock,
        a_lagging_clock_signs_with_the_successor_of_an_erased_bootstrap,
    );
}

mod postgres_cases {
    use super::*;

    signing_key_cases!(postgres_store;
        rotation_closes_the_old_key_and_opens_one,
        rotation_refuses_a_key_that_is_not_current,
        concurrent_rotations_have_one_winner,
        rotation_rechecks_the_administrator,
        manual_rotation_over_a_pending_key,
        manual_rotation_erases_in_its_transaction,
        manual_rotation_refuses_a_signer_without_a_public_copy,
        public_copy_is_sealed_once,
        activation_is_never_before_the_commit_clock,
        scheduled_successor_is_pre_published_from_the_lock,
        scheduled_end_erases_once,
        erase_refuses_a_key_without_a_public_copy,
        rotation_refuses_an_invalid_successor,
        id_token_alg_is_exact_under_the_lock,
        a_lagging_clock_signs_with_the_successor_of_an_erased_bootstrap,
    );
}

const SQLITE_ROTATE_FAULT: &str = "CREATE TRIGGER fail_injected_key_event BEFORE INSERT ON audit_events \
     WHEN NEW.action = 'key.rotate' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END";
const SQLITE_RETIRE_FAULT: &str = "CREATE TRIGGER fail_injected_key_event BEFORE INSERT ON audit_events \
     WHEN NEW.action = 'key.retire' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END";
const SQLITE_FAULT_DROP: &str = "DROP TRIGGER fail_injected_key_event";
const POSTGRES_FAULT_FUNCTION: &str = "CREATE OR REPLACE FUNCTION fail_injected_key_event() \
     RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected audit failure'; END $$";
const POSTGRES_ROTATE_FAULT: &str = "CREATE TRIGGER fail_injected_key_event BEFORE INSERT ON audit_events \
     FOR EACH ROW WHEN (NEW.action = 'key.rotate') EXECUTE FUNCTION fail_injected_key_event()";
const POSTGRES_RETIRE_FAULT: &str = "CREATE TRIGGER fail_injected_key_event BEFORE INSERT ON audit_events \
     FOR EACH ROW WHEN (NEW.action = 'key.retire') EXECUTE FUNCTION fail_injected_key_event()";
const POSTGRES_FAULT_DROP: &str = "DROP TRIGGER fail_injected_key_event ON audit_events";

/// A rotation that hits an audit fault is a database error, and leaves every row and event as it was.
async fn rotation_under_fault_changes_nothing(store: &DynStore, tenant: &TenantId, root: &UserId) {
    let before = snapshot(store, tenant).await;
    let result = manual_attempt(
        store,
        tenant,
        "kid-old",
        "kid-fault",
        &admin_authority(root),
    )
    .await;
    assert!(
        matches!(result, Err(StoreError::Db(_))),
        "the injected audit fault is a database error"
    );
    assert!(
        snapshot(store, tenant).await == before,
        "the old key stays open and its bytes stay, with the failed rotation rolled back"
    );
    assert_eq!(events_of(store, tenant, "key.rotate").await.len(), 0);
    assert_eq!(events_of(store, tenant, "key.retire").await.len(), 0);
}

/// Once the fault clears, the same rotation succeeds with its events.
async fn rotation_after_the_fault(store: &DynStore, tenant: &TenantId, root: &UserId) {
    let (fresh, _) = rotated(
        manual_attempt(
            store,
            tenant,
            "kid-old",
            "kid-fault",
            &admin_authority(root),
        )
        .await
        .expect("the rotation succeeds after the fault clears"),
    );
    assert_eq!(open_kids(store, tenant, ES256).await, ["kid-fault"]);
    assert!(fresh.retired_at.is_none());
}

#[tokio::test]
async fn sqlite_rotation_audit_faults_are_atomic() {
    let concrete = super::sqlite::SqliteStore::in_memory()
        .await
        .expect("open in-memory SQLite");
    let pool = concrete.pool_for_tests().clone();
    let store: DynStore = Arc::new(concrete);
    let (tenant, root, _) = administered_tenant(&store).await;
    for fault in [SQLITE_ROTATE_FAULT, SQLITE_RETIRE_FAULT] {
        sqlx::query(fault)
            .execute(&pool)
            .await
            .expect("install the fault");
        rotation_under_fault_changes_nothing(&store, &tenant, &root).await;
        sqlx::query(SQLITE_FAULT_DROP)
            .execute(&pool)
            .await
            .expect("remove the fault");
    }
    rotation_after_the_fault(&store, &tenant, &root).await;
}

#[tokio::test]
async fn postgres_rotation_audit_faults_are_atomic() {
    let app = format!("hatid-key-fault-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
        return;
    };
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("connection for the faults");
    sqlx::query(POSTGRES_FAULT_FUNCTION)
        .execute(&mut conn)
        .await
        .expect("install the fault function");
    let (tenant, root, _) = administered_tenant(&store).await;
    for fault in [POSTGRES_ROTATE_FAULT, POSTGRES_RETIRE_FAULT] {
        sqlx::query(fault)
            .execute(&mut conn)
            .await
            .expect("install the fault");
        rotation_under_fault_changes_nothing(&store, &tenant, &root).await;
        sqlx::query(POSTGRES_FAULT_DROP)
            .execute(&mut conn)
            .await
            .expect("remove the fault");
    }
    rotation_after_the_fault(&store, &tenant, &root).await;
}

/// Ends the signer on a schedule, so its private bytes are due for erasure.
async fn schedule_end_of_signer(store: &DynStore, tenant: &TenantId) -> OffsetDateTime {
    let (next, _) = rotated(
        store
            .rotate_signing_key(
                tenant,
                "kid-old",
                key(tenant, "kid-next", ES256, now()),
                RotationMode::Scheduled,
                rotate_audit(None, "kid-next", "kid-old", "scheduled"),
            )
            .await
            .expect("scheduled rotation"),
    );
    next.activate_at
}

/// An erasure that hits an audit fault erases nothing, and the same erasure succeeds after the fault clears.
async fn erasure_under_fault_erases_nothing(
    store: &DynStore,
    tenant: &TenantId,
    ended_by: OffsetDateTime,
) {
    let before = snapshot(store, tenant).await;
    let failed = store.erase_ended_private_keys(tenant, ended_by).await;
    assert!(matches!(failed, Err(StoreError::Db(_))));
    assert!(
        snapshot(store, tenant).await == before,
        "a failed erasure leaves every key's bytes"
    );
}

#[tokio::test]
async fn sqlite_erase_audit_fault_erases_nothing() {
    let concrete = super::sqlite::SqliteStore::in_memory()
        .await
        .expect("open in-memory SQLite");
    let pool = concrete.pool_for_tests().clone();
    let store: DynStore = Arc::new(concrete);
    let (tenant, _, _) = administered_tenant(&store).await;
    let ended_by = schedule_end_of_signer(&store, &tenant).await;
    sqlx::query(SQLITE_RETIRE_FAULT)
        .execute(&pool)
        .await
        .expect("install the fault");
    erasure_under_fault_erases_nothing(&store, &tenant, ended_by).await;
    sqlx::query(SQLITE_FAULT_DROP)
        .execute(&pool)
        .await
        .expect("remove the fault");
    let erased = store
        .erase_ended_private_keys(&tenant, ended_by)
        .await
        .expect("erasure after the fault clears");
    assert_eq!(erased, ["kid-old"]);
}

#[tokio::test]
async fn postgres_erase_audit_fault_erases_nothing() {
    let app = format!("hatid-key-erase-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
        return;
    };
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("connection for the fault");
    sqlx::query(POSTGRES_FAULT_FUNCTION)
        .execute(&mut conn)
        .await
        .expect("install the fault function");
    let (tenant, _, _) = administered_tenant(&store).await;
    let ended_by = schedule_end_of_signer(&store, &tenant).await;
    sqlx::query(POSTGRES_RETIRE_FAULT)
        .execute(&mut conn)
        .await
        .expect("install the fault");
    erasure_under_fault_erases_nothing(&store, &tenant, ended_by).await;
    sqlx::query(POSTGRES_FAULT_DROP)
        .execute(&mut conn)
        .await
        .expect("remove the fault");
    let erased = store
        .erase_ended_private_keys(&tenant, ended_by)
        .await
        .expect("erasure after the fault clears");
    assert_eq!(erased, ["kid-old"]);
}

/// Connects a rival and an observer to the test schema, so a test can hold the tenant's signing key lock.
async fn rival_and_observer(options: &PgConnectOptions) -> (PgConnection, PgConnection) {
    let rival = PgConnection::connect_with(options)
        .await
        .expect("rival connection");
    let observer = PgConnection::connect_with(options)
        .await
        .expect("observer connection");
    (rival, observer)
}

/// A scheduled rotation that waits for a rival holding the tenant's signing key lock sees the rival's
/// retirement once the rival commits, and is refused as not current.
#[tokio::test]
async fn postgres_rotation_waits_for_the_key_lock() {
    let app = format!("hatid-key-wait-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
        return;
    };
    let (tenant, _, _) = administered_tenant(&store).await;
    let (mut rival, mut observer) = rival_and_observer(&options).await;
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(tenant.0.to_string())
        .execute(&mut *rival_tx)
        .await
        .expect("rival takes the signing key lock");
    sqlx::query(
        "UPDATE signing_keys SET retired_at = now() WHERE tenant_id = $1 AND kid = 'kid-old'",
    )
    .bind(tenant.0)
    .execute(&mut *rival_tx)
    .await
    .expect("rival retires the signer");

    let racer = {
        let store = store.clone();
        let tenant = tenant.clone();
        let successor = key(&tenant, "kid-racer", ES256, now() + Duration::hours(25));
        tokio::spawn(async move {
            store
                .rotate_signing_key(
                    &tenant,
                    "kid-old",
                    successor,
                    RotationMode::Scheduled,
                    rotate_audit(None, "kid-racer", "kid-old", "scheduled"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("commit the rival");

    let outcome = racer
        .await
        .expect("racer task")
        .expect("the racer is not a database error");
    assert!(
        matches!(outcome, KeyRotation::NotCurrent),
        "the racer sees the rival's retirement after the lock"
    );
    assert_eq!(events_of(&store, &tenant, "key.rotate").await.len(), 0);
}

/// An administrator's session that is revoked while a manual rotation waits on the signing key lock is refused
/// once the lock is taken. The rotation changes nothing.
#[tokio::test]
async fn postgres_rotation_rechecks_the_admin_after_the_key_lock() {
    let app = format!("hatid-key-admin-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
        return;
    };
    let (tenant, _, carol) = administered_tenant(&store).await;
    store
        .create_session(SessionRow {
            id_hash: hash_secret("cookie-carol-key"),
            tenant_id: tenant.clone(),
            user_id: carol.clone(),
            created_at: now(),
            expires_at: now() + Duration::hours(1),
        })
        .await
        .expect("carol's session");
    let (mut rival, mut observer) = rival_and_observer(&options).await;
    let session: Uuid =
        sqlx::query_scalar("SELECT public_id FROM sessions WHERE tenant_id = $1 AND user_id = $2")
            .bind(tenant.0)
            .bind(carol.0)
            .fetch_one(&mut observer)
            .await
            .expect("carol's session public ID");

    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(tenant.0.to_string())
        .execute(&mut *rival_tx)
        .await
        .expect("rival takes the signing key lock");
    let racer = {
        let store = store.clone();
        let tenant = tenant.clone();
        let authority = AdminAuthority {
            admin: carol.clone(),
            access_generation: 0,
            session: Some(session),
            access: None,
        };
        tokio::spawn(async move {
            manual_attempt(&store, &tenant, "kid-old", "kid-after-revoke", &authority).await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE tenant_id = $1 AND public_id = $2")
        .bind(tenant.0)
        .bind(session)
        .execute(&mut *rival_tx)
        .await
        .expect("rival revokes carol's session");
    rival_tx.commit().await.expect("commit the rival");

    let refused = racer.await.expect("racer task");
    assert!(
        matches!(refused, Err(StoreError::Forbidden)),
        "a session revoked while the rotation waited is refused"
    );
    assert_eq!(open_kids(&store, &tenant, ES256).await, ["kid-old"]);
    assert_eq!(events_of(&store, &tenant, "key.rotate").await.len(), 0);
}

/// `signing_row` for `alg` at `at`, as a kid.
fn kid_at(rows: &[SigningKeyRow], alg: &str, at: OffsetDateTime) -> Option<String> {
    signing_row(rows, alg, at).map(|row| row.kid.clone())
}

fn window_base() -> OffsetDateTime {
    datetime!(2026-12-22 12:00:00 UTC)
}

/// A row for pure selection tests. `signing` says whether it still holds private bytes.
fn window_row(
    kid: &str,
    alg: &str,
    activate_at: OffsetDateTime,
    retired_at: Option<OffsetDateTime>,
    signing: bool,
) -> SigningKeyRow {
    SigningKeyRow {
        kid: kid.to_owned(),
        tenant_id: TenantId(Uuid::nil()),
        alg: alg.to_owned(),
        sealed_private_key: if signing { vec![7; 4] } else { Vec::new() },
        public_jwk_json: "{}".to_owned(),
        created_at: activate_at,
        activate_at,
        retired_at,
        sealed_public_jwk: Some(vec![9; 4]),
    }
}

/// Every boundary is exact: a key signs from its activation, up to but not including its end, and the successor
/// takes over at the predecessor's end.
#[test]
fn signing_row_windows_are_exact() {
    let start = window_base();
    let end = start + Duration::hours(1);
    let rows = [
        window_row("kid-s", ES256, start, Some(end), true),
        window_row("kid-n", ES256, end, None, true),
    ];
    let one_ns = Duration::nanoseconds(1);
    assert_eq!(
        kid_at(&rows, ES256, start - one_ns),
        None,
        "before the first window"
    );
    assert_eq!(kid_at(&rows, ES256, start), Some("kid-s".to_owned()));
    assert_eq!(kid_at(&rows, ES256, end - one_ns), Some("kid-s".to_owned()));
    assert_eq!(kid_at(&rows, ES256, end), Some("kid-n".to_owned()));
    assert_eq!(
        kid_at(&rows, ES256, end + Duration::days(9)),
        Some("kid-n".to_owned())
    );
    let ended = [window_row("kid-s", ES256, start, Some(end), true)];
    assert_eq!(
        kid_at(&ended, ES256, end),
        None,
        "an ended key with no successor signs nothing"
    );
}

/// A cancelled pending key, whose end is no later than its activation, never signs.
#[test]
fn signing_row_never_selects_a_cancelled_pending_key() {
    let start = window_base();
    let rows = [
        window_row("kid-s", ES256, start, None, true),
        window_row(
            "kid-c",
            ES256,
            start + Duration::hours(2),
            Some(start + Duration::hours(1)),
            true,
        ),
    ];
    for hours in [0, 1, 2, 3] {
        assert_eq!(
            kid_at(&rows, ES256, start + Duration::hours(hours)),
            Some("kid-s".to_owned()),
            "the cancelled key never signs at hour {hours}"
        );
    }
}

/// A scheduled successor is pending until its predecessor's end, and while the predecessor still holds its
/// private bytes the predecessor keeps signing.
#[test]
fn signing_row_does_not_activate_a_scheduled_key_early() {
    let start = window_base();
    let end = start + Duration::hours(24);
    let rows = [
        window_row("kid-s", ES256, start, Some(end), true),
        window_row("kid-p", ES256, end, None, true),
    ];
    assert_eq!(
        kid_at(&rows, ES256, end - Duration::minutes(4)),
        Some("kid-s".to_owned()),
        "a lagging clock still signs with the predecessor"
    );
}

/// A manual rotation erases its predecessor, so a lagging clock signs with the open successor. Without erasure
/// the predecessor keeps signing.
#[test]
fn signing_row_falls_back_to_the_open_key_after_an_erasure() {
    let start = window_base();
    let end = start + Duration::hours(1);
    let lagging = end - Duration::minutes(4);
    let erased = [
        window_row("kid-s", ES256, start, Some(end), false),
        window_row("kid-n", ES256, end, None, true),
    ];
    assert_eq!(kid_at(&erased, ES256, lagging), Some("kid-n".to_owned()));
    let kept = [
        window_row("kid-s", ES256, start, Some(end), true),
        window_row("kid-n", ES256, end, None, true),
    ];
    assert_eq!(kid_at(&kept, ES256, lagging), Some("kid-s".to_owned()));
}

/// Each algorithm selects its own key, and an algorithm with no key selects none.
#[test]
fn signing_row_filters_by_algorithm() {
    let start = window_base();
    let rows = [
        window_row("kid-es", ES256, start, None, true),
        window_row("kid-rs", RS256, start + Duration::hours(1), None, true),
    ];
    let later = start + Duration::hours(2);
    assert_eq!(kid_at(&rows, ES256, later), Some("kid-es".to_owned()));
    assert_eq!(kid_at(&rows, RS256, later), Some("kid-rs".to_owned()));
    assert_eq!(kid_at(&rows, "EdDSA", later), None);
}

/// A lone bootstrap key of `alg` that activates at `start` and was created then.
fn bootstrap_row(kid: &str, alg: &str, start: OffsetDateTime) -> SigningKeyRow {
    window_row(kid, alg, start, None, true)
}

/// A replica whose clock lags a lone bootstrap key's activation by at most five minutes, inclusive, signs
/// with it at once. One nanosecond more is refused, and the key's own activation is exact.
#[test]
fn first_start_signer_accepts_a_lag_up_to_five_minutes_inclusive() {
    let start = window_base();
    let rows = [bootstrap_row("kid-boot", ES256, start)];
    let one_ns = Duration::nanoseconds(1);
    let five = Duration::minutes(5);
    assert_eq!(
        kid_at(&rows, ES256, start - five),
        Some("kid-boot".to_owned()),
        "a lag of exactly five minutes signs"
    );
    assert_eq!(
        kid_at(&rows, ES256, start - five - one_ns),
        None,
        "a lag of five minutes and one nanosecond does not sign"
    );
    assert_eq!(
        kid_at(&rows, ES256, start - one_ns),
        Some("kid-boot".to_owned())
    );
    assert_eq!(kid_at(&rows, ES256, start), Some("kid-boot".to_owned()));
}

/// The first-start rule covers only a bootstrap key: unretired, created at its activation, holding private bytes,
/// and the only row of its algorithm.
#[test]
fn first_start_rule_needs_a_bootstrap_key_alone() {
    let start = window_base();
    let lag = start - Duration::minutes(4);
    let mut created_later = bootstrap_row("kid-late", ES256, start);
    created_later.created_at = start - Duration::hours(1);
    assert_eq!(
        kid_at(&[created_later], ES256, lag),
        None,
        "created before its activation is not a bootstrap key"
    );
    let erased = [window_row("kid-erased", ES256, start, None, false)];
    assert_eq!(
        kid_at(&erased, ES256, lag),
        None,
        "a bootstrap key without private bytes never signs early"
    );
    let crowded = [
        bootstrap_row("kid-boot", ES256, start),
        window_row(
            "kid-other",
            ES256,
            start + Duration::minutes(10),
            Some(start + Duration::minutes(5)),
            true,
        ),
    ];
    assert_eq!(
        kid_at(&crowded, ES256, lag),
        None,
        "the rule needs the only row of its algorithm"
    );
}

/// A scheduled successor never signs early while an earlier signer exists: the signer keeps the window, and the
/// pending key waits for it to end.
#[test]
fn a_scheduled_successor_never_signs_early_beside_an_earlier_signer() {
    let start = window_base();
    let rows = [
        window_row(
            "kid-signer",
            ES256,
            start - Duration::hours(2),
            Some(start),
            true,
        ),
        window_row("kid-pending", ES256, start, None, true),
    ];
    assert_eq!(
        kid_at(&rows, ES256, start - Duration::minutes(4)),
        Some("kid-signer".to_owned()),
        "the earlier signer keeps signing; the successor is not used early"
    );
}

/// A manual rotation erases a bootstrap key that activates four minutes ahead of a lagging clock, and opens its
/// successor at the same instant. The lagging clock signs with that committed successor.
#[test]
fn an_erased_bootstrap_key_hands_a_lagging_clock_to_its_successor() {
    let lagging = window_base();
    let first_at = lagging + Duration::minutes(4);
    let next_at = first_at + Duration::microseconds(1);
    let rows = [
        window_row("kid-first", ES256, first_at, Some(next_at), false),
        window_row("kid-next", ES256, next_at, None, true),
    ];
    assert_eq!(
        kid_at(&rows, ES256, lagging),
        Some("kid-next".to_owned()),
        "the committed successor signs for a clock that lags the erased bootstrap key"
    );
}

/// Several immediate manual rotations chain: each erased key ends where the next one starts, and the last open
/// key signs for a lagging clock.
#[test]
fn an_erased_chain_of_manual_rotations_hands_over_to_the_last_key() {
    let lagging = window_base();
    let first_at = lagging + Duration::minutes(4);
    let second_at = first_at + Duration::microseconds(1);
    let third_at = second_at + Duration::microseconds(1);
    let rows = [
        window_row("kid-first", ES256, first_at, Some(second_at), false),
        window_row("kid-second", ES256, second_at, Some(third_at), false),
        window_row("kid-third", ES256, third_at, None, true),
    ];
    assert_eq!(
        kid_at(&rows, ES256, lagging),
        Some("kid-third".to_owned()),
        "the last key of an erased chain signs for a lagging clock"
    );
}

/// A pending key that a later manual rotation cancelled never joins the handover chain, so the open successor
/// still signs for a lagging clock.
#[test]
fn a_cancelled_pending_key_does_not_break_the_handover() {
    let lagging = window_base();
    let first_at = lagging + Duration::minutes(4);
    let next_at = first_at + Duration::microseconds(1);
    let rows = [
        window_row("kid-first", ES256, first_at, Some(next_at), false),
        window_row("kid-next", ES256, next_at, None, true),
        window_row(
            "kid-cancelled",
            ES256,
            next_at + Duration::hours(24),
            Some(next_at),
            false,
        ),
    ];
    assert_eq!(
        kid_at(&rows, ES256, lagging),
        Some("kid-next".to_owned()),
        "the cancelled pending key is ignored and the open successor signs"
    );
}

/// The handover needs the predecessor to be erased, and the successor to be within the five-minute skew of the
/// lagging clock. Without either, nothing signs early.
#[test]
fn the_handover_needs_an_erased_predecessor_and_a_skewed_successor() {
    let lagging = window_base();
    let first_at = lagging + Duration::minutes(4);
    let next_at = first_at + Duration::microseconds(1);
    let kept = [
        window_row("kid-first", ES256, first_at, Some(next_at), true),
        window_row("kid-next", ES256, next_at, None, true),
    ];
    assert_eq!(
        kid_at(&kept, ES256, lagging),
        None,
        "a predecessor that still holds private bytes does not hand over early"
    );
    let far = lagging + Duration::minutes(5) + Duration::nanoseconds(1);
    let distant = [
        window_row(
            "kid-first",
            ES256,
            lagging + Duration::minutes(1),
            Some(far),
            false,
        ),
        window_row("kid-next", ES256, far, None, true),
    ];
    assert_eq!(
        kid_at(&distant, ES256, lagging),
        None,
        "a successor more than five minutes ahead of the lagging clock does not sign"
    );
}

/// After a manual rotation erases a bootstrap key that activates four minutes ahead of a lagging clock, that
/// clock signs with the committed successor, on both backends. Five minutes and one nanosecond of lag does not.
async fn a_lagging_clock_signs_with_the_successor_of_an_erased_bootstrap(store: DynStore) {
    let (tenant, root, _) = two_administrators(&store).await;
    store
        .add_signing_key(key(&tenant, "kid-boot", ES256, now()))
        .await
        .expect("the bootstrap key");
    let (successor, _) = rotated(
        manual_attempt(
            &store,
            &tenant,
            "kid-boot",
            "kid-next",
            &admin_authority(&root),
        )
        .await
        .expect("the bootstrap key rotates"),
    );
    assert_eq!(successor.kid, "kid-next");
    let rows = snapshot(&store, &tenant).await;
    let boot = row_of(&rows, "kid-boot");
    assert!(
        boot.sealed_private_key.is_empty(),
        "the bootstrap key's private bytes are erased"
    );
    let lagging = boot.activate_at - Duration::minutes(4);
    assert_eq!(
        kid_at(&rows, ES256, lagging),
        Some("kid-next".to_owned()),
        "a lagging clock signs with the committed successor"
    );
    let too_far = boot.activate_at - Duration::minutes(5) - Duration::nanoseconds(1);
    assert_eq!(
        kid_at(&rows, ES256, too_far),
        None,
        "a lag beyond the five-minute skew signs with nothing"
    );
}

/// A token issued while another replica's rotation is still uncommitted must see the rotation. The signing
/// read waits for the tenant's signing key lock, so it names the successor the rotation committed, and the
/// signer it replaces is not chosen. Under the lock the rows the read judges are the rows it returns.
#[tokio::test]
async fn postgres_signing_read_waits_for_a_held_rotation() {
    let app = format!("hatid-sign-wait-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
        return;
    };
    let dir = tempfile::tempdir().expect("temp dir");
    let master = master_key(dir.path());
    let tenant = new_tenant(&store, "default").await.id;
    let signer = real_key(
        &master,
        &tenant,
        SigningAlg::Es256,
        now() - Duration::hours(1),
    );
    store
        .add_signing_key(signer.clone())
        .await
        .expect("the signer");

    let (mut rival, mut observer) = rival_and_observer(&options).await;
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(tenant.0.to_string())
        .execute(&mut *rival_tx)
        .await
        .expect("rival takes the signing key lock");
    let changed_at = now();
    sqlx::query("UPDATE signing_keys SET retired_at = $1 WHERE tenant_id = $2 AND kid = $3")
        .bind(changed_at)
        .bind(tenant.0)
        .bind(&signer.kid)
        .execute(&mut *rival_tx)
        .await
        .expect("rival retires the signer");
    let successor = real_key(&master, &tenant, SigningAlg::Es256, changed_at);
    sqlx::query(
        "INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
         created_at, retired_at, activate_at, sealed_public_jwk) VALUES ($1, $2, $3, $4, $5, $6, NULL, $7, $8)",
    )
    .bind(&successor.kid)
    .bind(tenant.0)
    .bind(&successor.alg)
    .bind(&successor.sealed_private_key)
    .bind(&successor.public_jwk_json)
    .bind(successor.created_at)
    .bind(successor.activate_at)
    .bind(&successor.sealed_public_jwk)
    .execute(&mut *rival_tx)
    .await
    .expect("rival stores the successor");

    let reader = {
        let service = KeyService::new(store.clone(), master.clone(), tenant.clone());
        tokio::spawn(async move { service.for_signing().await })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("commit the rotation");

    let ring = reader
        .await
        .expect("reader task")
        .expect("a snapshot once the rotation has committed");
    assert!(
        ring.signing_kid(SigningAlg::Es256) == Some(successor.kid.as_str()),
        "the issuing snapshot names the successor the committed rotation stored"
    );
}

/// Bounded poll slices before the commit, and the bound after it. Neither is a sleep.
const PRECOMMIT_SLICE: StdDuration = StdDuration::from_millis(50);
const PRECOMMIT_SLICES: usize = 4;
const POSTCOMMIT_LIMIT: StdDuration = StdDuration::from_secs(10);

/// The SQLite form of the held-rotation read. A rotation holds the write lock, and the issuing read does not
/// return before it commits. After the commit it names the successor.
#[tokio::test]
async fn sqlite_signing_read_waits_for_a_held_rotation() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store = connect(&url).await.expect("open store");
    let master = master_key(dir.path());
    let tenant = new_tenant(&store, "default").await.id;
    let signer = real_key(
        &master,
        &tenant,
        SigningAlg::Es256,
        now() - Duration::hours(1),
    );
    store
        .add_signing_key(signer.clone())
        .await
        .expect("the signer");

    let mut rival = SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    let changed_at = now();
    sqlx::query("UPDATE signing_keys SET retired_at = ?1 WHERE tenant_id = ?2 AND kid = ?3")
        .bind(encode_ts(changed_at))
        .bind(tenant.0.to_string())
        .bind(&signer.kid)
        .execute(&mut rival)
        .await
        .expect("rival retires the signer");
    let successor = real_key(&master, &tenant, SigningAlg::Es256, changed_at);
    sqlx::query(
        "INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
         created_at, retired_at, activate_at, sealed_public_jwk) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8)",
    )
    .bind(&successor.kid)
    .bind(tenant.0.to_string())
    .bind(&successor.alg)
    .bind(&successor.sealed_private_key)
    .bind(&successor.public_jwk_json)
    .bind(encode_ts(successor.created_at))
    .bind(encode_ts(successor.activate_at))
    .bind(&successor.sealed_public_jwk)
    .execute(&mut rival)
    .await
    .expect("rival stores the successor");

    // The read is polled in place, never spawned. Each slice is bounded, and before the commit no slice may see it
    // ready. That shows only that the read has not completed yet, not how SQLite queues it.
    let service = KeyService::new(store.clone(), master.clone(), tenant.clone());
    let mut reader = std::pin::pin!(service.for_signing());
    for _ in 0..PRECOMMIT_SLICES {
        assert!(
            tokio::time::timeout(PRECOMMIT_SLICE, reader.as_mut())
                .await
                .is_err(),
            "the issuing read is not ready before the rotation commits"
        );
    }
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("commit the rotation");

    let ring = tokio::time::timeout(POSTCOMMIT_LIMIT, reader.as_mut())
        .await
        .expect("the issuing read finishes once the rotation has committed")
        .expect("a snapshot once the rotation has committed");
    assert!(
        ring.signing_kid(SigningAlg::Es256) == Some(successor.kid.as_str()),
        "the issuing snapshot names the successor the committed rotation stored"
    );
}
