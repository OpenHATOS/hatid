//! Store invariants for password and TOTP credentials (plan P2, amendments 1 and 2).
//!
//! A password and its sealed TOTP key live in one row, so a pair is a single factor. Shared cases
//! run against SQLite and, when `HATID_TEST_POSTGRES_URL` is set, PostgreSQL. Fault-injection and
//! lock cases are written per backend. Every value here is synthetic: no password, code, or key
//! text appears in fixtures or in assertion messages.

use std::sync::Arc;

use hatid::{ADMINS_GROUP, TenantId, UserId};
use serde_json::json;
use sqlx::Connection;
use sqlx::postgres::PgConnection;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::contract_tests::{
    future, make_enrolled_admin, new_tenant, new_user_in, pg_lock_fixture_with, postgres_store,
    sqlite_store, wait_for_lock_waiters,
};
use super::{
    AccountChange, AdminAuthority, AuditEvent, AuditRow, CeremonyRow, DynStore,
    EnrollmentCompletion, EnrollmentIssue, FactorRemoval, Membership, NewCredential, NewEnrollment,
    NewPasswordTotp, PasskeyRow, PasswordSession, RateBucket, RateClock, RecentSession,
    ResetCompletion, ResetIssue, SecretHash, SessionRow, UserDelete, UserState, VerifiedPassword,
    now,
};

const ENROLL_KIND: &str = "enroll-password";
const RESET_KIND: &str = "reset-password";
const ACCOUNT_KIND: &str = "account-password";

/// `1_800_000_000` seconds since the epoch, on a 30-second step boundary.
const STEP: i64 = 60_000_000;
/// The step recorded for an earlier, already-spent setup.
const EARLIER_STEP: i64 = STEP - 10;

fn new_id() -> String {
    Uuid::new_v4().to_string()
}

/// A clock that always reads `at`. It drives both step checks and rate windows.
fn fixed_clock(at: OffsetDateTime) -> RateClock {
    Arc::new(move || at)
}

fn step_clock() -> RateClock {
    fixed_clock(
        OffsetDateTime::from_unix_timestamp(STEP * 30).expect("fixed step time is in range"),
    )
}

fn synthetic_hash() -> String {
    format!("synthetic-phc-{}", Uuid::new_v4().simple())
}

fn synthetic_sealed_key() -> Vec<u8> {
    Uuid::new_v4().as_bytes().to_vec()
}

fn pair(id: Uuid, user: &UserId, kind: &'static str, step: i64) -> NewPasswordTotp {
    NewPasswordTotp {
        id,
        user_id: user.clone(),
        ceremony_kind: kind,
        password_hash: synthetic_hash(),
        sealed_totp_key: synthetic_sealed_key(),
        used_step: step,
        created_at: now(),
    }
}

fn passkey(user: &UserId) -> PasskeyRow {
    PasskeyRow {
        id: Uuid::new_v4(),
        user_id: user.clone(),
        credential_id: new_id(),
        passkey_json: "{}".to_owned(),
        name: "synthetic passkey".to_owned(),
        created_at: now(),
        last_used_at: None,
    }
}

fn session_row(tenant: &TenantId, user: &UserId, raw: &str, lifetime: Duration) -> SessionRow {
    SessionRow {
        id_hash: SecretHash::of(raw),
        tenant_id: tenant.clone(),
        user_id: user.clone(),
        created_at: now(),
        expires_at: now() + lifetime,
    }
}

fn signin_audit(user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(user.clone()),
        action: "user.signin".to_owned(),
        detail: json!({ "method": "password_totp" }),
    }
}

fn enroll_complete_audit(user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(user.clone()),
        action: "user.enrollment.complete".to_owned(),
        detail: json!({ "user_id": user.0.to_string(), "method": "password_totp" }),
    }
}

fn enroll_issue_audit(actor: &UserId, user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: "user.enrollment.reissue".to_owned(),
        detail: json!({ "user_id": user.0.to_string() }),
    }
}

fn reset_complete_audit(user: &UserId, method: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(user.clone()),
        action: "user.reset.complete".to_owned(),
        detail: json!({ "user_id": user.0.to_string(), "method": method }),
    }
}

fn reset_issue_audit(actor: &UserId, user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: "user.reset.issue".to_owned(),
        detail: json!({ "user_id": user.0.to_string() }),
    }
}

fn disable_audit(admin: &UserId, user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(admin.clone()),
        action: "user.disable".to_owned(),
        detail: json!({ "user_id": user.0.to_string() }),
    }
}

fn delete_audit(admin: &UserId, user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(admin.clone()),
        action: "user.delete".to_owned(),
        detail: json!({ "user_id": user.0.to_string() }),
    }
}

fn membership_remove_audit(admin: &UserId, user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(admin.clone()),
        action: "group.member.remove".to_owned(),
        detail: json!({ "user_id": user.0.to_string() }),
    }
}

/// The administrator authority for `user`, at the generation the store currently holds.
async fn admin_of(store: &DynStore, tenant: &TenantId, user: &UserId) -> AdminAuthority {
    let row = store
        .get_user(tenant, user)
        .await
        .expect("read administrator")
        .expect("the administrator exists");
    AdminAuthority {
        admin: user.clone(),
        access_generation: row.access_generation,
        session: None,
        access: None,
    }
}

/// Root is a passkey administrator. Carol is an administrator whose only factor is a password pair.
async fn pair_admin_tenant(store: &DynStore) -> (TenantId, UserId, UserId) {
    let tenant = new_tenant(store, &format!("t-{}", Uuid::new_v4().simple())).await;
    let root = new_user_in(store, &tenant.id, "root").await;
    make_enrolled_admin(store, &tenant.id, &root.id, "cred-root").await;
    let carol = new_user_in(store, &tenant.id, "carol").await;
    enroll_pair(store, &tenant.id, &carol.id, EARLIER_STEP).await;
    let admins = store
        .ensure_group(&tenant.id, ADMINS_GROUP)
        .await
        .expect("ensure admins");
    store
        .add_member(&admins, &carol.id)
        .await
        .expect("add pair administrator");
    (tenant.id, root.id, carol.id)
}

fn account_password_audit(user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(user.clone()),
        action: "user.password.set".to_owned(),
        detail: json!({ "user_id": user.0.to_string(), "replaced": false }),
    }
}

/// The audit event of a removal from an account page, as the handler builds it.
fn password_removal_audit(user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(user.clone()),
        action: "user.password.remove".to_owned(),
        detail: json!({ "user_id": user.0.to_string() }),
    }
}

async fn put_ceremony(
    store: &DynStore,
    tenant: &TenantId,
    kind: &str,
    user: Option<&UserId>,
    expires_at: OffsetDateTime,
) -> Uuid {
    let id = Uuid::new_v4();
    store
        .put_ceremony(CeremonyRow {
            id,
            tenant_id: tenant.clone(),
            kind: kind.to_owned(),
            state_json: "{}".to_owned(),
            user_id: user.cloned(),
            expires_at,
        })
        .await
        .expect("store ceremony");
    id
}

/// Issues an enrollment link, stores a live `enroll-password` ceremony, and completes enrollment
/// with a password pair. Returns the pair's ID, which is also the ceremony's ID.
async fn enroll_pair(store: &DynStore, tenant: &TenantId, user: &UserId, step: i64) -> Uuid {
    let raw = new_id();
    let link = SecretHash::of(&raw);
    let issued = store
        .issue_enrollment(
            tenant,
            user,
            NewEnrollment {
                token_hash: link.clone(),
                expires_at: future(),
            },
            enroll_issue_audit(user, user),
        )
        .await
        .expect("issue enrollment");
    assert_eq!(
        issued,
        EnrollmentIssue::Issued,
        "a user with no factor can enroll"
    );
    let ceremony = put_ceremony(store, tenant, ENROLL_KIND, Some(user), future()).await;
    let stored = store
        .complete_enrollment(
            tenant,
            &link,
            EnrollmentCompletion {
                credential: NewCredential::Password(pair(ceremony, user, ENROLL_KIND, step)),
                audit: enroll_complete_audit(user),
            },
        )
        .await
        .expect("complete enrollment");
    assert!(stored.is_some(), "the enrollment link stores the pair");
    ceremony
}

/// Enrolls a user with one passkey.
async fn enroll_passkey(store: &DynStore, tenant: &TenantId, user: &UserId) {
    let raw = new_id();
    let link = SecretHash::of(&raw);
    store
        .issue_enrollment(
            tenant,
            user,
            NewEnrollment {
                token_hash: link.clone(),
                expires_at: future(),
            },
            enroll_issue_audit(user, user),
        )
        .await
        .expect("issue enrollment");
    let stored = store
        .complete_enrollment(
            tenant,
            &link,
            EnrollmentCompletion {
                credential: NewCredential::Passkey(passkey(user)),
                audit: enroll_complete_audit(user),
            },
        )
        .await
        .expect("complete enrollment");
    assert!(stored.is_some(), "the enrollment link stores the passkey");
}

/// Stores a live session and returns the hash a recent-session check needs.
async fn recent_session_hash(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    lifetime: Duration,
) -> SecretHash {
    let raw = new_id();
    store
        .create_session(session_row(tenant, user, &raw, lifetime))
        .await
        .expect("store session");
    SecretHash::of(&raw)
}

async fn count_events(store: &DynStore, tenant: &TenantId, action: &str) -> usize {
    store
        .list_audit(tenant)
        .await
        .expect("list audit")
        .iter()
        .filter(|row: &&AuditRow| row.action == action)
        .count()
}

/// Runs `n` sign-ins on one step at once. Every outcome is returned, in no particular order.
async fn race_sign_in(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    pair_id: Uuid,
    step: i64,
    clock: &RateClock,
    n: usize,
) -> Vec<PasswordSession> {
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..n {
        let store = store.clone();
        let tenant = tenant.clone();
        let user = user.clone();
        let clock = clock.clone();
        set.spawn(async move {
            let session = session_row(&tenant, &user, &new_id(), Duration::hours(1));
            store
                .create_session_with_password(
                    session,
                    &VerifiedPassword { id: pair_id, step },
                    signin_audit(&user),
                    &clock,
                )
                .await
                .expect("sign-in is decided, not failed")
        });
    }
    let mut outcomes = Vec::with_capacity(n);
    while let Some(joined) = set.join_next().await {
        outcomes.push(joined.expect("sign-in task finished"));
    }
    outcomes
}

// ---------------------------------------------------------------------------------------------
// Shared cases: run against each backend by the macro below.
// ---------------------------------------------------------------------------------------------

/// A user who has only a pair is still enrolled: enrollment is refused, a reset link is issued,
/// and the pair is one usable factor.
async fn a_pair_counts_as_a_factor_everywhere(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;

    let again = store
        .issue_enrollment(
            &tenant.id,
            &alice.id,
            NewEnrollment {
                token_hash: SecretHash::of(&new_id()),
                expires_at: future(),
            },
            enroll_issue_audit(&alice.id, &alice.id),
        )
        .await
        .expect("issue enrollment");
    assert_eq!(
        again,
        EnrollmentIssue::AlreadyEnrolled,
        "a pair is an enrolled factor"
    );

    let reset = store
        .issue_reset(
            &tenant.id,
            &alice.id,
            NewEnrollment {
                token_hash: SecretHash::of(&new_id()),
                expires_at: future(),
            },
            reset_issue_audit(&alice.id, &alice.id),
        )
        .await
        .expect("issue reset");
    assert_eq!(
        reset,
        ResetIssue::Issued,
        "a pair-only user can be recovered"
    );

    let stored = store
        .password_credential(&tenant.id, &alice.id)
        .await
        .expect("read pair");
    assert!(stored.is_some(), "the pair is stored for the user");
}

/// Eight racers finish one enrollment link: one stores the pair, seven get `None`, one event.
async fn enrollment_with_a_pair_spends_link_and_ceremony_once(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let raw = new_id();
    let link = SecretHash::of(&raw);
    store
        .issue_enrollment(
            &tenant.id,
            &alice.id,
            NewEnrollment {
                token_hash: link.clone(),
                expires_at: future(),
            },
            enroll_issue_audit(&alice.id, &alice.id),
        )
        .await
        .expect("issue enrollment");
    let ceremony = put_ceremony(&store, &tenant.id, ENROLL_KIND, Some(&alice.id), future()).await;

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let store = store.clone();
        let tenant = tenant.id.clone();
        let user = alice.id.clone();
        let link = link.clone();
        set.spawn(async move {
            store
                .complete_enrollment(
                    &tenant,
                    &link,
                    EnrollmentCompletion {
                        credential: NewCredential::Password(pair(
                            ceremony,
                            &user,
                            ENROLL_KIND,
                            EARLIER_STEP,
                        )),
                        audit: enroll_complete_audit(&user),
                    },
                )
                .await
                .expect("completion is decided, not failed")
                .is_some()
        });
    }
    let mut stored = 0;
    while let Some(joined) = set.join_next().await {
        if joined.expect("racer finished") {
            stored += 1;
        }
    }
    assert_eq!(stored, 1, "exactly one racer stores the pair");
    assert_eq!(
        count_events(&store, &tenant.id, "user.enrollment.complete").await,
        1,
        "exactly one enrollment event"
    );
}

/// The pair's ceremony is one-shot: a second completion of the same link stores nothing.
async fn reset_replaces_all_factors_with_either_kind(store: DynStore) {
    let combos: [(bool, bool); 4] = [(true, false), (false, true), (false, false), (true, true)];
    for (old_is_passkey, new_is_passkey) in combos {
        let tenant = new_tenant(&store, &format!("t-{}", Uuid::new_v4().simple())).await;
        let alice = new_user_in(&store, &tenant.id, "alice").await;
        if old_is_passkey {
            enroll_passkey(&store, &tenant.id, &alice.id).await;
        } else {
            enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;
        }

        let raw = new_id();
        let link = SecretHash::of(&raw);
        let issued = store
            .issue_reset(
                &tenant.id,
                &alice.id,
                NewEnrollment {
                    token_hash: link.clone(),
                    expires_at: future(),
                },
                reset_issue_audit(&alice.id, &alice.id),
            )
            .await
            .expect("issue reset");
        assert_eq!(issued, ResetIssue::Issued, "an enrolled user can be reset");

        let credential = if new_is_passkey {
            NewCredential::Passkey(passkey(&alice.id))
        } else {
            let ceremony =
                put_ceremony(&store, &tenant.id, RESET_KIND, Some(&alice.id), future()).await;
            NewCredential::Password(pair(ceremony, &alice.id, RESET_KIND, STEP))
        };
        let outcome = store
            .complete_reset(
                &tenant.id,
                &link,
                ResetCompletion {
                    credential,
                    audit: reset_complete_audit(&alice.id, "reset"),
                },
            )
            .await
            .expect("complete reset")
            .expect("a live reset link completes");
        assert_eq!(outcome.user.id, alice.id, "the reset recovers its own user");
        assert_eq!(
            outcome.superseded_password, !old_is_passkey,
            "a pair is superseded only when the old factor was a pair"
        );

        let passkeys = store
            .passkeys_for_user(&tenant.id, &alice.id)
            .await
            .expect("list passkeys")
            .len();
        let pair_now = store
            .password_credential(&tenant.id, &alice.id)
            .await
            .expect("read pair")
            .is_some();
        assert_eq!(
            passkeys + usize::from(pair_now),
            1,
            "exactly one factor remains after a reset"
        );
        assert_eq!(
            pair_now, !new_is_passkey,
            "the remaining factor is the new one"
        );
    }
}

/// A reset link that never completes changes nothing. Its ceremony expiring changes nothing either.
async fn an_unfinished_reset_changes_nothing(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let ceremony = enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;
    let session_raw = new_id();
    store
        .create_session(session_row(
            &tenant.id,
            &alice.id,
            &session_raw,
            Duration::hours(1),
        ))
        .await
        .expect("store session");
    let sessions = store
        .list_sessions(&tenant.id, &alice.id, None)
        .await
        .expect("list sessions");
    assert_eq!(sessions.len(), 1, "the user has one session");
    let public_id = sessions[0].public_id;

    let raw = new_id();
    let link = SecretHash::of(&raw);
    store
        .issue_reset(
            &tenant.id,
            &alice.id,
            NewEnrollment {
                token_hash: link.clone(),
                expires_at: future(),
            },
            reset_issue_audit(&alice.id, &alice.id),
        )
        .await
        .expect("issue reset");
    let peeked = store
        .peek_reset(&tenant.id, &link)
        .await
        .expect("peek reset");
    assert!(peeked.is_some(), "the live link can be peeked");

    let expired = put_ceremony(
        &store,
        &tenant.id,
        RESET_KIND,
        Some(&alice.id),
        now() - Duration::hours(1),
    )
    .await;
    let before = store
        .password_credential(&tenant.id, &alice.id)
        .await
        .expect("read pair")
        .expect("the pair is still stored");
    assert_eq!(
        before.id, ceremony,
        "the original pair is still the stored pair"
    );
    let gone = store
        .peek_ceremony(&tenant.id, expired, RESET_KIND)
        .await
        .expect("peek expired ceremony");
    assert!(gone.is_none(), "an expired ceremony is not readable");

    let live = store
        .session_not_revoked(&tenant.id, &alice.id, public_id)
        .await
        .expect("read session");
    assert!(live, "the session still works after an unfinished reset");
}

/// A setup begun before a reset cannot finish after it.
async fn reset_deletes_the_users_ceremonies(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    enroll_passkey(&store, &tenant.id, &alice.id).await;
    let setup = put_ceremony(&store, &tenant.id, ENROLL_KIND, Some(&alice.id), future()).await;

    let raw = new_id();
    let link = SecretHash::of(&raw);
    store
        .issue_reset(
            &tenant.id,
            &alice.id,
            NewEnrollment {
                token_hash: link.clone(),
                expires_at: future(),
            },
            reset_issue_audit(&alice.id, &alice.id),
        )
        .await
        .expect("issue reset");
    store
        .complete_reset(
            &tenant.id,
            &link,
            ResetCompletion {
                credential: NewCredential::Passkey(passkey(&alice.id)),
                audit: reset_complete_audit(&alice.id, "passkey"),
            },
        )
        .await
        .expect("complete reset")
        .expect("a live reset link completes");

    let after = store
        .peek_ceremony(&tenant.id, setup, ENROLL_KIND)
        .await
        .expect("peek ceremony");
    assert!(after.is_none(), "the reset deleted the user's ceremony");
}

/// Eight racers on one step: one `Started`, seven `Replayed`, one event. An older step is `Replayed`.
async fn sign_in_accepts_a_step_once(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let pair_id = enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;
    let clock = step_clock();

    let outcomes = race_sign_in(&store, &tenant.id, &alice.id, pair_id, STEP, &clock, 8).await;
    let started = outcomes
        .iter()
        .filter(|o| matches!(o, PasswordSession::Started))
        .count();
    let replayed = outcomes
        .iter()
        .filter(|o| matches!(o, PasswordSession::Replayed))
        .count();
    assert_eq!(started, 1, "exactly one racer starts a session");
    assert_eq!(replayed, 7, "the other racers replay the same step");
    assert_eq!(
        count_events(&store, &tenant.id, "user.signin").await,
        1,
        "exactly one sign-in event"
    );

    let older = race_sign_in(&store, &tenant.id, &alice.id, pair_id, STEP - 1, &clock, 1).await;
    assert!(
        matches!(older[0], PasswordSession::Replayed),
        "an older step than the last accepted one is replayed"
    );
}

/// A pair replaced or reset after verification: the verified sign-in is rejected and writes nothing.
async fn sign_in_after_replacement_is_rejected(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let pair_id = enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;
    let clock = step_clock();

    // Replace the pair through the account path, which needs a recent session and a ceremony.
    let hash = recent_session_hash(&store, &tenant.id, &alice.id, Duration::minutes(5)).await;
    let ceremony = put_ceremony(&store, &tenant.id, ACCOUNT_KIND, Some(&alice.id), future()).await;
    let recent = RecentSession {
        id_hash: &hash,
        user: &alice.id,
        max_age: Duration::minutes(5),
    };
    let change = store
        .set_password_recent(
            &tenant.id,
            &recent,
            pair(ceremony, &alice.id, ACCOUNT_KIND, EARLIER_STEP),
            account_password_audit(&alice.id),
        )
        .await
        .expect("set password");
    assert_eq!(
        change,
        AccountChange::Applied,
        "the recent session may set a pair"
    );

    let before = count_events(&store, &tenant.id, "user.signin").await;
    let outcome = store
        .create_session_with_password(
            session_row(&tenant.id, &alice.id, &new_id(), Duration::hours(1)),
            &VerifiedPassword {
                id: pair_id,
                step: STEP,
            },
            signin_audit(&alice.id),
            &clock,
        )
        .await
        .expect("sign-in is decided");
    assert!(
        matches!(outcome, PasswordSession::Rejected),
        "a replaced pair cannot finish a sign-in verified against the old one"
    );
    assert_eq!(
        count_events(&store, &tenant.id, "user.signin").await,
        before,
        "a rejected sign-in writes no event"
    );
}

/// The audit event of an account set. `supplied` is the `replaced` flag the caller passes in, which may be
/// stale; the store decides the flag itself, under its lock.
fn account_password_audit_with(user: &UserId, supplied: bool) -> AuditEvent {
    AuditEvent {
        actor: Some(user.clone()),
        action: "user.password.set".to_owned(),
        detail: json!({ "user_id": user.0.to_string(), "replaced": supplied }),
    }
}

/// Sets `user`'s pair through the account path, with a recent session and a live ceremony, and a supplied
/// `replaced` flag. Asserts that the set applies.
async fn set_account_pair(store: &DynStore, tenant: &TenantId, user: &UserId, supplied: bool) {
    let hash = recent_session_hash(store, tenant, user, Duration::minutes(5)).await;
    let ceremony = put_ceremony(store, tenant, ACCOUNT_KIND, Some(user), future()).await;
    let recent = RecentSession {
        id_hash: &hash,
        user,
        max_age: Duration::minutes(5),
    };
    let change = store
        .set_password_recent(
            tenant,
            &recent,
            pair(ceremony, user, ACCOUNT_KIND, EARLIER_STEP),
            account_password_audit_with(user, supplied),
        )
        .await
        .expect("set password");
    assert_eq!(
        change,
        AccountChange::Applied,
        "the recent session may set a pair"
    );
}

/// The `replaced` flag of the one `user.password.set` event `user` has.
async fn replaced_flag_of(store: &DynStore, tenant: &TenantId, user: &UserId) -> bool {
    let rows = store.list_audit(tenant).await.expect("list audit");
    let events: Vec<&AuditRow> = rows
        .iter()
        .filter(|row| row.action == "user.password.set" && row.actor.as_ref() == Some(user))
        .collect();
    assert_eq!(events.len(), 1, "the set writes one event for the user");
    events[0]
        .detail
        .get("replaced")
        .and_then(serde_json::Value::as_bool)
        .expect("the event names a boolean replaced flag")
}

/// The `replaced` flag is the store's answer, not the caller's. A user with a pair who sets another is
/// reported as replaced even though the caller supplied `false`; a user with no pair who sets one is reported
/// as not replaced even though the caller supplied `true`.
async fn account_set_reports_the_replacement_it_made(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let replacing = new_user_in(&store, &tenant.id, "replacing").await;
    enroll_pair(&store, &tenant.id, &replacing.id, EARLIER_STEP).await;
    let first = new_user_in(&store, &tenant.id, "first").await;

    set_account_pair(&store, &tenant.id, &replacing.id, false).await;
    set_account_pair(&store, &tenant.id, &first.id, true).await;

    assert!(
        replaced_flag_of(&store, &tenant.id, &replacing.id).await,
        "a set over an existing pair is reported as a replacement, whatever the caller supplied"
    );
    assert!(
        !replaced_flag_of(&store, &tenant.id, &first.id).await,
        "a first pair is not reported as a replacement, whatever the caller supplied"
    );
}

/// The ID of `user`'s pair as the store reports it. Panics when the user has no pair.
async fn pair_id_of(store: &DynStore, tenant: &TenantId, user: &UserId) -> Uuid {
    store
        .password_credential(tenant, user)
        .await
        .expect("read pair")
        .expect("the user has a pair")
        .id
}

/// How many audit events with `action` the tenant holds.
async fn audit_count(store: &DynStore, tenant: &TenantId, action: &str) -> usize {
    store
        .list_audit(tenant)
        .await
        .expect("list audit")
        .iter()
        .filter(|row| row.action == action)
        .count()
}

/// A pair ID from before a replacement is missing: the current pair stays, and no removal is audited. The
/// current ID then removes the pair.
async fn a_stale_pair_id_after_replacement_removes_nothing(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;
    store
        .add_passkey(&tenant.id, passkey(&alice.id))
        .await
        .expect("add passkey");
    let stale = pair_id_of(&store, &tenant.id, &alice.id).await;
    set_account_pair(&store, &tenant.id, &alice.id, false).await;
    let current = pair_id_of(&store, &tenant.id, &alice.id).await;
    assert_ne!(stale, current, "the replacement has a new pair ID");

    let hash = recent_session_hash(&store, &tenant.id, &alice.id, Duration::minutes(5)).await;
    let recent = RecentSession {
        id_hash: &hash,
        user: &alice.id,
        max_age: Duration::minutes(5),
    };
    let removal = store
        .remove_password_recent(
            &tenant.id,
            &recent,
            stale,
            password_removal_audit(&alice.id),
        )
        .await
        .expect("remove password");
    assert_eq!(removal, FactorRemoval::NotFound, "a stale ID is missing");
    assert_eq!(
        pair_id_of(&store, &tenant.id, &alice.id).await,
        current,
        "the current pair stays"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "user.password.remove").await,
        0,
        "a stale ID writes no removal audit"
    );

    let removal = store
        .remove_password_recent(
            &tenant.id,
            &recent,
            current,
            password_removal_audit(&alice.id),
        )
        .await
        .expect("remove password");
    assert_eq!(removal, FactorRemoval::Removed, "the current ID removes it");
    assert_eq!(
        audit_count(&store, &tenant.id, "user.password.remove").await,
        1,
        "the removal is audited once"
    );
}

/// A recent session of one user with another user's pair ID is missing. Nothing of either user's pair
/// changes, and the session's own pair ID then removes its pair.
async fn another_users_pair_id_removes_nothing(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;
    store
        .add_passkey(&tenant.id, passkey(&alice.id))
        .await
        .expect("add passkey");
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    enroll_pair(&store, &tenant.id, &bob.id, EARLIER_STEP).await;
    store
        .add_passkey(&tenant.id, passkey(&bob.id))
        .await
        .expect("add passkey");
    let alice_pair = pair_id_of(&store, &tenant.id, &alice.id).await;
    let bob_pair = pair_id_of(&store, &tenant.id, &bob.id).await;

    let hash = recent_session_hash(&store, &tenant.id, &bob.id, Duration::minutes(5)).await;
    let recent = RecentSession {
        id_hash: &hash,
        user: &bob.id,
        max_age: Duration::minutes(5),
    };
    let removal = store
        .remove_password_recent(
            &tenant.id,
            &recent,
            alice_pair,
            password_removal_audit(&bob.id),
        )
        .await
        .expect("remove password");
    assert_eq!(
        removal,
        FactorRemoval::NotFound,
        "another user's ID is missing"
    );
    assert_eq!(
        pair_id_of(&store, &tenant.id, &alice.id).await,
        alice_pair,
        "the other user's pair stays"
    );
    assert_eq!(
        pair_id_of(&store, &tenant.id, &bob.id).await,
        bob_pair,
        "the session's own pair stays"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "user.password.remove").await,
        0,
        "a refused ID writes no removal audit"
    );

    let removal = store
        .remove_password_recent(
            &tenant.id,
            &recent,
            bob_pair,
            password_removal_audit(&bob.id),
        )
        .await
        .expect("remove password");
    assert_eq!(
        removal,
        FactorRemoval::Removed,
        "the session's own ID removes its pair"
    );
    assert_eq!(
        pair_id_of(&store, &tenant.id, &alice.id).await,
        alice_pair,
        "removing the session's pair leaves the other user's pair"
    );
}

/// Passkey only, or pair only: the last factor cannot be removed. Two removals of the last two
/// factors at once leave exactly one.
async fn the_last_factor_cannot_be_removed(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;
    let alice_pair = pair_id_of(&store, &tenant.id, &alice.id).await;
    let hash = recent_session_hash(&store, &tenant.id, &alice.id, Duration::minutes(5)).await;
    let recent = RecentSession {
        id_hash: &hash,
        user: &alice.id,
        max_age: Duration::minutes(5),
    };
    let removal = store
        .remove_password_recent(
            &tenant.id,
            &recent,
            alice_pair,
            password_removal_audit(&alice.id),
        )
        .await
        .expect("remove password");
    assert_eq!(removal, FactorRemoval::LastFactor, "the only factor stays");

    // Bob has a passkey and a pair: two factors, so one of two removals may land.
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    enroll_pair(&store, &tenant.id, &bob.id, EARLIER_STEP).await;
    store
        .add_passkey(&tenant.id, passkey(&bob.id))
        .await
        .expect("add passkey");
    let bob_hash = recent_session_hash(&store, &tenant.id, &bob.id, Duration::minutes(5)).await;
    let bob_passkey = store
        .passkeys_for_user(&tenant.id, &bob.id)
        .await
        .expect("list passkeys")[0]
        .id;
    let bob_pair = pair_id_of(&store, &tenant.id, &bob.id).await;

    let mut set = tokio::task::JoinSet::new();
    {
        let store = store.clone();
        let tenant = tenant.id.clone();
        let user = bob.id.clone();
        let hash = bob_hash.clone();
        set.spawn(async move {
            let recent = RecentSession {
                id_hash: &hash,
                user: &user,
                max_age: Duration::minutes(5),
            };
            store
                .remove_passkey_recent(&tenant, &recent, bob_passkey, account_password_audit(&user))
                .await
                .expect("remove passkey")
        });
    }
    {
        let store = store.clone();
        let tenant = tenant.id.clone();
        let user = bob.id.clone();
        let hash = bob_hash.clone();
        set.spawn(async move {
            let recent = RecentSession {
                id_hash: &hash,
                user: &user,
                max_age: Duration::minutes(5),
            };
            store
                .remove_password_recent(&tenant, &recent, bob_pair, password_removal_audit(&user))
                .await
                .expect("remove password")
        });
    }
    let mut removed = 0;
    let mut last = 0;
    while let Some(joined) = set.join_next().await {
        match joined.expect("removal finished") {
            FactorRemoval::Removed => removed += 1,
            FactorRemoval::LastFactor => last += 1,
            other => panic!("unexpected removal outcome: {other:?}"),
        }
    }
    assert_eq!(
        (removed, last),
        (1, 1),
        "exactly one of the two removals lands"
    );
    let passkeys = store
        .passkeys_for_user(&tenant.id, &bob.id)
        .await
        .expect("list passkeys")
        .len();
    let pair_left = store
        .password_credential(&tenant.id, &bob.id)
        .await
        .expect("read pair")
        .is_some();
    assert_eq!(
        passkeys + usize::from(pair_left),
        1,
        "one factor remains for bob"
    );
}

/// One refused password set: the change reports `expected`, and the store writes nothing.
async fn refused_set_password(
    store: &DynStore,
    tenant: &TenantId,
    recent: &RecentSession<'_>,
    ceremony: Uuid,
    user: &UserId,
    expected: AccountChange,
    reason: &str,
) {
    let change = store
        .set_password_recent(
            tenant,
            recent,
            pair(ceremony, user, ACCOUNT_KIND, EARLIER_STEP),
            account_password_audit(user),
        )
        .await
        .expect("set password");
    assert_eq!(change, expected, "{reason}");
}

/// Setting a pair needs a recent session and a live ceremony of the right kind, for the same user.
async fn set_password_needs_a_recent_session_and_its_ceremony(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    enroll_passkey(&store, &tenant.id, &alice.id).await;

    // An old session: created long before its max age.
    let old_raw = new_id();
    store
        .create_session(SessionRow {
            id_hash: SecretHash::of(&old_raw),
            tenant_id: tenant.id.clone(),
            user_id: alice.id.clone(),
            created_at: now() - Duration::hours(2),
            expires_at: now() + Duration::hours(1),
        })
        .await
        .expect("store old session");
    let old_hash = SecretHash::of(&old_raw);
    let own = put_ceremony(&store, &tenant.id, ACCOUNT_KIND, Some(&alice.id), future()).await;
    let old = RecentSession {
        id_hash: &old_hash,
        user: &alice.id,
        max_age: Duration::minutes(5),
    };
    refused_set_password(
        &store,
        &tenant.id,
        &old,
        own,
        &alice.id,
        AccountChange::ReauthRequired,
        "an old session is not recent",
    )
    .await;

    // A revoked session is one that was never stored, from this caller's point of view.
    let revoked_hash = SecretHash::of(&new_id());
    let revoked = RecentSession {
        id_hash: &revoked_hash,
        user: &alice.id,
        max_age: Duration::minutes(5),
    };
    refused_set_password(
        &store,
        &tenant.id,
        &revoked,
        own,
        &alice.id,
        AccountChange::ReauthRequired,
        "a revoked session is refused",
    )
    .await;

    // Alice's live, recent session, but Bob's ceremony.
    let hash = recent_session_hash(&store, &tenant.id, &alice.id, Duration::minutes(5)).await;
    let bobs = put_ceremony(&store, &tenant.id, ACCOUNT_KIND, Some(&bob.id), future()).await;
    let recent = RecentSession {
        id_hash: &hash,
        user: &alice.id,
        max_age: Duration::minutes(5),
    };
    refused_set_password(
        &store,
        &tenant.id,
        &recent,
        bobs,
        &alice.id,
        AccountChange::CeremonyGone,
        "another user's ceremony is refused",
    )
    .await;

    // An expired ceremony of the right user.
    let expired = put_ceremony(
        &store,
        &tenant.id,
        ACCOUNT_KIND,
        Some(&alice.id),
        now() - Duration::hours(1),
    )
    .await;
    refused_set_password(
        &store,
        &tenant.id,
        &recent,
        expired,
        &alice.id,
        AccountChange::CeremonyGone,
        "an expired ceremony is refused",
    )
    .await;

    let stored = store
        .password_credential(&tenant.id, &alice.id)
        .await
        .expect("read pair");
    assert!(stored.is_none(), "no refused change wrote a pair");
    assert_eq!(
        count_events(&store, &tenant.id, "user.password.set").await,
        0,
        "no refused change wrote an event"
    );
}

/// The same username in two tenants: each tenant sees only its own pair.
async fn tenants_do_not_share_pairs(store: DynStore) {
    let first = new_tenant(&store, "first").await;
    let second = new_tenant(&store, "second").await;
    let a = new_user_in(&store, &first.id, "alice").await;
    let _b = new_user_in(&store, &second.id, "alice").await;
    enroll_pair(&store, &first.id, &a.id, EARLIER_STEP).await;

    let in_first = store
        .password_for_username(&first.id, "alice")
        .await
        .expect("look up in first tenant")
        .expect("the user exists in the first tenant");
    assert!(in_first.1.is_some(), "the first tenant sees its own pair");

    let in_second = store
        .password_for_username(&second.id, "alice")
        .await
        .expect("look up in second tenant")
        .expect("the user exists in the second tenant");
    assert!(in_second.1.is_none(), "the second tenant sees no pair");
}

/// Charges and refunds of one window: a refund lowers only a live count, never below zero.
async fn a_refund_lowers_only_a_live_count(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let at = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("fixed time");
    let clock = fixed_clock(at);
    let window = Duration::minutes(15);
    let bucket = RateBucket::new("password", &format!("u-{}", Uuid::new_v4().simple()))
        .expect("bucket key is public and valid");

    // Absent window: a refund does nothing, and the next charge counts from one.
    let end = at + window;
    store
        .refund_rate_limit(&tenant.id, &bucket, end, &clock)
        .await
        .expect("refund on an absent window");
    let first = store
        .charge_rate_limit(&tenant.id, &bucket, window, 20, &clock)
        .await
        .expect("charge");
    assert_eq!(
        first.count, 1,
        "a refund on an absent window stores nothing"
    );

    // Live window from 3 to 2, then the next charge reads 3.
    for _ in 0..2 {
        store
            .charge_rate_limit(&tenant.id, &bucket, window, 20, &clock)
            .await
            .expect("charge");
    }
    store
        .refund_rate_limit(&tenant.id, &bucket, first.window_end, &clock)
        .await
        .expect("refund a live window");
    let after = store
        .charge_rate_limit(&tenant.id, &bucket, window, 20, &clock)
        .await
        .expect("charge");
    assert_eq!(
        after.count, 3,
        "one refund lowers the live count from 3 to 2"
    );

    // Stale refund after rollover: the old window's end does not touch the new window.
    let later = fixed_clock(at + window + Duration::minutes(1));
    let fresh = store
        .charge_rate_limit(&tenant.id, &bucket, window, 20, &later)
        .await
        .expect("charge in the next window");
    assert_eq!(fresh.count, 1, "the next window starts from one");
    store
        .refund_rate_limit(&tenant.id, &bucket, first.window_end, &later)
        .await
        .expect("stale refund");
    let still = store
        .charge_rate_limit(&tenant.id, &bucket, window, 20, &later)
        .await
        .expect("charge");
    assert_eq!(
        still.count, 2,
        "a stale refund does not lower the next window"
    );

    // Sub-microsecond source clock: the window end is taken from the charge itself.
    // Inside the current (next) window, with a sub-microsecond part on the source clock.
    let nanos_at = at + window + Duration::minutes(1) + Duration::nanoseconds(123);
    let nanos_clock = fixed_clock(nanos_at);
    let charged = store
        .charge_rate_limit(&tenant.id, &bucket, window, 20, &nanos_clock)
        .await
        .expect("charge with nanoseconds");
    store
        .refund_rate_limit(&tenant.id, &bucket, charged.window_end, &nanos_clock)
        .await
        .expect("refund with the charged window end");
    let back = store
        .charge_rate_limit(&tenant.id, &bucket, window, 20, &nanos_clock)
        .await
        .expect("charge");
    assert_eq!(
        back.count, charged.count,
        "a refund with the exact charged window end lowers that window"
    );
}

/// Carol, whose only factor is a pair, counts as a usable administrator. So root can be disabled,
/// and carol, the last one, cannot.
async fn a_pair_admin_counts_as_usable_for_disable(store: DynStore) {
    let (tenant, root, carol) = pair_admin_tenant(&store).await;
    let carols = admin_of(&store, &tenant, &carol).await;
    let state = store
        .set_user_enabled_audited(&tenant, &root, false, &carols, disable_audit(&carol, &root))
        .await
        .expect("disable root");
    assert!(
        matches!(state, UserState::Changed(_)),
        "a pair administrator keeps the tenant administered"
    );

    let carols_now = admin_of(&store, &tenant, &carol).await;
    let last = store
        .set_user_enabled_audited(
            &tenant,
            &carol,
            false,
            &carols_now,
            disable_audit(&carol, &carol),
        )
        .await
        .expect("disable last administrator");
    assert!(
        matches!(last, UserState::LastAdministrator),
        "the only usable administrator cannot be disabled"
    );
    let carol_row = store
        .get_user(&tenant, &carol)
        .await
        .expect("read carol")
        .expect("carol exists");
    assert!(carol_row.enabled, "the refused disable wrote nothing");
    assert_eq!(
        count_events(&store, &tenant, "user.disable").await,
        1,
        "only the accepted disable is audited"
    );
}

/// The same rule for deletion: the other administrator can be deleted, the last usable one cannot,
/// and its pair survives the refusal.
async fn a_pair_admin_counts_as_usable_for_delete(store: DynStore) {
    let (tenant, root, carol) = pair_admin_tenant(&store).await;
    let carols = admin_of(&store, &tenant, &carol).await;
    let deleted = store
        .delete_user_audited(&tenant, &root, &carols, delete_audit(&carol, &root))
        .await
        .expect("delete root");
    assert!(
        matches!(deleted, UserDelete::Deleted),
        "a pair administrator keeps the tenant administered"
    );

    let last = store
        .delete_user_audited(&tenant, &carol, &carols, delete_audit(&carol, &carol))
        .await
        .expect("delete last administrator");
    assert!(
        matches!(last, UserDelete::LastAdministrator),
        "the only usable administrator cannot be deleted"
    );
    assert!(
        store
            .password_credential(&tenant, &carol)
            .await
            .expect("read pair")
            .is_some(),
        "the refused delete keeps the pair"
    );
}

/// Removing an administrator from the group follows the same rule, and the refusal writes nothing.
async fn a_pair_admin_counts_as_usable_for_membership_removal(store: DynStore) {
    let (tenant, root, carol) = pair_admin_tenant(&store).await;
    let admins = store
        .ensure_group(&tenant, ADMINS_GROUP)
        .await
        .expect("ensure admins");
    let carols = admin_of(&store, &tenant, &carol).await;
    let removed = store
        .set_membership_audited(
            &tenant,
            &admins,
            &root,
            false,
            &carols,
            membership_remove_audit(&carol, &root),
        )
        .await
        .expect("remove root from the group");
    assert!(
        matches!(removed, Membership::Changed),
        "a pair administrator keeps the group administered"
    );

    let last = store
        .set_membership_audited(
            &tenant,
            &admins,
            &carol,
            false,
            &carols,
            membership_remove_audit(&carol, &carol),
        )
        .await
        .expect("remove the last administrator");
    assert!(
        matches!(last, Membership::LastAdministrator),
        "the only usable administrator cannot leave the group"
    );
    assert!(
        store
            .is_member(&tenant, ADMINS_GROUP, &carol)
            .await
            .expect("read membership"),
        "the refused removal keeps the membership"
    );
    assert_eq!(
        count_events(&store, &tenant, "group.member.remove").await,
        1,
        "only the accepted removal is audited"
    );
}

/// Disable keeps the pair and ends the user's account ceremonies. Delete removes both.
async fn disable_and_delete_handle_the_pair(store: DynStore) {
    let (tenant, root, _carol) = pair_admin_tenant(&store).await;
    let rooted = admin_of(&store, &tenant, &root).await;

    let alice = new_user_in(&store, &tenant, "alice").await.id;
    enroll_pair(&store, &tenant, &alice, EARLIER_STEP).await;
    let alice_ceremony = put_ceremony(&store, &tenant, ACCOUNT_KIND, Some(&alice), future()).await;
    let state = store
        .set_user_enabled_audited(
            &tenant,
            &alice,
            false,
            &rooted,
            disable_audit(&root, &alice),
        )
        .await
        .expect("disable alice");
    assert!(matches!(state, UserState::Changed(_)), "alice is disabled");
    assert!(
        store
            .password_credential(&tenant, &alice)
            .await
            .expect("read pair")
            .is_some(),
        "disable keeps the pair"
    );
    assert!(
        store
            .peek_ceremony(&tenant, alice_ceremony, ACCOUNT_KIND)
            .await
            .expect("peek ceremony")
            .is_none(),
        "disable ends the account ceremony"
    );

    let bob = new_user_in(&store, &tenant, "bob").await.id;
    enroll_pair(&store, &tenant, &bob, EARLIER_STEP).await;
    let bob_ceremony = put_ceremony(&store, &tenant, ACCOUNT_KIND, Some(&bob), future()).await;
    let deleted = store
        .delete_user_audited(&tenant, &bob, &rooted, delete_audit(&root, &bob))
        .await
        .expect("delete bob");
    assert!(matches!(deleted, UserDelete::Deleted), "bob is deleted");
    assert!(
        store
            .password_credential(&tenant, &bob)
            .await
            .expect("read pair")
            .is_none(),
        "delete removes the pair"
    );
    assert!(
        store
            .peek_ceremony(&tenant, bob_ceremony, ACCOUNT_KIND)
            .await
            .expect("peek ceremony")
            .is_none(),
        "delete removes the ceremony"
    );
}

/// A user with a passkey and a pair, made by adding the passkey through the store, is reset. One
/// reset supersedes both kinds, whichever kind it installs.
async fn a_mixed_factor_set_is_replaced_by_one_reset(store: DynStore) {
    for new_is_passkey in [true, false] {
        let tenant = new_tenant(&store, &format!("t-{}", Uuid::new_v4().simple())).await;
        let alice = new_user_in(&store, &tenant.id, "alice").await;
        enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;
        store
            .add_passkey(&tenant.id, passkey(&alice.id))
            .await
            .expect("add passkey to a pair user");

        let link = SecretHash::of(&new_id());
        store
            .issue_reset(
                &tenant.id,
                &alice.id,
                NewEnrollment {
                    token_hash: link.clone(),
                    expires_at: future(),
                },
                reset_issue_audit(&alice.id, &alice.id),
            )
            .await
            .expect("issue reset");
        let credential = if new_is_passkey {
            NewCredential::Passkey(passkey(&alice.id))
        } else {
            let ceremony =
                put_ceremony(&store, &tenant.id, RESET_KIND, Some(&alice.id), future()).await;
            NewCredential::Password(pair(ceremony, &alice.id, RESET_KIND, STEP))
        };
        let outcome = store
            .complete_reset(
                &tenant.id,
                &link,
                ResetCompletion {
                    credential,
                    audit: reset_complete_audit(&alice.id, "reset"),
                },
            )
            .await
            .expect("complete reset")
            .expect("a live reset link completes");
        assert_eq!(
            outcome.superseded_passkeys, 1,
            "the old passkey is superseded"
        );
        assert!(outcome.superseded_password, "the old pair is superseded");

        let passkeys = store
            .passkeys_for_user(&tenant.id, &alice.id)
            .await
            .expect("list passkeys")
            .len();
        let pair_now = store
            .password_credential(&tenant.id, &alice.id)
            .await
            .expect("read pair")
            .is_some();
        assert_eq!(
            passkeys + usize::from(pair_now),
            1,
            "exactly one factor remains after a mixed reset"
        );
        assert_eq!(
            pair_now, !new_is_passkey,
            "the remaining factor is the new one"
        );
    }
}

/// A refund on a live window stops at zero. Refunds past zero store nothing, so the next charge counts one.
async fn a_refund_never_goes_below_zero(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let at = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("fixed time");
    let clock = fixed_clock(at);
    let window = Duration::minutes(15);
    let bucket = RateBucket::new("password", &format!("u-{}", Uuid::new_v4().simple()))
        .expect("bucket key is public and valid");

    let charged = store
        .charge_rate_limit(&tenant.id, &bucket, window, 20, &clock)
        .await
        .expect("charge");
    assert_eq!(charged.count, 1, "the first charge counts one");
    for _ in 0..2 {
        store
            .refund_rate_limit(&tenant.id, &bucket, charged.window_end, &clock)
            .await
            .expect("refund a live window");
    }
    let after = store
        .charge_rate_limit(&tenant.id, &bucket, window, 20, &clock)
        .await
        .expect("charge");
    assert_eq!(
        after.count, 1,
        "refunds stop at zero, so the next charge counts one"
    );
}

/// Charges and refunds that run together on one live window end at the count they add up to.
async fn charges_and_refunds_running_together_end_at_their_sum(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let at = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("fixed time");
    let clock = fixed_clock(at);
    let window = Duration::minutes(15);
    let bucket = RateBucket::new("password", &format!("u-{}", Uuid::new_v4().simple()))
        .expect("bucket key is public and valid");

    let mut end = at;
    for _ in 0..5 {
        end = store
            .charge_rate_limit(&tenant.id, &bucket, window, 20, &clock)
            .await
            .expect("charge")
            .window_end;
    }

    // The count never drops below five while these run, so every refund lands on the live window
    // whatever order the racers take. Five, plus four charges, minus three refunds, is six; the
    // next charge reads seven.
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let store = store.clone();
        let tenant = tenant.id.clone();
        let bucket = bucket.clone();
        let clock = clock.clone();
        set.spawn(async move {
            store
                .charge_rate_limit(&tenant, &bucket, window, 20, &clock)
                .await
                .expect("concurrent charge");
        });
    }
    for _ in 0..3 {
        let store = store.clone();
        let tenant = tenant.id.clone();
        let bucket = bucket.clone();
        let clock = clock.clone();
        set.spawn(async move {
            store
                .refund_rate_limit(&tenant, &bucket, end, &clock)
                .await
                .expect("concurrent refund");
        });
    }
    while let Some(joined) = set.join_next().await {
        joined.expect("racer finished");
    }

    let next = store
        .charge_rate_limit(&tenant.id, &bucket, window, 20, &clock)
        .await
        .expect("charge");
    assert_eq!(
        next.count, 7,
        "five charges, four more, three refunds, then one"
    );
}

macro_rules! password_cases {
    ($fresh:ident) => {
        password_cases!(@each $fresh;
            a_pair_counts_as_a_factor_everywhere,
            enrollment_with_a_pair_spends_link_and_ceremony_once,
            reset_replaces_all_factors_with_either_kind,
            an_unfinished_reset_changes_nothing,
            reset_deletes_the_users_ceremonies,
            sign_in_accepts_a_step_once,
            sign_in_after_replacement_is_rejected,
            account_set_reports_the_replacement_it_made,
            the_last_factor_cannot_be_removed,
            set_password_needs_a_recent_session_and_its_ceremony,
            tenants_do_not_share_pairs,
            a_stale_pair_id_after_replacement_removes_nothing,
            another_users_pair_id_removes_nothing,
            a_refund_lowers_only_a_live_count,
            a_refund_never_goes_below_zero,
            charges_and_refunds_running_together_end_at_their_sum,
            a_pair_admin_counts_as_usable_for_disable,
            a_pair_admin_counts_as_usable_for_delete,
            a_pair_admin_counts_as_usable_for_membership_removal,
            disable_and_delete_handle_the_pair,
            a_mixed_factor_set_is_replaced_by_one_reset,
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

    password_cases!(sqlite_store);

    /// SQLite: a failed enrollment audit keeps the link and the ceremony; the same finish then works.
    #[tokio::test]
    async fn a_failed_enrollment_audit_keeps_link_and_ceremony() {
        let concrete = Arc::new(
            super::super::sqlite::SqliteStore::in_memory()
                .await
                .expect("open in-memory SQLite"),
        );
        let store: DynStore = concrete.clone();
        sqlx::query(
            "CREATE TRIGGER fail_password_audit BEFORE INSERT ON audit_events \
             WHEN NEW.action = 'user.enrollment.complete' \
             BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END",
        )
        .execute(concrete.pool_for_tests())
        .await
        .expect("install audit failure");

        let (tenant, user, link, ceremony) = enrollment_fault_attempt(&store).await;
        sqlx::query("DROP TRIGGER fail_password_audit")
            .execute(concrete.pool_for_tests())
            .await
            .expect("remove audit failure");
        enrollment_fault_recovers(&store, &tenant, &user, &link, ceremony).await;
    }

    /// SQLite: a failed sign-in audit does not spend the step; the same step then starts a session.
    #[tokio::test]
    async fn a_failed_sign_in_audit_does_not_spend_the_step() {
        let concrete = Arc::new(
            super::super::sqlite::SqliteStore::in_memory()
                .await
                .expect("open in-memory SQLite"),
        );
        let store: DynStore = concrete.clone();
        sqlx::query(
            "CREATE TRIGGER fail_password_audit BEFORE INSERT ON audit_events \
             WHEN NEW.action = 'user.signin' \
             BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END",
        )
        .execute(concrete.pool_for_tests())
        .await
        .expect("install audit failure");

        let (tenant, user, pair_id, clock) = sign_in_fault_attempt(&store).await;
        sqlx::query("DROP TRIGGER fail_password_audit")
            .execute(concrete.pool_for_tests())
            .await
            .expect("remove audit failure");
        sign_in_fault_recovers(&store, &tenant, &user, pair_id, &clock).await;
    }
}

mod postgres {
    use super::*;

    password_cases!(postgres_store);

    /// PostgreSQL: a failed enrollment audit keeps the link and the ceremony; the same finish then works.
    #[tokio::test]
    async fn a_failed_enrollment_audit_keeps_link_and_ceremony() {
        let app = format!("hatid-password-audit-{}", Uuid::new_v4().simple());
        let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
            return;
        };
        let mut conn = PgConnection::connect_with(&options)
            .await
            .expect("connection for audit failure");
        install_pg_audit_failure(&mut conn, "user.enrollment.complete").await;

        let (tenant, user, link, ceremony) = enrollment_fault_attempt(&store).await;
        drop_pg_audit_failure(&mut conn).await;
        enrollment_fault_recovers(&store, &tenant, &user, &link, ceremony).await;
    }

    /// PostgreSQL: a failed sign-in audit does not spend the step; the same step then starts a session.
    #[tokio::test]
    async fn a_failed_sign_in_audit_does_not_spend_the_step() {
        let app = format!("hatid-password-signin-{}", Uuid::new_v4().simple());
        let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
            return;
        };
        let mut conn = PgConnection::connect_with(&options)
            .await
            .expect("connection for audit failure");
        install_pg_audit_failure(&mut conn, "user.signin").await;

        let (tenant, user, pair_id, clock) = sign_in_fault_attempt(&store).await;
        drop_pg_audit_failure(&mut conn).await;
        sign_in_fault_recovers(&store, &tenant, &user, pair_id, &clock).await;
    }

    /// PostgreSQL: a rival that replaces the pair while holding the user lock makes a queued sign-in
    /// `Rejected`. The sign-in waits for the lock rather than reading the old pair.
    #[tokio::test]
    async fn sign_in_waits_for_the_user_lock() {
        let app = format!("hatid-password-lock-{}", Uuid::new_v4().simple());
        let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
            return;
        };
        let tenant = new_tenant(&store, "default").await;
        let alice = new_user_in(&store, &tenant.id, "alice").await;
        let pair_id = enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;
        let clock = step_clock();

        let mut rival = PgConnection::connect_with(&options)
            .await
            .expect("rival connection");
        let mut observer = PgConnection::connect_with(&options)
            .await
            .expect("observer connection");
        let mut tx = rival.begin().await.expect("rival transaction");
        super::super::contract_tests::rival_locks_user(&mut tx, &tenant.id, &alice.id).await;
        sqlx::query("DELETE FROM password_credentials WHERE tenant_id = $1 AND user_id = $2")
            .bind(tenant.id.0)
            .bind(alice.id.0)
            .execute(&mut *tx)
            .await
            .expect("rival removes the pair");

        let waiting_store = store.clone();
        let waiting_tenant = tenant.id.clone();
        let waiting_user = alice.id.clone();
        let waiting_clock = clock.clone();
        let sign_in = tokio::spawn(async move {
            waiting_store
                .create_session_with_password(
                    session_row(
                        &waiting_tenant,
                        &waiting_user,
                        &new_id(),
                        Duration::hours(1),
                    ),
                    &VerifiedPassword {
                        id: pair_id,
                        step: STEP,
                    },
                    signin_audit(&waiting_user),
                    &waiting_clock,
                )
                .await
                .expect("sign-in is decided")
        });
        wait_for_lock_waiters(&mut observer, &app, 1).await;
        tx.commit().await.expect("rival commits");

        let outcome = sign_in.await.expect("sign-in task finished");
        assert!(
            matches!(outcome, PasswordSession::Rejected),
            "a sign-in queued behind a pair removal is rejected"
        );
        assert_eq!(
            count_events(&store, &tenant.id, "user.signin").await,
            0,
            "the rejected sign-in writes no event"
        );
    }

    /// PostgreSQL: a step that a rival commits while a sign-in waits for the user lock is judged
    /// against that commit. The waiting sign-in replays the step and writes nothing.
    #[tokio::test]
    async fn a_step_committed_during_the_lock_wait_is_replayed() {
        let app = format!("hatid-password-stale-{}", Uuid::new_v4().simple());
        let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
            return;
        };
        let tenant = new_tenant(&store, "default").await;
        let alice = new_user_in(&store, &tenant.id, "alice").await;
        let pair_id = enroll_pair(&store, &tenant.id, &alice.id, EARLIER_STEP).await;
        let clock = step_clock();

        let mut rival = PgConnection::connect_with(&options)
            .await
            .expect("rival connection");
        let mut observer = PgConnection::connect_with(&options)
            .await
            .expect("observer connection");
        let mut tx = rival.begin().await.expect("rival transaction");
        super::super::contract_tests::rival_locks_user(&mut tx, &tenant.id, &alice.id).await;
        sqlx::query(
            "UPDATE password_credentials SET last_totp_step = $1 \
             WHERE tenant_id = $2 AND user_id = $3 AND id = $4",
        )
        .bind(STEP)
        .bind(tenant.id.0)
        .bind(alice.id.0)
        .bind(pair_id)
        .execute(&mut *tx)
        .await
        .expect("rival accepts the step");

        let waiting_store = store.clone();
        let waiting_tenant = tenant.id.clone();
        let waiting_user = alice.id.clone();
        let waiting_clock = clock.clone();
        let sign_in = tokio::spawn(async move {
            waiting_store
                .create_session_with_password(
                    session_row(
                        &waiting_tenant,
                        &waiting_user,
                        &new_id(),
                        Duration::hours(1),
                    ),
                    &VerifiedPassword {
                        id: pair_id,
                        step: STEP,
                    },
                    signin_audit(&waiting_user),
                    &waiting_clock,
                )
                .await
                .expect("sign-in is decided")
        });
        wait_for_lock_waiters(&mut observer, &app, 1).await;
        tx.commit().await.expect("rival commits");

        let outcome = sign_in.await.expect("sign-in task finished");
        assert!(
            matches!(outcome, PasswordSession::Replayed),
            "a step the rival committed during the lock wait is replayed"
        );
        assert_eq!(
            count_events(&store, &tenant.id, "user.signin").await,
            0,
            "the replayed sign-in writes no event"
        );
    }
}

/// Enrollment with a failing audit: the link and ceremony are both still there afterwards.
async fn enrollment_fault_attempt(store: &DynStore) -> (TenantId, UserId, SecretHash, Uuid) {
    let tenant = new_tenant(store, "default").await;
    let alice = new_user_in(store, &tenant.id, "alice").await;
    let link = SecretHash::of(&new_id());
    store
        .issue_enrollment(
            &tenant.id,
            &alice.id,
            NewEnrollment {
                token_hash: link.clone(),
                expires_at: future(),
            },
            enroll_issue_audit(&alice.id, &alice.id),
        )
        .await
        .expect("issue enrollment");
    let ceremony = put_ceremony(store, &tenant.id, ENROLL_KIND, Some(&alice.id), future()).await;
    let failed = store
        .complete_enrollment(
            &tenant.id,
            &link,
            EnrollmentCompletion {
                credential: NewCredential::Password(pair(
                    ceremony,
                    &alice.id,
                    ENROLL_KIND,
                    EARLIER_STEP,
                )),
                audit: enroll_complete_audit(&alice.id),
            },
        )
        .await;
    assert!(
        failed.is_err(),
        "the injected audit failure refuses the finish"
    );
    assert!(
        store
            .password_credential(&tenant.id, &alice.id)
            .await
            .expect("read pair")
            .is_none(),
        "nothing was written when the audit failed"
    );
    (tenant.id, alice.id, link, ceremony)
}

async fn enrollment_fault_recovers(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    link: &SecretHash,
    ceremony: Uuid,
) {
    let stored = store
        .complete_enrollment(
            tenant,
            link,
            EnrollmentCompletion {
                credential: NewCredential::Password(pair(
                    ceremony,
                    user,
                    ENROLL_KIND,
                    EARLIER_STEP,
                )),
                audit: enroll_complete_audit(user),
            },
        )
        .await
        .expect("the same finish succeeds once the audit works");
    assert!(
        stored.is_some(),
        "the link and ceremony survived the failure"
    );
}

/// Sign-in with a failing audit: the step is not spent.
async fn sign_in_fault_attempt(store: &DynStore) -> (TenantId, UserId, Uuid, RateClock) {
    let tenant = new_tenant(store, "default").await;
    let alice = new_user_in(store, &tenant.id, "alice").await;
    let pair_id = enroll_pair(store, &tenant.id, &alice.id, EARLIER_STEP).await;
    let clock = step_clock();
    let failed = store
        .create_session_with_password(
            session_row(&tenant.id, &alice.id, &new_id(), Duration::hours(1)),
            &VerifiedPassword {
                id: pair_id,
                step: STEP,
            },
            signin_audit(&alice.id),
            &clock,
        )
        .await;
    assert!(
        failed.is_err(),
        "the injected audit failure refuses the sign-in"
    );
    (tenant.id, alice.id, pair_id, clock)
}

async fn sign_in_fault_recovers(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    pair_id: Uuid,
    clock: &RateClock,
) {
    let outcome = store
        .create_session_with_password(
            session_row(tenant, user, &new_id(), Duration::hours(1)),
            &VerifiedPassword {
                id: pair_id,
                step: STEP,
            },
            signin_audit(user),
            clock,
        )
        .await
        .expect("sign-in is decided");
    assert!(
        matches!(outcome, PasswordSession::Started),
        "the step was not spent by the failed sign-in"
    );
}

async fn install_pg_audit_failure(conn: &mut PgConnection, action: &str) {
    // `action` is one of this file's constants, never input from outside the test.
    let statements = [
        "CREATE OR REPLACE FUNCTION fail_password_audit() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'injected audit failure'; END $$"
            .to_owned(),
        format!(
            "CREATE TRIGGER fail_password_audit BEFORE INSERT ON audit_events FOR EACH ROW \
             WHEN (NEW.action = '{action}') EXECUTE FUNCTION fail_password_audit()"
        ),
    ];
    for statement in statements {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut *conn)
            .await
            .expect("install audit failure");
    }
}

async fn drop_pg_audit_failure(conn: &mut PgConnection) {
    sqlx::query("DROP TRIGGER fail_password_audit ON audit_events")
        .execute(&mut *conn)
        .await
        .expect("remove audit failure");
}
