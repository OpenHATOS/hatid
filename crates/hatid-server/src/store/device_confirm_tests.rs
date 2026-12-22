//! Device confirmation ceremony store cases (issue #22 CP3). Every case runs on SQLite (a file database, so raw state is
//! inspectable) and on PostgreSQL 17 in a schema of its own when `HATID_TEST_POSTGRES_URL` is set. The same-code
//! reissue cases remove the old grant first (client delete cascade, or purge after expiry) and then issue a genuinely
//! different grant with the exact same human code, which the unique reservation allows only after removal.

use std::str::FromStr;
use std::sync::Arc;

use serde_json::json;
use sqlx::Row;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::contract_tests::{
    create_postgres_schema, new_tenant, new_user_in, sqlite_table_snapshot,
};
use super::device::{
    ApprovalVariant, DEVICE_CONFIRMATION_REQUIRED, DeviceConfirmation, DeviceGrantView,
};
use super::postgres::PgStore;
use super::sqlite::{SqliteStore, decode_ts, encode_ts};
use super::{
    AdminAuthority, AuditEvent, ClientCheck, ClientRow, DEVICE_CODE_GRANT, DeviceDecision,
    DeviceDecisionOutcome, DeviceIssue, DevicePoll, DynStore, NewDeviceGrant, SecretHash,
    SessionRow, StoreError, TenantId, UserId, device_code_hash, now, user_code_hash,
};

const APP: &str = "confirm-app";
const ADMIN: &str = "hatid:admin";
const TEST_KEY: &[u8] = b"issue-22-cp3-test-subkey-not-a-secret";
/// The request the CLI sends, which names `hatid:admin` as its loopback flow does.
const REQUEST_ADMIN: &str = "openid hatid:admin offline_access";

fn full_grants() -> serde_json::Value {
    json!(["authorization_code", "refresh_token", DEVICE_CODE_GRANT])
}

fn app_row(scopes: &serde_json::Value) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: APP.to_owned(),
        name: "Confirm App".to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: json!(["https://app.example/cb"]).to_string(),
        grant_types_json: full_grants().to_string(),
        scopes_json: scopes.to_string(),
        post_logout_redirect_uris_json: "[]".to_owned(),
        skip_consent: false,
    }
}

fn user_hash(canonical: &str) -> SecretHash {
    user_code_hash(TEST_KEY, canonical).expect("a canonical test user code")
}

fn client_check() -> ClientCheck<'static> {
    ClientCheck {
        client_id: APP,
        grant: DEVICE_CODE_GRANT,
        secret_hash: None,
    }
}

fn audit(actor: &UserId, action: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: action.to_owned(),
        detail: json!({}),
    }
}

/// One engine's store plus the raw access a case needs to seed, inspect and age rows.
enum Db {
    Sqlite { url: String },
    Postgres { pool: PgPool },
}

struct Harness {
    store: DynStore,
    db: Db,
    _dir: Option<tempfile::TempDir>,
}

/// A live session as a ceremony binds it: its hash, and the public ID and authentication time the store reads back.
#[derive(Clone)]
struct Sess {
    hash: SecretHash,
    public_id: Uuid,
    auth_time: OffsetDateTime,
}

/// A tenant with two users (`alice`, the one under test, and `root`, an administrator who manages membership) and
/// the device client registered with `scopes`.
struct World {
    tenant: TenantId,
    alice: UserId,
    root: UserId,
    group: super::GroupId,
}

async fn sqlite_conn(url: &str) -> sqlx::SqliteConnection {
    <sqlx::SqliteConnection as sqlx::Connection>::connect(url)
        .await
        .expect("inspection connection")
}

impl Harness {
    async fn sqlite() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
        let store: DynStore = Arc::new(SqliteStore::open(&url).await.expect("open the file store"));
        Self {
            store,
            db: Db::Sqlite { url },
            _dir: Some(dir),
        }
    }

    /// `None` only when `HATID_TEST_POSTGRES_URL` is unset, which the gate never allows.
    async fn postgres() -> Option<Self> {
        let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
            eprintln!("skipping PostgreSQL confirmation tests: HATID_TEST_POSTGRES_URL is not set");
            return None;
        };
        let schema = create_postgres_schema(&url).await;
        let options = PgConnectOptions::from_str(&url)
            .expect("valid test PostgreSQL URL")
            .options([("search_path", schema.as_str())]);
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options.clone())
            .await
            .expect("open a PostgreSQL pool on the test schema");
        let store: DynStore = Arc::new(
            PgStore::connect_with(options)
                .await
                .expect("open PostgreSQL store"),
        );
        Some(Self {
            store,
            db: Db::Postgres { pool },
            _dir: None,
        })
    }

    /// The whole stored state as text: every SQLite table, or the device, audit and refresh tables of the schema. A
    /// refusal must leave it unchanged.
    async fn snapshot(&self) -> Vec<String> {
        match &self.db {
            Db::Sqlite { url } => {
                let mut conn = sqlite_conn(url).await;
                sqlite_table_snapshot(&mut conn)
                    .await
                    .into_iter()
                    .flat_map(|(table, rows)| {
                        rows.into_iter().map(move |row| format!("{table}|{row}"))
                    })
                    .collect()
            }
            Db::Postgres { pool } => {
                let mut out = Vec::new();
                for sql in [
                    "SELECT row_to_json(d)::text FROM device_grants d ORDER BY device_code_hash",
                    "SELECT row_to_json(a)::text FROM audit_events a ORDER BY 1",
                    "SELECT row_to_json(r)::text FROM refresh_tokens r ORDER BY 1",
                ] {
                    let rows: Vec<String> = sqlx::query_scalar(sql)
                        .fetch_all(pool)
                        .await
                        .expect("snapshot read");
                    out.extend(rows);
                }
                out
            }
        }
    }

    async fn state(&self, device: &str) -> String {
        let hash = device_code_hash(device);
        match &self.db {
            Db::Sqlite { url } => {
                let mut conn = sqlite_conn(url).await;
                sqlx::query_scalar("SELECT state FROM device_grants WHERE device_code_hash = ?1")
                    .bind(hash.as_str())
                    .fetch_one(&mut conn)
                    .await
                    .expect("the grant row")
            }
            Db::Postgres { pool } => {
                sqlx::query_scalar("SELECT state FROM device_grants WHERE device_code_hash = $1")
                    .bind(hash.as_str())
                    .fetch_one(pool)
                    .await
                    .expect("the grant row")
            }
        }
    }

    async fn present(&self, device: &str) -> bool {
        let hash = device_code_hash(device);
        let count: i64 = match &self.db {
            Db::Sqlite { url } => {
                let mut conn = sqlite_conn(url).await;
                sqlx::query_scalar("SELECT count(*) FROM device_grants WHERE device_code_hash = ?1")
                    .bind(hash.as_str())
                    .fetch_one(&mut conn)
                    .await
                    .expect("count the grant row")
            }
            Db::Postgres { pool } => {
                sqlx::query_scalar("SELECT count(*) FROM device_grants WHERE device_code_hash = $1")
                    .bind(hash.as_str())
                    .fetch_one(pool)
                    .await
                    .expect("count the grant row")
            }
        };
        count == 1
    }

    /// Sets one grant's expiry. A raw fixture, not a wait.
    async fn expire(&self, device: &str, when: OffsetDateTime) {
        let hash = device_code_hash(device);
        match &self.db {
            Db::Sqlite { url } => {
                let mut conn = sqlite_conn(url).await;
                sqlx::query("UPDATE device_grants SET expires_at = ?1 WHERE device_code_hash = ?2")
                    .bind(encode_ts(when))
                    .bind(hash.as_str())
                    .execute(&mut conn)
                    .await
                    .expect("age the grant");
            }
            Db::Postgres { pool } => {
                sqlx::query("UPDATE device_grants SET expires_at = $1 WHERE device_code_hash = $2")
                    .bind(when)
                    .bind(hash.as_str())
                    .execute(pool)
                    .await
                    .expect("age the grant");
            }
        }
    }

    async fn generation(&self, user: &UserId) -> i64 {
        match &self.db {
            Db::Sqlite { url } => {
                let mut conn = sqlite_conn(url).await;
                sqlx::query_scalar("SELECT access_generation FROM users WHERE id = ?1")
                    .bind(user.0.to_string())
                    .fetch_one(&mut conn)
                    .await
                    .expect("the user's generation")
            }
            Db::Postgres { pool } => {
                sqlx::query_scalar("SELECT access_generation FROM users WHERE id = $1")
                    .bind(user.0)
                    .fetch_one(pool)
                    .await
                    .expect("the user's generation")
            }
        }
    }

    /// The public ID and authentication time of a stored session, read back as the store keeps them.
    async fn session_of(&self, hash: &SecretHash) -> Sess {
        match &self.db {
            Db::Sqlite { url } => {
                let mut conn = sqlite_conn(url).await;
                let row =
                    sqlx::query("SELECT public_id, created_at FROM sessions WHERE id_hash = ?1")
                        .bind(hash.as_str())
                        .fetch_one(&mut conn)
                        .await
                        .expect("the session row");
                let public: String = row.get("public_id");
                let created: String = row.get("created_at");
                Sess {
                    hash: hash.clone(),
                    public_id: Uuid::parse_str(&public).expect("a stored public id"),
                    auth_time: decode_ts(&created).expect("a stored authentication time"),
                }
            }
            Db::Postgres { pool } => {
                let row =
                    sqlx::query("SELECT public_id, created_at FROM sessions WHERE id_hash = $1")
                        .bind(hash.as_str())
                        .fetch_one(pool)
                        .await
                        .expect("the session row");
                Sess {
                    hash: hash.clone(),
                    public_id: row.get("public_id"),
                    auth_time: row.get("created_at"),
                }
            }
        }
    }

    /// A live session for `user`, labelled so each one is distinct.
    async fn session(&self, w: &World, user: &UserId, label: &str) -> Sess {
        let hash = SecretHash::of(&format!("hatid:cp3-session:{label}"));
        self.store
            .create_session(SessionRow {
                id_hash: hash.clone(),
                tenant_id: w.tenant.clone(),
                user_id: user.clone(),
                created_at: now(),
                expires_at: now() + Duration::hours(1),
            })
            .await
            .expect("create the session");
        self.session_of(&hash).await
    }

    async fn world(&self, scopes: &serde_json::Value) -> World {
        let tenant = new_tenant(&self.store, "default").await.id;
        let alice = new_user_in(&self.store, &tenant, "alice").await.id;
        let root = new_user_in(&self.store, &tenant, "root").await.id;
        self.store
            .upsert_client(&tenant, app_row(scopes))
            .await
            .expect("register the device client");
        let group = self
            .store
            .ensure_group(&tenant, hatid::ADMINS_GROUP)
            .await
            .expect("the admin group");
        self.store
            .add_member(&group, &root)
            .await
            .expect("the administrator who manages membership");
        World {
            tenant,
            alice,
            root,
            group,
        }
    }

    /// Creates a pending grant for `code` under the device code `device`.
    async fn pending(&self, w: &World, device: &str, code: &str, requested: &str) {
        self.store
            .create_device_grant(
                &w.tenant,
                NewDeviceGrant {
                    device_code_hash: device_code_hash(device),
                    user_code_hash: user_hash(code),
                    client: client_check(),
                    requested_scope: requested.to_owned(),
                },
            )
            .await
            .expect("create the pending grant");
    }

    async fn view(&self, w: &World, code: &str) -> DeviceGrantView {
        self.store
            .device_grant_view(&w.tenant, &user_hash(code))
            .await
            .expect("a view is an outcome")
            .expect("a live pending grant")
    }

    /// A ceremony bound to `view`, `user`, `sess` and the user's current generation, for the display `displayed`.
    async fn ceremony(
        &self,
        view: &DeviceGrantView,
        user: &UserId,
        sess: &Sess,
        displayed: ApprovalVariant,
    ) -> DeviceConfirmation {
        DeviceConfirmation {
            identity: view.identity.clone(),
            client_id: view.client_id.clone(),
            user_id: user.clone(),
            session: sess.hash.clone(),
            session_public_id: sess.public_id,
            auth_time: sess.auth_time,
            generation: self.generation(user).await,
            displayed,
            expires_at: view.expires_at - Duration::minutes(1),
        }
    }

    async fn confirm(
        &self,
        w: &World,
        ceremony: &DeviceConfirmation,
        current: &SecretHash,
        decision: DeviceDecision,
    ) -> DeviceDecisionOutcome {
        self.store
            .confirm_device_grant(&w.tenant, ceremony, current, decision)
            .await
            .expect("a confirmation is an outcome, not an error")
    }

    async fn join(&self, w: &World, user: &UserId) {
        self.store
            .add_member(&w.group, user)
            .await
            .expect("join the admin group");
    }

    async fn leave(&self, w: &World, user: &UserId) {
        self.store
            .set_membership_audited(
                &w.tenant,
                &w.group,
                user,
                false,
                &AdminAuthority {
                    session: None,
                    access: None,
                    admin: w.root.clone(),
                    access_generation: 0,
                },
                audit(&w.root, "group.member.remove"),
            )
            .await
            .expect("remove the member from hatid-admins");
    }

    async fn peek(&self, w: &World, device: &str) -> Option<DeviceIssue> {
        self.store
            .peek_approved_device_grant(&w.tenant, &device_code_hash(device), client_check())
            .await
            .expect("a peek is an outcome")
    }

    async fn poll(&self, w: &World, device: &str, expected: Option<DeviceIssue>) -> DevicePoll {
        self.store
            .poll_device_grant(
                &w.tenant,
                &device_code_hash(device),
                client_check(),
                expected,
                None,
            )
            .await
            .expect("a poll is an outcome")
    }
}

fn assert_outcome(got: &DeviceDecisionOutcome, want: &DeviceDecisionOutcome, what: &str) {
    assert_eq!(got, want, "{what}");
}

/// Which removal lets the old human code's row go before the same code is issued again.
#[derive(Clone, Copy)]
enum Removal {
    /// The client is deleted; its grants go with it through the foreign-key cascade.
    ClientDelete,
    /// The grant expires and is purged after the retention window.
    Purge,
}

/// The same human code is reissued as a genuinely different grant (new device code) after the old one is removed. A
/// ceremony made for the removed grant must refuse for both allow and deny, change nothing, and leave the new grant
/// untouched. The new grant then confirms normally from its own ceremony.
async fn same_code_reissue_refuses_stale_ceremony(h: Harness, removal: Removal) {
    let scopes = json!(["openid", "offline_access"]);
    let w = h.world(&scopes).await;
    let code = "ABCD2345";
    let old_device = "device-cp3-first";
    let new_device = "device-cp3-second";
    h.pending(&w, old_device, code, "openid offline_access")
        .await;
    let sess = h.session(&w, &w.alice, "reissue-live").await;
    let old_view = h.view(&w, code).await;
    let stale = h
        .ceremony(&old_view, &w.alice, &sess, ApprovalVariant::Strict)
        .await;

    match removal {
        Removal::ClientDelete => {
            h.store
                .delete_client_audited(&w.tenant, APP, audit(&w.alice, "client.delete"))
                .await
                .expect("delete the client, which cascades its grants");
            h.store
                .upsert_client(&w.tenant, app_row(&scopes))
                .await
                .expect("register the client again");
        }
        Removal::Purge => {
            h.expire(old_device, now() - Duration::hours(2)).await;
            let purged = h
                .store
                .purge_device_grants(10)
                .await
                .expect("purge the expired grant");
            assert_eq!(purged, 1, "the aged grant is purged");
        }
    }
    assert!(!h.present(old_device).await, "the old grant is gone");

    // The same human code, issued again: a different device code, so a different grant.
    h.pending(&w, new_device, code, "openid offline_access")
        .await;
    let new_view = h.view(&w, code).await;
    assert_ne!(
        new_view.identity, old_view.identity,
        "the reissued code names a genuinely different grant"
    );

    let before = h.snapshot().await;
    assert_outcome(
        &h.confirm(&w, &stale, &sess.hash, DeviceDecision::Approve)
            .await,
        &DeviceDecisionOutcome::Unknown,
        "a stale allow refuses: its grant no longer exists",
    );
    assert_outcome(
        &h.confirm(&w, &stale, &sess.hash, DeviceDecision::Deny)
            .await,
        &DeviceDecisionOutcome::Unknown,
        "a stale deny refuses: its grant no longer exists",
    );
    assert!(
        h.snapshot().await == before,
        "both stale refusals change no row and no audit row"
    );
    assert_eq!(
        h.state(new_device).await,
        "pending",
        "the new grant is untouched"
    );

    let fresh = h
        .ceremony(&new_view, &w.alice, &sess, ApprovalVariant::Strict)
        .await;
    assert_outcome(
        &h.confirm(&w, &fresh, &sess.hash, DeviceDecision::Approve)
            .await,
        &DeviceDecisionOutcome::Approved {
            granted_scope: "openid offline_access".to_owned(),
        },
        "the new grant confirms from its own ceremony",
    );
    assert_eq!(h.state(new_device).await, "approved");
}

/// A ceremony bound to one live session of the user is refused when the request comes from another live session of the
/// same user, for both allow and deny, and nothing changes. The bound session still confirms.
async fn same_user_other_session_is_refused(h: Harness) {
    let w = h.world(&json!(["openid", "offline_access"])).await;
    let code = "ABCD2346";
    let device = "device-cp3-other-session";
    h.pending(&w, device, code, "openid offline_access").await;
    let bound = h.session(&w, &w.alice, "bound").await;
    let other = h.session(&w, &w.alice, "other").await;
    let view = h.view(&w, code).await;
    let ceremony = h
        .ceremony(&view, &w.alice, &bound, ApprovalVariant::Strict)
        .await;

    let before = h.snapshot().await;
    assert_outcome(
        &h.confirm(&w, &ceremony, &other.hash, DeviceDecision::Approve)
            .await,
        &DeviceDecisionOutcome::SessionChanged,
        "a second live session of the same user cannot allow",
    );
    assert_outcome(
        &h.confirm(&w, &ceremony, &other.hash, DeviceDecision::Deny)
            .await,
        &DeviceDecisionOutcome::SessionChanged,
        "a second live session of the same user cannot deny",
    );
    assert!(h.snapshot().await == before, "both refusals change nothing");
    assert_eq!(h.state(device).await, "pending");

    assert_outcome(
        &h.confirm(&w, &ceremony, &bound.hash, DeviceDecision::Approve)
            .await,
        &DeviceDecisionOutcome::Approved {
            granted_scope: "openid offline_access".to_owned(),
        },
        "the bound session allows",
    );
}

/// When the browser shows a pending grant with no eligible scope (the request names only `hatid:admin` and a non-member
/// sees it without that scope), approval is refused and denial is still available.
async fn deny_only_when_no_scope_is_eligible(h: Harness) {
    let w = h.world(&json!(["openid", "offline_access", ADMIN])).await;
    let code = "ABCD2347";
    let device = "device-cp3-deny-only";
    h.pending(&w, device, code, ADMIN).await;
    let sess = h.session(&w, &w.alice, "deny-only").await;
    let view = h.view(&w, code).await;
    let ceremony = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::WithoutAdmin)
        .await;

    let before = h.snapshot().await;
    assert_outcome(
        &h.confirm(
            &w,
            &ceremony,
            &sess.hash,
            DeviceDecision::ApproveWithoutAdmin,
        )
        .await,
        &DeviceDecisionOutcome::ScopeChanged,
        "an empty display is never approved",
    );
    assert!(h.snapshot().await == before, "the refusal changes nothing");
    assert_eq!(h.state(device).await, "pending");
    assert_outcome(
        &h.confirm(&w, &ceremony, &sess.hash, DeviceDecision::Deny)
            .await,
        &DeviceDecisionOutcome::Denied,
        "denial stays available with no eligible scope",
    );
    assert_eq!(h.state(device).await, "denied");
}

/// The ceremony mutations that must each be refused, with the outcome allow gives and the outcome deny gives (`None`:
/// deny is not checked, because deny does not check the generation).
fn binding_mutations(
    base: &DeviceConfirmation,
    view: &DeviceGrantView,
    root: &UserId,
) -> Vec<(
    &'static str,
    DeviceConfirmation,
    DeviceDecisionOutcome,
    Option<DeviceDecisionOutcome>,
)> {
    let session_public = DeviceConfirmation {
        session_public_id: Uuid::new_v4(),
        ..base.clone()
    };
    let auth_time = DeviceConfirmation {
        auth_time: base.auth_time + Duration::seconds(1),
        ..base.clone()
    };
    let other_user = DeviceConfirmation {
        user_id: root.clone(),
        ..base.clone()
    };
    let generation = DeviceConfirmation {
        generation: base.generation + 1,
        ..base.clone()
    };
    let other_client = DeviceConfirmation {
        client_id: "some-other-client".to_owned(),
        ..base.clone()
    };
    let outlives_grant = DeviceConfirmation {
        expires_at: view.expires_at + Duration::minutes(1),
        ..base.clone()
    };
    let expired = DeviceConfirmation {
        expires_at: now() - Duration::seconds(1),
        ..base.clone()
    };
    vec![
        (
            "another session public id",
            session_public,
            DeviceDecisionOutcome::SessionChanged,
            Some(DeviceDecisionOutcome::SessionChanged),
        ),
        (
            "another authentication time",
            auth_time,
            DeviceDecisionOutcome::SessionChanged,
            Some(DeviceDecisionOutcome::SessionChanged),
        ),
        (
            "another owner",
            other_user,
            DeviceDecisionOutcome::SessionChanged,
            Some(DeviceDecisionOutcome::SessionChanged),
        ),
        (
            "a stale generation",
            generation,
            DeviceDecisionOutcome::SessionChanged,
            None,
        ),
        (
            "another client",
            other_client,
            DeviceDecisionOutcome::Unknown,
            Some(DeviceDecisionOutcome::Unknown),
        ),
        (
            "a lifetime past the grant",
            outlives_grant,
            DeviceDecisionOutcome::Unknown,
            Some(DeviceDecisionOutcome::Unknown),
        ),
        (
            "an expired ceremony",
            expired,
            DeviceDecisionOutcome::Expired,
            Some(DeviceDecisionOutcome::Expired),
        ),
    ]
}

/// Every mutation of a ceremony's bound facts is refused with its named outcome and changes nothing, and the unmodified
/// ceremony then confirms. Each row says what allow gives and what deny gives; deny does not check the generation.
async fn ceremony_bindings_and_lifetime_are_enforced(h: Harness) {
    let w = h.world(&json!(["openid", "offline_access"])).await;
    let code = "ABCD2348";
    let device = "device-cp3-bindings";
    h.pending(&w, device, code, "openid offline_access").await;
    let sess = h.session(&w, &w.alice, "bindings").await;
    let view = h.view(&w, code).await;
    let base = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::Strict)
        .await;
    let before = h.snapshot().await;

    let cases = binding_mutations(&base, &view, &w.root);
    for (label, mutated, allow, deny) in cases {
        assert_outcome(
            &h.confirm(&w, &mutated, &sess.hash, DeviceDecision::Approve)
                .await,
            &allow,
            &format!("allow refuses {label}"),
        );
        if let Some(deny) = deny {
            assert_outcome(
                &h.confirm(&w, &mutated, &sess.hash, DeviceDecision::Deny)
                    .await,
                &deny,
                &format!("deny refuses {label}"),
            );
        }
        assert!(h.snapshot().await == before, "{label} changes nothing");
        assert_eq!(
            h.state(device).await,
            "pending",
            "{label} leaves the grant pending"
        );
    }
    assert_outcome(
        &h.confirm(&w, &base, &sess.hash, DeviceDecision::Approve)
            .await,
        &DeviceDecisionOutcome::Approved {
            granted_scope: "openid offline_access".to_owned(),
        },
        "the unmodified ceremony confirms",
    );
}

/// The variant that omits `hatid:admin` approves a non-member's displayed request. It is refused once membership is
/// gained, and the strict variant is refused for the same request. Denial remains available.
async fn without_admin_is_bound_to_display_and_membership(h: Harness) {
    let w = h.world(&json!(["openid", "offline_access", ADMIN])).await;
    let code = "ABCD2349";
    let device = "device-cp3-without-admin";
    h.pending(&w, device, code, REQUEST_ADMIN).await;
    let sess = h.session(&w, &w.alice, "without-admin").await;
    let view = h.view(&w, code).await;

    let displayed = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::WithoutAdmin)
        .await;
    let before = h.snapshot().await;
    assert_outcome(
        &h.confirm(&w, &displayed, &sess.hash, DeviceDecision::Approve)
            .await,
        &DeviceDecisionOutcome::ScopeChanged,
        "strict allow refuses the variant the page displayed",
    );
    assert!(
        h.snapshot().await == before,
        "the strict refusal changes nothing"
    );

    // Membership gained after display: the displayed variant no longer matches what membership produces.
    h.join(&w, &w.alice).await;
    let after_gain = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::WithoutAdmin)
        .await;
    // The join itself writes the membership; the refusal is measured from the state after it.
    let before_refusal = h.snapshot().await;
    assert_outcome(
        &h.confirm(
            &w,
            &after_gain,
            &sess.hash,
            DeviceDecision::ApproveWithoutAdmin,
        )
        .await,
        &DeviceDecisionOutcome::ScopeChanged,
        "a non-member approval after membership gain refuses",
    );
    assert!(
        h.snapshot().await == before_refusal,
        "the membership refusal changes nothing"
    );
    assert_outcome(
        &h.confirm(&w, &after_gain, &sess.hash, DeviceDecision::Deny)
            .await,
        &DeviceDecisionOutcome::Denied,
        "denial remains after membership gain",
    );
    assert_eq!(h.state(device).await, "denied");
}

/// A non-member's displayed request without `hatid:admin` is approved with exactly that scope, and a strict approval of
/// the admin request is refused for the non-member. Then membership is lost and the strict ceremony is refused too.
async fn without_admin_approves_nonmember_and_strict_refuses_after_loss(h: Harness) {
    let w = h.world(&json!(["openid", "offline_access", ADMIN])).await;
    let code = "ABCD2350";
    let device = "device-cp3-approve-nonmember";
    h.pending(&w, device, code, REQUEST_ADMIN).await;
    let sess = h.session(&w, &w.alice, "approve-nonmember").await;
    let view = h.view(&w, code).await;
    let displayed = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::WithoutAdmin)
        .await;
    assert_outcome(
        &h.confirm(
            &w,
            &displayed,
            &sess.hash,
            DeviceDecision::ApproveWithoutAdmin,
        )
        .await,
        &DeviceDecisionOutcome::Approved {
            granted_scope: "openid offline_access".to_owned(),
        },
        "a non-member approves the displayed variant only",
    );
    assert_eq!(h.state(device).await, "approved");

    // A second grant: a member approves strictly, then loses membership before the strict decision.
    let code2 = "ABCD2351";
    let device2 = "device-cp3-strict-loss";
    h.join(&w, &w.alice).await;
    h.pending(&w, device2, code2, REQUEST_ADMIN).await;
    let view2 = h.view(&w, code2).await;
    h.leave(&w, &w.alice).await;
    let strict = h
        .ceremony(&view2, &w.alice, &sess, ApprovalVariant::Strict)
        .await;
    let before = h.snapshot().await;
    assert_outcome(
        &h.confirm(&w, &strict, &sess.hash, DeviceDecision::Approve)
            .await,
        &DeviceDecisionOutcome::ScopeChanged,
        "strict allow refuses after membership is lost",
    );
    assert!(
        h.snapshot().await == before,
        "the loss refusal changes nothing"
    );
    assert_eq!(h.state(device2).await, "pending");
}

/// Registration is re-checked under the lock: dropping any requested scope (including `hatid:admin` for the variant that
/// omits it) refuses approval, while denial still works.
async fn dropped_registration_refuses_approval(h: Harness) {
    let w = h.world(&json!(["openid", "offline_access", ADMIN])).await;
    let code = "ABCD2352";
    let device = "device-cp3-registration";
    h.pending(&w, device, code, REQUEST_ADMIN).await;
    let sess = h.session(&w, &w.alice, "registration").await;
    let view = h.view(&w, code).await;
    let displayed = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::WithoutAdmin)
        .await;

    h.store
        .upsert_client(&w.tenant, app_row(&json!(["openid", "offline_access"])))
        .await
        .expect("drop hatid:admin from the registration");
    assert_outcome(
        &h.confirm(
            &w,
            &displayed,
            &sess.hash,
            DeviceDecision::ApproveWithoutAdmin,
        )
        .await,
        &DeviceDecisionOutcome::ScopeChanged,
        "a dropped admin registration refuses the variant that omits it",
    );

    h.store
        .upsert_client(&w.tenant, app_row(&json!(["openid", ADMIN])))
        .await
        .expect("drop offline_access from the registration");
    assert_outcome(
        &h.confirm(
            &w,
            &displayed,
            &sess.hash,
            DeviceDecision::ApproveWithoutAdmin,
        )
        .await,
        &DeviceDecisionOutcome::ScopeChanged,
        "a dropped requested scope refuses approval",
    );
    assert_outcome(
        &h.confirm(&w, &displayed, &sess.hash, DeviceDecision::Deny)
            .await,
        &DeviceDecisionOutcome::Denied,
        "denial works after registration changes",
    );
}

/// A request naming only `hatid:admin` has no effective scope once the admin scope is omitted: approval is refused.
async fn admin_only_request_has_no_nonmember_variant(h: Harness) {
    let w = h.world(&json!(["openid", "offline_access", ADMIN])).await;
    let code = "ABCD2353";
    let device = "device-cp3-admin-only";
    h.pending(&w, device, code, ADMIN).await;
    let sess = h.session(&w, &w.alice, "admin-only").await;
    let view = h.view(&w, code).await;
    let displayed = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::WithoutAdmin)
        .await;
    assert_outcome(
        &h.confirm(
            &w,
            &displayed,
            &sess.hash,
            DeviceDecision::ApproveWithoutAdmin,
        )
        .await,
        &DeviceDecisionOutcome::ScopeChanged,
        "an admin-only request has no scope to approve",
    );
    assert_eq!(h.state(device).await, "pending");
}

/// The poll after a non-member's `hatid:admin`-omitting approval refuses when membership is gained. The proof, the
/// peek, the poll and every table are checked.
async fn poll_refuses_membership_gain_after_without_admin(h: Harness) {
    let w = h.world(&json!(["openid", ADMIN, "offline_access"])).await;
    let code = "ABCD2354";
    let device = "device-cp3-poll-gain";
    h.pending(&w, device, code, "openid hatid:admin").await;
    let sess = h.session(&w, &w.alice, "poll-gain").await;
    let view = h.view(&w, code).await;
    let displayed = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::WithoutAdmin)
        .await;
    assert_outcome(
        &h.confirm(
            &w,
            &displayed,
            &sess.hash,
            DeviceDecision::ApproveWithoutAdmin,
        )
        .await,
        &DeviceDecisionOutcome::Approved {
            granted_scope: "openid".to_owned(),
        },
        "the non-member approval",
    );
    let proof = h.peek(&w, device).await.expect("a peek before the drift");
    h.join(&w, &w.alice).await;
    assert_eq!(
        h.peek(&w, device).await,
        None,
        "a drifted approval is not peekable"
    );
    let before = h.snapshot().await;
    assert_eq!(
        h.poll(&w, device, Some(proof)).await,
        DevicePoll::InvalidScope,
        "membership gain after a non-member approval refuses at poll"
    );
    assert!(
        h.snapshot().await == before,
        "the poll refusal writes nothing"
    );
    assert_eq!(h.state(device).await, "approved");
}

/// The poll after a strict admin approval refuses when membership is lost.
async fn poll_refuses_membership_loss_after_strict_admin(h: Harness) {
    let w = h.world(&json!(["openid", ADMIN, "offline_access"])).await;
    let code = "ABCD2355";
    let device = "device-cp3-poll-loss";
    h.join(&w, &w.alice).await;
    h.pending(&w, device, code, "openid hatid:admin").await;
    let sess = h.session(&w, &w.alice, "poll-loss").await;
    let view = h.view(&w, code).await;
    let strict = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::Strict)
        .await;
    assert_outcome(
        &h.confirm(&w, &strict, &sess.hash, DeviceDecision::Approve)
            .await,
        &DeviceDecisionOutcome::Approved {
            granted_scope: "openid hatid:admin".to_owned(),
        },
        "the member's strict approval",
    );
    let proof = h.peek(&w, device).await.expect("a peek before the drift");
    h.leave(&w, &w.alice).await;
    assert_eq!(
        h.peek(&w, device).await,
        None,
        "a drifted approval is not peekable"
    );
    let before = h.snapshot().await;
    assert_eq!(
        h.poll(&w, device, Some(proof)).await,
        DevicePoll::InvalidScope,
        "membership loss after a strict admin approval refuses at poll"
    );
    assert!(
        h.snapshot().await == before,
        "the poll refusal writes nothing"
    );
}

/// The legacy typed decision refuses the variant that omits `hatid:admin`, and the outputs of the view and the ceremony
/// hold no hash or session identifier.
async fn legacy_refuses_without_admin_and_debug_is_redacted(h: Harness) {
    let w = h.world(&json!(["openid", "offline_access", ADMIN])).await;
    let code = "ABCD2356";
    let device = "device-cp3-legacy";
    h.pending(&w, device, code, REQUEST_ADMIN).await;
    let sess = h.session(&w, &w.alice, "legacy").await;
    let view = h.view(&w, code).await;
    let generation = h.generation(&w.alice).await;
    let before = h.snapshot().await;
    let err = h
        .store
        .decide_device_grant(
            &w.tenant,
            &user_hash(code),
            &sess.hash,
            generation,
            DeviceDecision::ApproveWithoutAdmin,
        )
        .await
        .expect_err("the legacy decision refuses the variant that omits hatid:admin");
    match err {
        StoreError::Conflict(text) => assert_eq!(text, DEVICE_CONFIRMATION_REQUIRED),
        other => panic!("expected the named conflict, got {other:?}"),
    }
    assert!(h.snapshot().await == before, "the refusal writes nothing");

    let ceremony = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::WithoutAdmin)
        .await;
    let view_debug = format!("{view:?}");
    let ceremony_debug = format!("{ceremony:?}");
    let device_hash = view.identity.device_code_hash().as_str();
    assert!(
        !view_debug.contains(device_hash),
        "the view's Debug holds no device hash"
    );
    assert!(
        !ceremony_debug.contains(device_hash),
        "the ceremony's Debug holds no device hash"
    );
    assert!(
        !ceremony_debug.contains(sess.hash.as_str()),
        "the ceremony's Debug holds no session hash"
    );
    assert!(
        !ceremony_debug.contains(&sess.public_id.to_string()),
        "the ceremony's Debug holds no session public id"
    );
}

/// A decision that already happened is not repeated: after an approval, allow, deny and allow again are `NotPending`.
async fn replay_after_decision_is_not_pending(h: Harness) {
    let w = h.world(&json!(["openid", "offline_access"])).await;
    let code = "ABCD2357";
    let device = "device-cp3-replay";
    h.pending(&w, device, code, "openid offline_access").await;
    let sess = h.session(&w, &w.alice, "replay").await;
    let view = h.view(&w, code).await;
    let ceremony = h
        .ceremony(&view, &w.alice, &sess, ApprovalVariant::Strict)
        .await;
    assert_outcome(
        &h.confirm(&w, &ceremony, &sess.hash, DeviceDecision::Approve)
            .await,
        &DeviceDecisionOutcome::Approved {
            granted_scope: "openid offline_access".to_owned(),
        },
        "the first decision",
    );
    let after = h.snapshot().await;
    for decision in [DeviceDecision::Deny, DeviceDecision::Approve] {
        assert_outcome(
            &h.confirm(&w, &ceremony, &sess.hash, decision).await,
            &DeviceDecisionOutcome::NotPending,
            "a repeat decision",
        );
    }
    assert!(h.snapshot().await == after, "repeats change nothing");
}

macro_rules! both_engines {
    ($($name:ident),+ $(,)?) => {
        mod sqlite_engine {
            use super::*;
            $(
                #[tokio::test]
                async fn $name() {
                    super::$name(Harness::sqlite().await).await;
                }
            )+
        }
        mod postgres_engine {
            use super::*;
            $(
                #[tokio::test]
                async fn $name() {
                    let Some(h) = Harness::postgres().await else {
                        return;
                    };
                    super::$name(h).await;
                }
            )+
        }
    };
}

both_engines!(
    same_code_reissue_after_client_delete_refuses_stale_ceremony,
    same_code_reissue_after_purge_refuses_stale_ceremony,
    same_user_other_session_is_refused,
    deny_only_when_no_scope_is_eligible,
    ceremony_bindings_and_lifetime_are_enforced,
    without_admin_is_bound_to_display_and_membership,
    without_admin_approves_nonmember_and_strict_refuses_after_loss,
    dropped_registration_refuses_approval,
    admin_only_request_has_no_nonmember_variant,
    poll_refuses_membership_gain_after_without_admin,
    poll_refuses_membership_loss_after_strict_admin,
    legacy_refuses_without_admin_and_debug_is_redacted,
    replay_after_decision_is_not_pending,
);

async fn same_code_reissue_after_client_delete_refuses_stale_ceremony(h: Harness) {
    same_code_reissue_refuses_stale_ceremony(h, Removal::ClientDelete).await;
}

async fn same_code_reissue_after_purge_refuses_stale_ceremony(h: Harness) {
    same_code_reissue_refuses_stale_ceremony(h, Removal::Purge).await;
}
