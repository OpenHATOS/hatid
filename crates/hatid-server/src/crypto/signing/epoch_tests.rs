//! Issuer-epoch tests: the `hatid_issuer_epoch` header that [`KeyService::with_issuer_epoch`] writes and
//! checks. Every token is a legitimate one signed with the tenant's stored key. Each refusal is therefore a
//! refusal of a real token whose header does not match, never a forgery. All tokens are signed at the same
//! instant, so only the epoch separates them.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::TenantId;
use jsonwebtoken::Header;
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::crypto::key_material::{self, NewKeyMaterial, SigningAlg};
use crate::crypto::master_key::MasterKey;
use crate::store::{DynStore, SigningKeyRow, connect};

use super::{KeyService, Keyring, nanos_as_seconds, slot};

const ISSUER: &str = "https://id.example";
const AUDIENCE: &str = "hatid-cli";
const HEADER: &str = "hatid_issuer_epoch";

/// The epochs of three successive issuer changes: A, then B, then A again. Each change makes a new epoch.
// Each contains hex letters, so its uppercase form differs from its canonical text.
const EPOCH_1: Uuid = Uuid::from_u128(0x1a2b_3c4d_5e6f_4a1b_8c2d_3e4f_5a6b_7c8d);
const EPOCH_2: Uuid = Uuid::from_u128(0x2b3c_4d5e_6f70_4b2c_9d3e_4f5a_6b7c_8d9e);
const EPOCH_3: Uuid = Uuid::from_u128(0x3c4d_5e6f_7081_4c3d_8e4f_5a6b_7c8d_9e0f);

/// How a token is used: as an access token (ES256 only) or as a logout hint.
#[derive(Clone, Copy)]
enum Use {
    Access,
    Hint,
}

/// Every algorithm and use that the epoch check covers.
const CASES: [(SigningAlg, Use); 3] = [
    (SigningAlg::Es256, Use::Access),
    (SigningAlg::Es256, Use::Hint),
    (SigningAlg::Rs256, Use::Hint),
];

/// The instant `minutes` after a fixed base. The token's `exp` is 10 minutes after the base.
fn at(minutes: i64) -> OffsetDateTime {
    datetime!(2030-01-01 00:00 UTC) + Duration::minutes(minutes)
}

fn secs(instant: OffsetDateTime) -> f64 {
    nanos_as_seconds(instant.unix_timestamp_nanos())
}

/// When the stored keys became active: a day before now, so every snapshot, including one read through the
/// current clock, sees them signing.
fn activated() -> OffsetDateTime {
    OffsetDateTime::now_utc() - Duration::days(1)
}

struct World {
    _dir: TempDir,
    store: DynStore,
    master: Arc<MasterKey>,
    tenant: TenantId,
}

async fn world() -> World {
    let dir = tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store = connect(&url).await.expect("open store");
    let master = MasterKey::load_or_create(dir.path(), None).expect("master key");
    let tenant = store
        .create_tenant("default", ISSUER)
        .await
        .expect("tenant")
        .id;
    World {
        _dir: dir,
        store,
        master: Arc::new(master),
        tenant,
    }
}

/// One ES256 and one RS256 key, both active, so every algorithm has a signer.
async fn with_both_keys() -> World {
    let w = world().await;
    for alg in [SigningAlg::Es256, SigningAlg::Rs256] {
        let material: NewKeyMaterial =
            key_material::generate(alg, &w.master).expect("generated key");
        let row = SigningKeyRow {
            kid: material.kid,
            tenant_id: w.tenant.clone(),
            alg: material.alg.as_str().to_owned(),
            sealed_private_key: material.sealed_private_key,
            public_jwk_json: material.public_jwk_json,
            created_at: activated(),
            activate_at: activated(),
            retired_at: None,
            sealed_public_jwk: Some(material.sealed_public_jwk),
        };
        w.store.add_signing_key(row).await.expect("store key");
    }
    w
}

fn service(w: &World, epoch: Option<Uuid>) -> KeyService {
    KeyService::new(w.store.clone(), w.master.clone(), w.tenant.clone()).with_issuer_epoch(epoch)
}

/// The snapshot a request reads, configured with `epoch`.
async fn snapshot(w: &World, epoch: Option<Uuid>) -> Keyring {
    service(w, epoch)
        .read_at(at(1))
        .await
        .expect("snapshot reads")
}

fn claims() -> Value {
    json!({ "iss": ISSUER, "aud": AUDIENCE, "sub": "user-1", "exp": at(10).unix_timestamp() })
}

/// A header edit, applied before signing.
type Edit = dyn Fn(&mut Header);

fn keep(_: &mut Header) {}

/// The header value `value` under the epoch name.
fn set(value: Value) -> impl Fn(&mut Header) {
    move |header: &mut Header| header.extras.insert(HEADER, value.clone())
}

/// Signs the claims with the tenant key that `ring` signs with for `alg`. The header is what a server
/// writes, with `edit` applied. Only the tenant's own key and its own `kid` are used.
fn mint(ring: &Keyring, alg: SigningAlg, edit: &Edit) -> String {
    let index = ring.signers[slot(alg)].expect("the snapshot has a signer for this algorithm");
    let held = &ring.keys[index];
    let private = held
        .private
        .as_ref()
        .expect("a snapshot signer holds its private key");
    let mut header = Header::new(alg.jws());
    header.kid = Some(held.public.kid().to_owned());
    edit(&mut header);
    jsonwebtoken::encode(&header, &claims(), private.encoding()).expect("token encodes")
}

/// The token a server issues for `alg`, through the production signing path.
fn issued(ring: &Keyring, alg: SigningAlg) -> String {
    ring.sign_at(&claims(), at(1), alg)
        .expect("production token")
}

fn admitted(ring: &Keyring, token: &str, usage: Use) -> bool {
    match usage {
        Use::Access => ring
            .verify_at::<Value>(token, ISSUER, Some(AUDIENCE), secs(at(1)))
            .is_ok(),
        Use::Hint => ring.verify_id_hint(token, ISSUER).is_ok(),
    }
}

fn epoch_in_header(token: &str) -> Option<Value> {
    jsonwebtoken::decode_header(token)
        .expect("header decodes")
        .extras
        .inner()
        .get(HEADER)
        .cloned()
}

/// Rewrites the header segment of `token` and keeps its payload and signature, so the signature no longer
/// covers the header.
fn with_rewritten_header(token: &str, edit: impl FnOnce(&mut Value)) -> String {
    let mut parts = token.split('.');
    let header_part = parts.next().expect("header segment");
    let payload = parts.next().expect("payload segment");
    let signature = parts.next().expect("signature segment");
    let bytes = URL_SAFE_NO_PAD
        .decode(header_part)
        .expect("header is base64url");
    let mut header: Value = serde_json::from_slice(&bytes).expect("header is JSON");
    edit(&mut header);
    format!(
        "{}.{payload}.{signature}",
        URL_SAFE_NO_PAD.encode(header.to_string())
    )
}

/// Values an epoch header may hold that are not the canonical text of `epoch`, and the same text in forms
/// that a lenient parser would accept.
fn wrong_values(epoch: Uuid) -> Vec<(&'static str, Value)> {
    let text = epoch.to_string();
    vec![
        ("null", Value::Null),
        ("empty string", json!("")),
        ("not a UUID", json!("not-a-uuid")),
        ("another epoch", json!(EPOCH_2.to_string())),
        ("uppercase", json!(text.to_uppercase())),
        ("simple form", json!(epoch.simple().to_string())),
        ("urn form", json!(epoch.urn().to_string())),
        ("braced form", json!(epoch.braced().to_string())),
        ("leading space", json!(format!(" {text}"))),
        ("trailing space", json!(format!("{text} "))),
        ("number", json!(1)),
        ("boolean", json!(true)),
        ("array", json!([text])),
        ("object", json!({ "value": text })),
    ]
}

#[tokio::test]
async fn legitimate_tokens_of_both_algorithms_carry_the_epoch_and_verify() {
    let w = with_both_keys().await;
    let ring = snapshot(&w, Some(EPOCH_1)).await;

    for alg in [SigningAlg::Es256, SigningAlg::Rs256] {
        let token = issued(&ring, alg);
        assert_eq!(
            epoch_in_header(&token),
            Some(Value::String(EPOCH_1.to_string())),
            "the header carries the canonical epoch"
        );
        assert!(
            jsonwebtoken::decode_header(&token)
                .expect("header decodes")
                .crit
                .is_none(),
            "the epoch header is not critical"
        );
    }
    for (alg, usage) in CASES {
        assert!(
            admitted(&ring, &issued(&ring, alg), usage),
            "a token issued under the epoch is accepted for its use"
        );
    }
}

#[tokio::test]
async fn a_legacy_snapshot_writes_no_epoch_and_accepts_its_own_tokens() {
    let w = with_both_keys().await;
    let ring = snapshot(&w, None).await;

    for (alg, usage) in CASES {
        let token = issued(&ring, alg);
        assert!(
            epoch_in_header(&token).is_none(),
            "a legacy token has no epoch header"
        );
        assert!(
            admitted(&ring, &token, usage),
            "a legacy token is accepted by the legacy snapshot"
        );
    }
}

#[tokio::test]
async fn the_claims_and_kid_do_not_depend_on_the_epoch() {
    let w = with_both_keys().await;
    let legacy = snapshot(&w, None).await;
    let epoch = snapshot(&w, Some(EPOCH_1)).await;

    let plain = issued(&legacy, SigningAlg::Es256);
    let migrated = issued(&epoch, SigningAlg::Es256);
    let payload = |token: &str| token.split('.').nth(1).expect("payload segment").to_owned();
    assert_eq!(
        payload(&plain),
        payload(&migrated),
        "the payload bytes are unchanged"
    );
    assert_eq!(
        jsonwebtoken::decode_header(&plain).expect("header").kid,
        jsonwebtoken::decode_header(&migrated).expect("header").kid,
        "the kid is unchanged"
    );
}

#[tokio::test]
async fn the_epoch_is_off_by_default_and_every_keyring_carries_the_configured_one() {
    let w = with_both_keys().await;
    let default = KeyService::new(w.store.clone(), w.master.clone(), w.tenant.clone());
    assert_eq!(
        default.current().await.expect("current").issuer_epoch,
        None,
        "the default is no epoch"
    );
    assert_eq!(
        service(&w, Some(EPOCH_1))
            .with_issuer_epoch(None)
            .current()
            .await
            .expect("current")
            .issuer_epoch,
        None,
        "a later None turns the epoch off"
    );

    let svc = service(&w, Some(EPOCH_1));
    let cold = svc.current().await.expect("current, cold cache");
    let warm = svc.current().await.expect("current, warm cache");
    let signing = svc.for_signing().await.expect("for_signing");
    assert_eq!(
        cold.issuer_epoch,
        Some(EPOCH_1),
        "a cold read is configured"
    );
    assert_eq!(
        warm.issuer_epoch,
        Some(EPOCH_1),
        "a cached read is configured"
    );
    assert_eq!(
        signing.issuer_epoch,
        Some(EPOCH_1),
        "a signing read is configured"
    );
    let token = signing
        .sign(&claims())
        .expect("token from the signing read");
    assert!(
        epoch_in_header(&token).is_some(),
        "a token signed from the signing read carries the epoch"
    );
}

#[tokio::test]
async fn an_a_b_a_sequence_refuses_every_token_from_another_epoch() {
    // Pre-migration, then A (epoch 1), B (epoch 2), and A again (epoch 3). Same keys throughout.
    let w = with_both_keys().await;
    let snapshots = [
        snapshot(&w, None).await,
        snapshot(&w, Some(EPOCH_1)).await,
        snapshot(&w, Some(EPOCH_2)).await,
        snapshot(&w, Some(EPOCH_3)).await,
    ];
    let issued_by: Vec<Vec<String>> = snapshots
        .iter()
        .map(|ring| CASES.iter().map(|(alg, _)| issued(ring, *alg)).collect())
        .collect();

    for (verifier_index, verifier) in snapshots.iter().enumerate() {
        for (issuer_index, tokens) in issued_by.iter().enumerate() {
            for (case, (_, usage)) in CASES.iter().enumerate() {
                assert_eq!(
                    admitted(verifier, &tokens[case], *usage),
                    verifier_index == issuer_index,
                    "a token is accepted only by the snapshot of its own epoch"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_missing_epoch_is_refused_by_an_epoch_keyring() {
    let w = with_both_keys().await;
    let legacy = snapshot(&w, None).await;
    let epoch = snapshot(&w, Some(EPOCH_1)).await;
    for (alg, usage) in CASES {
        let token = mint(&legacy, alg, &keep);
        assert!(
            admitted(&legacy, &token, usage),
            "the control token verifies under the legacy snapshot"
        );
        assert!(
            !admitted(&epoch, &token, usage),
            "a token without the epoch header is refused once an epoch is set"
        );
    }
}

#[tokio::test]
async fn an_epoch_keyring_refuses_every_other_header_value() {
    let w = with_both_keys().await;
    let epoch = snapshot(&w, Some(EPOCH_1)).await;
    for (alg, usage) in CASES {
        assert!(
            admitted(&epoch, &issued(&epoch, alg), usage),
            "the control token verifies"
        );
    }
    for (name, value) in wrong_values(EPOCH_1) {
        assert_ne!(
            value,
            json!(EPOCH_1.to_string()),
            "every wrong value differs from the canonical text: {name}"
        );
        let edit = set(value);
        for (alg, usage) in CASES {
            let token = mint(&epoch, alg, &edit);
            assert!(
                !admitted(&epoch, &token, usage),
                "an epoch header that is not the exact canonical epoch is refused: {name}"
            );
        }
    }
}

#[tokio::test]
async fn a_legacy_keyring_refuses_any_epoch_header_even_a_null_one() {
    let w = with_both_keys().await;
    let legacy = snapshot(&w, None).await;
    let mut values = wrong_values(EPOCH_1);
    values.push(("the epoch itself", json!(EPOCH_1.to_string())));
    for (_name, value) in values {
        let edit = set(value);
        for (alg, usage) in CASES {
            let token = mint(&legacy, alg, &edit);
            assert!(
                !admitted(&legacy, &token, usage),
                "a legacy snapshot accepts only a token with no epoch header"
            );
        }
    }
}

#[tokio::test]
async fn the_epoch_header_is_covered_by_the_signature() {
    let w = with_both_keys().await;
    let epoch = snapshot(&w, Some(EPOCH_1)).await;
    let token = issued(&epoch, SigningAlg::Es256);
    assert!(
        admitted(&epoch, &token, Use::Access),
        "the control token verifies"
    );

    let reassigned =
        with_rewritten_header(&token, |header| header[HEADER] = json!(EPOCH_2.to_string()));
    let removed = with_rewritten_header(&token, |header| {
        header
            .as_object_mut()
            .expect("header object")
            .remove(HEADER);
    });
    for forged in [reassigned, removed] {
        assert!(
            !admitted(&epoch, &forged, Use::Access),
            "a header edited after signing fails the signature"
        );
        assert!(
            !admitted(&epoch, &forged, Use::Hint),
            "a header edited after signing fails the signature as a hint"
        );
    }
}
