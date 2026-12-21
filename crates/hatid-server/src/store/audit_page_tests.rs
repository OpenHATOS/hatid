//! Bounded audit reads (issue #18): `Store::list_audit_page` on both engines. The store API stamps every event
//! with the current time, so the ties and time boundaries these tests need are written straight to the table,
//! with the columns the store writes. Every seeded time is a fixed instant in 2000, earlier than any `now()` the
//! store stamps, so an append made through the store API is always later than the seeded events.

use std::str::FromStr;
use std::sync::Arc;

use hatid::{TenantId, UserId};
use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use sqlx::{PgPool, Row, SqlitePool};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::contract_tests::{create_postgres_schema, new_tenant, new_user_in};
use super::{
    AUDIT_PAGE_DEFAULT, AuditCursor, AuditFilter, AuditLimit, AuditPage, AuditQuery,
    AuditQueryError, AuditRow, DynStore, audit_page_from,
};

/// A database under test, with the raw handle the fixtures write through.
#[derive(Clone)]
enum Db {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

/// One event written at a chosen time. Its ID is chosen, not random, because the ordering under test depends
/// on it.
#[derive(Clone)]
struct Seed {
    id: Uuid,
    tenant: TenantId,
    at: OffsetDateTime,
    actor: Option<UserId>,
    action: &'static str,
}

impl Db {
    /// Writes the events with the same columns the store writes. The detail is the fixed empty object.
    async fn seed(&self, rows: &[Seed]) {
        for row in rows {
            match self {
                Db::Sqlite(pool) => sqlx::query(
                    "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
                     VALUES (?1, ?2, ?3, ?4, ?5, '{}')",
                )
                .bind(row.id.to_string())
                .bind(row.tenant.0.to_string())
                .bind(super::sqlite::encode_ts(row.at))
                .bind(row.actor.as_ref().map(|user| user.0.to_string()))
                .bind(row.action)
                .execute(pool)
                .await
                .map(|_| ()),
                Db::Postgres(pool) => sqlx::query(
                    "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
                     VALUES ($1, $2, $3, $4, $5, '{}')",
                )
                .bind(row.id)
                .bind(row.tenant.0)
                .bind(row.at)
                .bind(row.actor.as_ref().map(|user| user.0))
                .bind(row.action)
                .execute(pool)
                .await
                .map(|_| ()),
            }
            .expect("seed an audit event");
        }
    }
}

/// The fixture instant `micros` after the start of the timeline. The timeline starts in 2000.
fn at(micros: i64) -> OffsetDateTime {
    datetime!(2000-01-01 00:00:00 UTC) + Duration::microseconds(micros)
}

fn uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn seed(
    n: u128,
    tenant: &TenantId,
    micros: i64,
    actor: Option<&UserId>,
    action: &'static str,
) -> Seed {
    Seed {
        id: uuid(n),
        tenant: tenant.clone(),
        at: at(micros),
        actor: actor.cloned(),
        action,
    }
}

fn ids(events: &[AuditRow]) -> Vec<Uuid> {
    events.iter().map(|event| event.id).collect()
}

/// Reads one page of `tenant`'s events. The inputs are valid by construction in these tests.
async fn page(
    store: &DynStore,
    tenant: &TenantId,
    filter: AuditFilter,
    after: Option<AuditCursor>,
    limit: u32,
) -> AuditPage {
    let limit = AuditLimit::new(limit).expect("a valid page size");
    let query = AuditQuery::new(filter, after, limit).expect("valid filters");
    store
        .list_audit_page(tenant, &query)
        .await
        .expect("read an audit page")
}

/// Follows every next cursor from the start and returns the event IDs in the order the pages gave them.
/// Each page holds at most `limit` events, and a page with a next cursor is never empty.
async fn walk(store: &DynStore, tenant: &TenantId, filter: &AuditFilter, limit: u32) -> Vec<Uuid> {
    let mut seen = Vec::new();
    let mut after = None;
    for _ in 0..1_000 {
        let current = page(store, tenant, filter.clone(), after.clone(), limit).await;
        assert!(
            current.events.len() <= limit as usize,
            "a page holds at most its page size"
        );
        seen.extend(ids(&current.events));
        match current.next {
            Some(cursor) => {
                assert!(
                    !current.events.is_empty(),
                    "a page with a next cursor has events"
                );
                after = Some(cursor);
            }
            None => return seen,
        }
    }
    panic!("the traversal did not end");
}

async fn sqlite_fixture() -> Option<(DynStore, Db)> {
    let concrete = super::sqlite::SqliteStore::in_memory()
        .await
        .expect("open in-memory SQLite");
    let pool = concrete.pool_for_tests().clone();
    Some((Arc::new(concrete), Db::Sqlite(pool)))
}

async fn postgres_fixture() -> Option<(DynStore, Db)> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL audit page tests: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let concrete = super::postgres::PgStore::connect_with(options)
        .await
        .expect("open PostgreSQL store");
    let pool = concrete.pool_for_tests().clone();
    Some((Arc::new(concrete), Db::Postgres(pool)))
}

/// Ties at one time come back in ID order, and an earlier time comes first whatever its ID. The seeds are
/// written out of ID order, so the order comes from the sort and not from insertion.
async fn page_orders_by_time_then_id(store: DynStore, db: Db) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await.id;
    db.seed(&[
        seed(0x30, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x10, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x20, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x90, &tenant.id, -1, Some(&alice), "user.signin"),
        seed(0x05, &tenant.id, 1, Some(&alice), "user.signin"),
    ])
    .await;

    let whole = page(&store, &tenant.id, AuditFilter::default(), None, 200).await;
    assert_eq!(
        ids(&whole.events),
        vec![uuid(0x90), uuid(0x10), uuid(0x20), uuid(0x30), uuid(0x05)],
        "events are ordered by time, then by ID"
    );
    assert!(whole.next.is_none(), "one page holds every event");
}

/// Walking with several page sizes returns each event once, in the same order as one full page. A page that
/// holds exactly the remaining events has no next cursor.
async fn page_walks_every_event_once(store: DynStore, db: Db) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await.id;
    db.seed(&[
        seed(0x42, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x41, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x40, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x10, &tenant.id, 1000, Some(&alice), "user.signin"),
        seed(0x11, &tenant.id, 1000, Some(&alice), "user.signin"),
        seed(0x20, &tenant.id, 2000, Some(&alice), "user.signin"),
        seed(0x21, &tenant.id, 2000, Some(&alice), "user.signin"),
    ])
    .await;
    let expected = vec![
        uuid(0x40),
        uuid(0x41),
        uuid(0x42),
        uuid(0x10),
        uuid(0x11),
        uuid(0x20),
        uuid(0x21),
    ];
    let filter = AuditFilter::default();

    let first = page(&store, &tenant.id, filter.clone(), None, 3).await;
    assert_eq!(
        ids(&first.events),
        expected[..3].to_vec(),
        "the first page is the first three events"
    );
    assert!(
        first.next.is_some(),
        "more events follow the first page, so it has a next cursor"
    );

    let full = page(&store, &tenant.id, filter.clone(), None, 7).await;
    assert_eq!(
        ids(&full.events),
        expected,
        "one page of seven holds every event"
    );
    assert!(
        full.next.is_none(),
        "a page that holds every event has no next cursor"
    );

    assert_eq!(walk(&store, &tenant.id, &filter, 3).await, expected);
    assert_eq!(walk(&store, &tenant.id, &filter, 2).await, expected);
}

/// An empty tenant yields an empty page. Filters that match nothing yield empty pages too. A null-actor event
/// is returned without an actor filter and by its action, and an actor filter never matches it.
async fn page_empty_and_null_actor_filters(store: DynStore, db: Db) {
    let tenant = new_tenant(&store, "default").await;
    let empty = new_tenant(&store, "empty").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await.id;
    db.seed(&[
        seed(0x10, &tenant.id, 0, None, "admin.bootstrap"),
        seed(0x20, &tenant.id, 1000, Some(&alice), "user.signin"),
    ])
    .await;
    let no_such_user = UserId(uuid(0xdead));
    let by_actor = |actor: UserId| AuditFilter {
        actor: Some(actor),
        ..Default::default()
    };

    let none = page(&store, &empty.id, AuditFilter::default(), None, 50).await;
    assert!(none.events.is_empty(), "an empty tenant has no events");
    assert!(none.next.is_none(), "an empty tenant has no next cursor");

    let unfiltered = page(&store, &tenant.id, AuditFilter::default(), None, 50).await;
    assert_eq!(
        ids(&unfiltered.events),
        vec![uuid(0x10), uuid(0x20)],
        "a null-actor event is returned when no actor is filtered"
    );

    let by_action = AuditFilter {
        action: Some("admin.bootstrap".to_owned()),
        ..Default::default()
    };
    let null_by_action = page(&store, &tenant.id, by_action, None, 50).await;
    assert_eq!(
        ids(&null_by_action.events),
        vec![uuid(0x10)],
        "a null-actor event matches its action"
    );

    let alice_only = page(&store, &tenant.id, by_actor(alice.clone()), None, 50).await;
    assert_eq!(
        ids(&alice_only.events),
        vec![uuid(0x20)],
        "an actor filter does not match the null-actor event"
    );

    let unknown = page(&store, &tenant.id, by_actor(no_such_user), None, 50).await;
    assert!(
        unknown.events.is_empty(),
        "an actor with no events matches nothing"
    );

    let no_action = AuditFilter {
        action: Some("no.such.action".to_owned()),
        ..Default::default()
    };
    let unknown_action = page(&store, &tenant.id, no_action, None, 50).await;
    assert!(
        unknown_action.events.is_empty(),
        "an action with no events matches nothing"
    );

    let conflicting = AuditFilter {
        actor: Some(alice),
        action: Some("admin.bootstrap".to_owned()),
        ..Default::default()
    };
    let none_combined = page(&store, &tenant.id, conflicting, None, 50).await;
    assert!(
        none_combined.events.is_empty(),
        "filters that no event satisfies together match nothing"
    );
}

/// `from` is inclusive and `to` is exclusive. A zero-width range is empty.
async fn page_time_bounds_are_from_inclusive_to_exclusive(store: DynStore, db: Db) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await.id;
    db.seed(&[
        seed(0x01, &tenant.id, -1, Some(&alice), "user.signin"),
        seed(0x02, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x03, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x04, &tenant.id, 1000, Some(&alice), "user.signin"),
        seed(0x05, &tenant.id, 1001, Some(&alice), "user.signin"),
    ])
    .await;
    let range = |from: Option<i64>, to: Option<i64>| AuditFilter {
        from: from.map(at),
        to: to.map(at),
        ..Default::default()
    };

    let inside = page(&store, &tenant.id, range(Some(0), Some(1000)), None, 50).await;
    assert_eq!(
        ids(&inside.events),
        vec![uuid(0x02), uuid(0x03)],
        "from is included and to is excluded"
    );
    let before = page(&store, &tenant.id, range(None, Some(0)), None, 50).await;
    assert_eq!(
        ids(&before.events),
        vec![uuid(0x01)],
        "without from, every earlier event matches, and to excludes its own instant"
    );
    let after = page(&store, &tenant.id, range(Some(1000), None), None, 50).await;
    assert_eq!(
        ids(&after.events),
        vec![uuid(0x04), uuid(0x05)],
        "without to, every later event matches"
    );
    let zero_width = page(&store, &tenant.id, range(Some(0), Some(0)), None, 50).await;
    assert!(
        zero_width.events.is_empty(),
        "a range from an instant to itself matches nothing"
    );
}

/// Time, action and actor combine with AND. Ties at one time keep ID order inside the result.
async fn page_filters_combine_with_and(store: DynStore, db: Db) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await.id;
    let bob = new_user_in(&store, &tenant.id, "bob").await.id;
    db.seed(&[
        seed(0x01, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x02, &tenant.id, 1000, Some(&alice), "token.issued"),
        seed(0x03, &tenant.id, 1000, Some(&bob), "user.signin"),
        seed(0x04, &tenant.id, 2000, Some(&alice), "user.signin"),
        seed(0x05, &tenant.id, 1000, Some(&alice), "user.signin"),
        seed(0x06, &tenant.id, 3000, None, "user.signin"),
    ])
    .await;

    let combined = AuditFilter {
        from: Some(at(1000)),
        to: Some(at(3000)),
        action: Some("user.signin".to_owned()),
        actor: Some(alice.clone()),
    };
    let both = page(&store, &tenant.id, combined, None, 50).await;
    assert_eq!(
        ids(&both.events),
        vec![uuid(0x05), uuid(0x04)],
        "only events that match every filter are returned"
    );

    let by_action = AuditFilter {
        from: Some(at(1000)),
        to: Some(at(3000)),
        action: Some("user.signin".to_owned()),
        actor: None,
    };
    let any_actor = page(&store, &tenant.id, by_action, None, 50).await;
    assert_eq!(
        ids(&any_actor.events),
        vec![uuid(0x03), uuid(0x05), uuid(0x04)],
        "without an actor filter, ties keep ID order across actors"
    );
}

/// A cursor from one tenant reads only the other tenant's events after the same position, and the first tenant
/// never sees the second tenant's events.
async fn page_is_tenant_scoped_even_with_a_foreign_cursor(store: DynStore, db: Db) {
    let tenant_a = new_tenant(&store, "a").await;
    let tenant_b = new_tenant(&store, "b").await;
    let alice = new_user_in(&store, &tenant_a.id, "alice").await.id;
    let bob = new_user_in(&store, &tenant_b.id, "bob").await.id;
    db.seed(&[
        seed(0x101, &tenant_a.id, 0, Some(&alice), "user.signin"),
        seed(0x102, &tenant_a.id, 1000, Some(&alice), "user.signin"),
        seed(0x103, &tenant_a.id, 2000, Some(&alice), "user.signin"),
        seed(0x201, &tenant_b.id, 0, Some(&bob), "user.signin"),
        seed(0x202, &tenant_b.id, 1000, Some(&bob), "user.signin"),
        seed(0x203, &tenant_b.id, 2000, Some(&bob), "user.signin"),
    ])
    .await;

    let own = page(&store, &tenant_a.id, AuditFilter::default(), None, 200).await;
    assert_eq!(
        ids(&own.events),
        vec![uuid(0x101), uuid(0x102), uuid(0x103)],
        "tenant A sees only its own events"
    );

    let first = page(&store, &tenant_a.id, AuditFilter::default(), None, 1).await;
    let cursor = first
        .next
        .expect("tenant A has more events after the first");
    let foreign = page(
        &store,
        &tenant_b.id,
        AuditFilter::default(),
        Some(cursor),
        200,
    )
    .await;
    assert_eq!(
        ids(&foreign.events),
        vec![uuid(0x201), uuid(0x202), uuid(0x203)],
        "tenant B's events after the position are returned, and tenant A's are not"
    );
    assert!(
        foreign
            .events
            .iter()
            .all(|event| event.tenant_id == tenant_b.id),
        "every returned event belongs to the tenant the read names"
    );
}

/// A later append between two page reads appears once, after the cursor. An event whose time is before the
/// cursor is not returned by later pages of that traversal: there is no snapshot across pages.
async fn page_sees_a_later_append_once_and_not_an_earlier_insert(store: DynStore, db: Db) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await.id;
    db.seed(&[
        seed(0x10, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x11, &tenant.id, 1000, Some(&alice), "user.signin"),
    ])
    .await;

    let first = page(&store, &tenant.id, AuditFilter::default(), None, 1).await;
    assert_eq!(
        ids(&first.events),
        vec![uuid(0x10)],
        "the first page holds the first event"
    );
    let cursor = first.next.expect("a second event follows the first");

    store
        .append_audit(
            &tenant.id,
            Some(alice.clone()),
            "user.signin",
            json!({ "method": "passkey" }),
        )
        .await
        .expect("append an event between the reads");
    db.seed(&[seed(
        0x01,
        &tenant.id,
        -1_000_000,
        Some(&alice),
        "user.signin",
    )])
    .await;

    let rest = page(&store, &tenant.id, AuditFilter::default(), Some(cursor), 10).await;
    assert_eq!(
        rest.events.len(),
        2,
        "the next page holds the rest of the events once each"
    );
    assert_eq!(
        rest.events[0].id,
        uuid(0x11),
        "the next event after the cursor comes first"
    );
    let appended = &rest.events[1];
    assert_eq!(
        appended.actor.as_ref(),
        Some(&alice),
        "the appended event is the second event"
    );
    assert_eq!(appended.action, "user.signin");
    assert!(
        !ids(&rest.events).contains(&uuid(0x01)),
        "an event stamped before the cursor is not returned by later pages"
    );
    assert!(rest.next.is_none(), "no event follows the last one");
}

/// A cursor before `from` still honours `from`: the cursor does not remove the time bound, so an event before
/// `from` is never returned even when it sorts after the cursor.
async fn page_from_still_bounds_a_cursor_before_it(store: DynStore, db: Db) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await.id;
    db.seed(&[
        seed(0x10, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x20, &tenant.id, 500, Some(&alice), "user.signin"),
        seed(0x30, &tenant.id, 1000, Some(&alice), "user.signin"),
    ])
    .await;

    let cursor = AuditCursor::new(at(0), uuid(0x10)).expect("a whole-microsecond time");
    let filter = AuditFilter {
        from: Some(at(1000)),
        ..Default::default()
    };
    let rest = page(&store, &tenant.id, filter, Some(cursor), 50).await;
    assert_eq!(
        ids(&rest.events),
        vec![uuid(0x30)],
        "from still excludes the events before it, even after a cursor that sorts earlier"
    );
}

/// A cursor is the pair `(at, id)`, not the time alone. Events that share the cursor's time resume after its ID:
/// a larger ID is returned, while a smaller ID and the cursor's own event are not. A later time always follows,
/// whatever its ID.
async fn page_resumes_a_tie_after_the_cursor_id(store: DynStore, db: Db) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await.id;
    db.seed(&[
        seed(0x10, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x20, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x30, &tenant.id, 0, Some(&alice), "user.signin"),
        seed(0x05, &tenant.id, 1, Some(&alice), "user.signin"),
    ])
    .await;

    let cursor = AuditCursor::new(at(0), uuid(0x20)).expect("a whole-microsecond time");
    let rest = page(&store, &tenant.id, AuditFilter::default(), Some(cursor), 50).await;
    assert_eq!(
        ids(&rest.events),
        vec![uuid(0x30), uuid(0x05)],
        "the larger ID at the cursor's time follows, the smaller ID and the cursor's own event do not, and a later time follows"
    );
    assert!(rest.next.is_none(), "no event follows the last one");
}

/// Page size and cursor inputs are checked by their constructors. A page holds `limit` rows, and the row past the
/// limit only proves that another event exists.
#[test]
fn page_size_is_one_to_two_hundred_and_defaults_to_fifty() {
    assert_eq!(AUDIT_PAGE_DEFAULT, 50);
    assert_eq!(AuditLimit::default().get(), 50);
    assert_eq!(AuditLimit::new(0), Err(AuditQueryError::Limit));
    assert_eq!(AuditLimit::new(1).map(AuditLimit::get), Ok(1));
    assert_eq!(AuditLimit::new(200).map(AuditLimit::get), Ok(200));
    assert_eq!(AuditLimit::new(201), Err(AuditQueryError::Limit));
    assert_eq!(AuditLimit::new(u32::MAX), Err(AuditQueryError::Limit));
}

#[test]
fn times_must_have_whole_microseconds() {
    let nanos = at(0) + Duration::nanoseconds(1);
    assert_eq!(
        AuditCursor::new(nanos, uuid(1)),
        Err(AuditQueryError::Precision)
    );
    assert!(AuditCursor::new(at(1), uuid(1)).is_ok());
    let from = AuditFilter {
        from: Some(nanos),
        ..Default::default()
    };
    assert_eq!(
        AuditQuery::new(from, None, AuditLimit::default()),
        Err(AuditQueryError::Precision)
    );
    let to = AuditFilter {
        to: Some(nanos),
        ..Default::default()
    };
    assert_eq!(
        AuditQuery::new(to, None, AuditLimit::default()),
        Err(AuditQueryError::Precision)
    );
}

#[test]
fn query_refuses_a_reversed_range_and_a_bad_action_name() {
    let reversed = AuditFilter {
        from: Some(at(2000)),
        to: Some(at(1000)),
        ..Default::default()
    };
    assert_eq!(
        AuditQuery::new(reversed, None, AuditLimit::default()),
        Err(AuditQueryError::Range)
    );
    let zero_width = AuditFilter {
        from: Some(at(1000)),
        to: Some(at(1000)),
        ..Default::default()
    };
    assert!(AuditQuery::new(zero_width, None, AuditLimit::default()).is_ok());

    let empty = AuditFilter {
        action: Some(String::new()),
        ..Default::default()
    };
    assert_eq!(
        AuditQuery::new(empty, None, AuditLimit::default()),
        Err(AuditQueryError::Action)
    );
    let too_long = AuditFilter {
        action: Some("a".repeat(65)),
        ..Default::default()
    };
    assert_eq!(
        AuditQuery::new(too_long, None, AuditLimit::default()),
        Err(AuditQueryError::Action)
    );
    let longest = AuditFilter {
        action: Some("a".repeat(64)),
        ..Default::default()
    };
    assert!(AuditQuery::new(longest, None, AuditLimit::default()).is_ok());
}

#[test]
fn query_keeps_its_times_in_utc() {
    let two_hours_ahead = datetime!(2000-01-01 02:00:00 +02:00);
    let filter = AuditFilter {
        from: Some(two_hours_ahead),
        ..Default::default()
    };
    let query = AuditQuery::new(filter, None, AuditLimit::default()).expect("valid filters");
    assert_eq!(query.filter().from, Some(at(0)));
}

#[test]
fn sqlite_stores_times_as_fixed_width_utc_nanoseconds() {
    assert_eq!(
        super::sqlite::encode_ts(datetime!(2000-01-01 02:00:00.000001 +02:00)),
        "2000-01-01T00:00:00.000001000Z"
    );
}

/// A page built from `limit + 1` rows drops the extra row, and its cursor is the last row kept.
#[test]
fn a_page_drops_the_extra_row_and_points_at_the_last_kept_one() {
    let tenant = TenantId(uuid(0x7000));
    let rows: Vec<AuditRow> = (1..=3_u128)
        .map(|n| AuditRow {
            id: uuid(n),
            tenant_id: tenant.clone(),
            at: at(i64::try_from(n).expect("small")),
            actor: None,
            action: "admin.bootstrap".to_owned(),
            detail: json!({}),
        })
        .collect();
    let limit = AuditLimit::new(2).expect("a valid page size");
    let page = audit_page_from(rows.clone(), limit);
    assert_eq!(ids(&page.events), vec![uuid(1), uuid(2)]);
    assert_eq!(page.next, Some(AuditCursor::of(&rows[1])));

    let exact = audit_page_from(rows[..2].to_vec(), limit);
    assert_eq!(ids(&exact.events), vec![uuid(1), uuid(2)]);
    assert!(
        exact.next.is_none(),
        "a page with no extra row has no next cursor"
    );
}

/// Registers each scenario once per backend. PostgreSQL runs only when `HATID_TEST_POSTGRES_URL` is set.
macro_rules! page_cases {
    ($fresh:ident, $($case:ident),+ $(,)?) => {
        $(
            #[tokio::test]
            async fn $case() {
                let Some((store, db)) = $fresh().await else { return };
                super::$case(store, db).await;
            }
        )+
    };
}

/// SQLite's plan for the statement the store runs, with every filter and a cursor set. The check names the index
/// the plan uses. It does not pin the whole plan text, which SQLite may word differently across versions.
#[tokio::test]
async fn sqlite_page_read_searches_the_tenant_time_id_index() {
    let concrete = super::sqlite::SqliteStore::in_memory()
        .await
        .expect("open in-memory SQLite");
    let pool = concrete.pool_for_tests().clone();
    let tenant = TenantId(uuid(0x7000));
    let filter = AuditFilter {
        from: Some(at(0)),
        to: Some(at(1000)),
        action: Some("user.signin".to_owned()),
        actor: Some(UserId(uuid(0x40))),
    };
    let cursor = AuditCursor::new(at(10), uuid(0x50)).expect("a whole-microsecond time");
    let query =
        AuditQuery::new(filter, Some(cursor), AuditLimit::default()).expect("valid filters");

    let mut explain = super::sqlite::audit_page_select("EXPLAIN QUERY PLAN ", &tenant, &query);
    let rows = explain.build().fetch_all(&pool).await.expect("explain");
    let plan: Vec<String> = rows
        .iter()
        .map(|row| row.get::<String, _>("detail"))
        .collect();
    assert!(
        plan.iter()
            .any(|step| step.contains("idx_audit_events_tenant_at_id")),
        "the page read uses the tenant, time and ID index"
    );
    assert!(
        plan.iter().any(|step| step.contains("(at,id)>(?,?)")),
        "the cursor is the index seek, not the time bound alone"
    );
    assert!(
        !plan.iter().any(|step| step.contains("TEMP B-TREE")),
        "the index gives the chronological order, so no sort step is needed"
    );
}

/// A local wall-clock time, kept as written and read at a fixed whole-hour offset. Its UTC form may fall
/// outside the years 0000 to 9999.
fn at_offset(local: OffsetDateTime, hours: i8) -> OffsetDateTime {
    local.replace_offset(time::UtcOffset::from_hms(hours, 0, 0).expect("a whole-hour offset"))
}

/// An instant whose UTC form leaves the years 0000 to 9999 is refused as a query bound or a cursor position.
/// Converting it must not panic. The bound is refused on both sides of the range.
#[test]
fn times_whose_utc_form_leaves_years_0000_to_9999_are_refused_without_a_panic() {
    let before_year_zero = at_offset(datetime!(0000-01-01 00:00:00 UTC), 1);
    let after_year_9999 = at_offset(datetime!(9999-12-31 23:59:59 UTC), -1);
    let bounded = |from: Option<OffsetDateTime>, to: Option<OffsetDateTime>| AuditFilter {
        from,
        to,
        ..Default::default()
    };

    assert!(
        AuditQuery::new(
            bounded(Some(before_year_zero), None),
            None,
            AuditLimit::default()
        )
        .is_err(),
        "a from bound before year 0000 in UTC is refused"
    );
    assert!(
        AuditQuery::new(
            bounded(None, Some(after_year_9999)),
            None,
            AuditLimit::default()
        )
        .is_err(),
        "a to bound after year 9999 in UTC is refused"
    );
    assert!(
        AuditCursor::new(before_year_zero, uuid(1)).is_err(),
        "a cursor before year 0000 in UTC is refused"
    );
    assert!(
        AuditCursor::new(after_year_9999, uuid(1)).is_err(),
        "a cursor after year 9999 in UTC is refused"
    );
}

/// The first and last whole microseconds of the UTC years 0000 and 9999 are accepted, and an offset that keeps
/// them inside the range is accepted too.
#[test]
fn utc_years_0000_and_9999_are_accepted_at_their_extremes() {
    let first = datetime!(0000-01-01 00:00:00 UTC);
    let last = datetime!(9999-12-31 23:59:59.999999 UTC);
    // 00:00 at UTC-1 is 01:00 UTC, still in year 0000.
    let inside = at_offset(first, -1);
    let filter = AuditFilter {
        from: Some(inside),
        to: Some(last),
        ..Default::default()
    };
    let query = AuditQuery::new(filter, None, AuditLimit::default())
        .expect("the years 0000 and 9999 are in range");
    assert_eq!(
        query.filter().from,
        Some(datetime!(0000-01-01 01:00:00 UTC)),
        "from is kept in UTC"
    );
    assert_eq!(query.filter().to, Some(last));
    assert!(AuditCursor::new(last, uuid(1)).is_ok());
}

/// Events at the first and last whole microseconds of the UTC years 0000 and 9999 are stored, read back in
/// order, and matched by bounds on both sides, on both engines.
async fn page_reads_the_utc_year_extremes(store: DynStore, db: Db) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await.id;
    let first = datetime!(0000-01-01 00:00:00 UTC);
    let last = datetime!(9999-12-31 23:59:59.999999 UTC);
    db.seed(&[
        Seed {
            id: uuid(0x10),
            tenant: tenant.id.clone(),
            at: first,
            actor: Some(alice.clone()),
            action: "user.signin",
        },
        Seed {
            id: uuid(0x20),
            tenant: tenant.id.clone(),
            at: last,
            actor: Some(alice.clone()),
            action: "user.signin",
        },
    ])
    .await;

    let all = page(&store, &tenant.id, AuditFilter::default(), None, 50).await;
    assert_eq!(ids(&all.events), vec![uuid(0x10), uuid(0x20)]);
    assert_eq!(all.events[0].at, first, "year 0000 reads back as stored");
    assert_eq!(all.events[1].at, last, "year 9999 reads back as stored");

    let first_only = page(
        &store,
        &tenant.id,
        AuditFilter {
            from: Some(first),
            to: Some(last),
            ..Default::default()
        },
        None,
        50,
    )
    .await;
    assert_eq!(
        ids(&first_only.events),
        vec![uuid(0x10)],
        "to is exclusive at the last microsecond"
    );

    let last_only = page(
        &store,
        &tenant.id,
        AuditFilter {
            from: Some(last),
            ..Default::default()
        },
        None,
        50,
    )
    .await;
    assert_eq!(ids(&last_only.events), vec![uuid(0x20)]);

    let cursor = AuditCursor::new(first, uuid(0x10)).expect("a whole-microsecond time");
    let rest = page(&store, &tenant.id, AuditFilter::default(), Some(cursor), 50).await;
    assert_eq!(ids(&rest.events), vec![uuid(0x20)]);
}

mod sqlite_pages {
    use super::*;

    page_cases!(
        sqlite_fixture,
        page_orders_by_time_then_id,
        page_walks_every_event_once,
        page_empty_and_null_actor_filters,
        page_time_bounds_are_from_inclusive_to_exclusive,
        page_filters_combine_with_and,
        page_is_tenant_scoped_even_with_a_foreign_cursor,
        page_sees_a_later_append_once_and_not_an_earlier_insert,
        page_resumes_a_tie_after_the_cursor_id,
        page_from_still_bounds_a_cursor_before_it,
        page_reads_the_utc_year_extremes,
    );
}

mod postgres_pages {
    use super::*;

    page_cases!(
        postgres_fixture,
        page_orders_by_time_then_id,
        page_walks_every_event_once,
        page_empty_and_null_actor_filters,
        page_time_bounds_are_from_inclusive_to_exclusive,
        page_filters_combine_with_and,
        page_is_tenant_scoped_even_with_a_foreign_cursor,
        page_sees_a_later_append_once_and_not_an_earlier_insert,
        page_resumes_a_tie_after_the_cursor_id,
        page_from_still_bounds_a_cursor_before_it,
        page_reads_the_utc_year_extremes,
    );
}
