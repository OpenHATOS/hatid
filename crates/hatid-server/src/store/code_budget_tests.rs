//! Store invariants for the one-transaction TOTP code budget (issue #26).
//!
//! A code attempt is charged and decided in one transaction under the bucket's lock. A matched code
//! spends nothing, a wrong code spends one, a failed check spends nothing, an exhausted budget never
//! runs the check, and a dropped check spends nothing. Each case runs against SQLite and, when
//! `HATID_TEST_POSTGRES_URL` is set, PostgreSQL. Every value here is synthetic.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use hatid::TenantId;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::contract_tests::{new_tenant, postgres_store, sqlite_store};
use super::{
    CodeBudget, CodeBudgetError, CodeCheckFailed, CodeMatch, DynStore, RateBucket, RateClock,
};

/// The window every code budget uses in these cases. The real budget is one day; the length does not
/// change what is counted.
const WINDOW: Duration = Duration::minutes(15);

/// The step a matching check reports.
const STEP: i64 = 60_000_000;

/// The answer a scripted check gives.
#[derive(Clone, Copy)]
enum Outcome {
    Match,
    Wrong,
    Fail,
}

/// A check that gives `outcome` and counts how many times it ran.
fn scripted(outcome: Outcome, calls: &Arc<AtomicUsize>) -> CodeMatch<'static> {
    let calls = Arc::clone(calls);
    Box::new(move |_at| {
        calls.fetch_add(1, Ordering::SeqCst);
        match outcome {
            Outcome::Match => Ok(Some(STEP)),
            Outcome::Wrong => Ok(None),
            Outcome::Fail => Err(CodeCheckFailed),
        }
    })
}

/// A fresh tenant, a fresh bucket in the shape a credential's budget uses, and a fixed clock.
async fn budget(store: &DynStore) -> (TenantId, RateBucket, RateClock) {
    let tenant = new_tenant(store, "default").await;
    let bucket = RateBucket::new("totp", &format!("id.{}", Uuid::new_v4().simple()))
        .expect("a public bucket key is valid");
    let at = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("fixed time is in range");
    (tenant.id, bucket, Arc::new(move || at))
}

/// The count a plain charge reads. It adds one to the window, so call it last in a case.
async fn probe(store: &DynStore, tenant: &TenantId, bucket: &RateBucket, clock: &RateClock) -> u32 {
    store
        .charge_rate_limit(tenant, bucket, WINDOW, 20, clock)
        .await
        .expect("probe charge")
        .count
}

/// A matching code is checked and spends nothing, so the window holds only the probe.
async fn a_matching_code_spends_nothing(store: DynStore) {
    let (tenant, bucket, clock) = budget(&store).await;
    let calls = Arc::new(AtomicUsize::new(0));
    for _ in 0..5 {
        let decided = store
            .check_code_budget(
                &tenant,
                &bucket,
                WINDOW,
                2,
                &clock,
                scripted(Outcome::Match, &calls),
            )
            .await
            .expect("a matching check decides");
        assert_eq!(decided, CodeBudget::Matched(STEP));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 5, "each match was checked");
    assert_eq!(
        probe(&store, &tenant, &bucket, &clock).await,
        1,
        "matches spend nothing"
    );
}

/// A wrong code is checked and keeps its charge.
async fn a_wrong_code_spends_one(store: DynStore) {
    let (tenant, bucket, clock) = budget(&store).await;
    let calls = Arc::new(AtomicUsize::new(0));
    for _ in 0..2 {
        let decided = store
            .check_code_budget(
                &tenant,
                &bucket,
                WINDOW,
                3,
                &clock,
                scripted(Outcome::Wrong, &calls),
            )
            .await
            .expect("a wrong check decides");
        assert_eq!(decided, CodeBudget::Wrong);
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "each wrong code was checked"
    );
    assert_eq!(
        probe(&store, &tenant, &bucket, &clock).await,
        3,
        "two wrong codes spend two, and the probe adds one"
    );
}

/// A check that fails after the charge returns an error and spends nothing.
async fn a_failed_check_spends_nothing(store: DynStore) {
    let (tenant, bucket, clock) = budget(&store).await;
    let calls = Arc::new(AtomicUsize::new(0));
    for _ in 0..3 {
        let err = store
            .check_code_budget(
                &tenant,
                &bucket,
                WINDOW,
                3,
                &clock,
                scripted(Outcome::Fail, &calls),
            )
            .await
            .expect_err("a failed check is an error");
        assert!(
            matches!(err, CodeBudgetError::Check(CodeCheckFailed)),
            "{err:?}"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3, "each failed check ran");
    assert_eq!(
        probe(&store, &tenant, &bucket, &clock).await,
        1,
        "failed checks spend nothing"
    );
}

/// Once the budget is used up, the check does not run, for a match or a wrong code alike. The spent
/// attempts stay counted, and the window stops at one above the limit.
async fn an_exhausted_budget_never_runs_the_check(store: DynStore) {
    let (tenant, bucket, clock) = budget(&store).await;
    let calls = Arc::new(AtomicUsize::new(0));
    for _ in 0..2 {
        let decided = store
            .check_code_budget(
                &tenant,
                &bucket,
                WINDOW,
                2,
                &clock,
                scripted(Outcome::Wrong, &calls),
            )
            .await
            .expect("a check within the limit decides");
        assert_eq!(decided, CodeBudget::Wrong);
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "both checks within the limit ran"
    );

    for outcome in [Outcome::Match, Outcome::Wrong] {
        let decided = store
            .check_code_budget(
                &tenant,
                &bucket,
                WINDOW,
                2,
                &clock,
                scripted(outcome, &calls),
            )
            .await
            .expect("an exhausted check decides");
        assert_eq!(decided, CodeBudget::Spent, "over the limit is spent");
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "no check ran on an exhausted budget"
    );
    assert_eq!(
        probe(&store, &tenant, &bucket, &clock).await,
        4,
        "spent attempts stay counted, one above the limit"
    );
}

/// Ten racing wrong codes against a limit of three: exactly three are checked and seven are spent.
async fn concurrent_wrong_codes_never_exceed_the_budget(store: DynStore) {
    let (tenant, bucket, clock) = budget(&store).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let store = store.clone();
        let tenant = tenant.clone();
        let bucket = bucket.clone();
        let clock = clock.clone();
        let check = scripted(Outcome::Wrong, &calls);
        set.spawn(async move {
            store
                .check_code_budget(&tenant, &bucket, WINDOW, 3, &clock, check)
                .await
        });
    }
    let (mut wrong, mut spent) = (0_u32, 0_u32);
    while let Some(joined) = set.join_next().await {
        match joined
            .expect("a racer finished")
            .expect("a racing check decides")
        {
            CodeBudget::Wrong => wrong += 1,
            CodeBudget::Spent => spent += 1,
            CodeBudget::Matched(_) => panic!("no racing code matched"),
        }
    }
    assert_eq!((wrong, spent), (3, 7), "exactly the limit is checked");
    assert_eq!(calls.load(Ordering::SeqCst), 3, "only three checks ran");
    assert_eq!(
        probe(&store, &tenant, &bucket, &clock).await,
        5,
        "the window stops at one above the limit"
    );
}

/// Ten racing matching codes all match, and none of them spends.
async fn concurrent_matches_each_spend_nothing(store: DynStore) {
    let (tenant, bucket, clock) = budget(&store).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let store = store.clone();
        let tenant = tenant.clone();
        let bucket = bucket.clone();
        let clock = clock.clone();
        let check = scripted(Outcome::Match, &calls);
        set.spawn(async move {
            store
                .check_code_budget(&tenant, &bucket, WINDOW, 3, &clock, check)
                .await
        });
    }
    let mut matched = 0_u32;
    while let Some(joined) = set.join_next().await {
        let decided = joined
            .expect("a racer finished")
            .expect("a racing check decides");
        assert!(matches!(decided, CodeBudget::Matched(STEP)), "{decided:?}");
        matched += 1;
    }
    assert_eq!(matched, 10, "every racing match was decided");
    assert_eq!(calls.load(Ordering::SeqCst), 10, "every match was checked");
    assert_eq!(
        probe(&store, &tenant, &bucket, &clock).await,
        1,
        "racing matches spend nothing"
    );
}

/// A check future dropped mid-flight rolls its charge back. A match is rolled back whether or not
/// the drop came before the check ran, so the next wrong code is the only spend.
async fn a_dropped_check_spends_nothing(store: DynStore) {
    let (tenant, bucket, clock) = budget(&store).await;
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let mut pending = Box::pin(store.check_code_budget(
            &tenant,
            &bucket,
            WINDOW,
            3,
            &clock,
            scripted(Outcome::Match, &calls),
        ));
        std::future::poll_fn(|cx| {
            let _ = pending.as_mut().poll(cx);
            Poll::Ready(())
        })
        .await;
    }
    let decided = store
        .check_code_budget(
            &tenant,
            &bucket,
            WINDOW,
            3,
            &clock,
            scripted(Outcome::Wrong, &calls),
        )
        .await
        .expect("a check after the drop decides");
    assert_eq!(
        decided,
        CodeBudget::Wrong,
        "the lock was released by the drop"
    );
    assert_eq!(
        probe(&store, &tenant, &bucket, &clock).await,
        2,
        "the dropped match spent nothing; the wrong code spent one"
    );
}

macro_rules! budget_cases {
    ($fresh:ident) => {
        budget_cases!(@each $fresh;
            a_matching_code_spends_nothing,
            a_wrong_code_spends_one,
            a_failed_check_spends_nothing,
            an_exhausted_budget_never_runs_the_check,
            concurrent_wrong_codes_never_exceed_the_budget,
            concurrent_matches_each_spend_nothing,
            a_dropped_check_spends_nothing,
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

    budget_cases!(sqlite_store);
}

mod postgres {
    use super::*;

    budget_cases!(postgres_store);
}
