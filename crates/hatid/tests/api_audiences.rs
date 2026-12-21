use serde_json::Value;
use std::collections::HashSet;
use uuid::Uuid;

const FIXTURE: &str = include_str!("fixtures/api-audiences-v1.json");

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

fn machine_facts(data: &Value) -> bool {
    let caller = &data["registrations"]["A"];
    let target = &data["registrations"]["B"];
    let token = &data["claims"]["machine"];
    text(caller, "target") == "B"
        && text(caller, "id") != text(target, "id")
        && text(token, "iss") == text(data, "issuer")
        && text(token, "client_id") == text(caller, "id")
        && text(token, "aud") == text(target, "id")
        && text(token, "sub") == format!("client:{}", text(caller, "id"))
        && text(token, "scope") == "api:read"
        && !text(token, "jti").is_empty()
        && token["iat"].as_i64() == Some(1000)
        && token["exp"].as_i64() == Some(1600)
        && token["access_generation"].is_null()
        && token["sid"].is_null()
        && token["grant"].is_null()
}

fn access(token: &Value) -> bool {
    !text(token, "scope").is_empty()
        && !text(token, "client_id").is_empty()
        && !text(token, "jti").is_empty()
}

fn valid_access(data: &Value, token: &Value) -> bool {
    let client = text(token, "client_id");
    let sub = text(token, "sub");
    let human = Uuid::parse_str(sub).is_ok()
        && text(token, "aud") == client
        && data["registrations"].as_object().is_some_and(|regs| {
            regs.values()
                .any(|r| text(r, "id") == client && text(r, "target").is_empty())
        });
    let machine = Uuid::parse_str(client).is_ok()
        && sub == format!("client:{client}")
        && data["registrations"].as_object().is_some_and(|regs| {
            regs.values().any(|r| {
                text(r, "id") == client
                    && !text(r, "target").is_empty()
                    && text(&regs[text(r, "target")], "id") == text(token, "aud")
            })
        });
    access(token)
        && text(token, "iss") == text(data, "issuer")
        && !text(token, "iss").is_empty()
        && !text(token, "aud").is_empty()
        && token["iat"].as_i64().is_some()
        && token["exp"].as_i64().is_some()
        && (human || machine)
}

fn introspection(data: &Value, case: &Value) -> &'static str {
    let caller = &data["registrations"][text(case, "caller")];
    let token = &data["claims"][text(case, "claim")];
    if text(caller, "type") != "confidential"
        || text(caller, "status") != "enabled"
        || text(case, "caller_state") == "deleted"
        || text(case, "credential") != "current"
    {
        return "invalid_client";
    }
    let owner = text(caller, "id") == text(token, "client_id");
    let state = text(case, "issuer_state") == "enabled" && text(case, "target_state") == "enabled";
    let live = token["exp"]
        .as_i64()
        .is_some_and(|exp| exp > data["now"].as_i64().unwrap());
    if state
        && ((valid_access(data, token)
            && live
            && (owner || text(caller, "id") == text(token, "aud")))
            || (!text(token, "opaque").is_empty() && owner))
    {
        "active"
    } else {
        "inactive"
    }
}

fn consumer(data: &Value, case: &Value) -> &'static str {
    let token = &data["claims"][text(case, "claim")];
    let valid = valid_access(data, token)
        && token["exp"]
            .as_i64()
            .is_some_and(|exp| exp > data["now"].as_i64().unwrap());
    let human = Uuid::parse_str(text(token, "sub")).is_ok();
    let machine = text(token, "sub") == format!("client:{}", text(token, "client_id"));
    let allowed = match text(case, "endpoint") {
        "api" => {
            valid
                && (human || machine)
                && (text(case, "required_scope").is_empty()
                    || text(token, "scope")
                        .split_whitespace()
                        .any(|s| s == text(case, "required_scope")))
                && text(token, "aud") == text(&data["registrations"][text(case, "audience")], "id")
        }
        "userinfo" => {
            valid
                && human
                && text(case, "user") == "enabled"
                && text(token, "scope")
                    .split_whitespace()
                    .any(|s| s == "openid")
        }
        "admin" => {
            valid
                && human
                && text(case, "user") == "enabled"
                && case["member"].as_bool() == Some(true)
                && text(token, "scope")
                    .split_whitespace()
                    .any(|scope| scope == "hatid:admin")
        }
        _ => false,
    };
    if allowed { "allow" } else { "deny" }
}

fn valid_scope_list(scopes: &[Value]) -> bool {
    let mut seen = HashSet::new();
    !scopes.is_empty()
        && scopes.len() <= 32
        && scopes.iter().all(|v| {
            let Some(s) = v.as_str() else { return false };
            let mut bytes = s.bytes();
            s.len() <= 64
                && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
                && bytes
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b":._-".contains(&b))
                && !matches!(
                    s,
                    "openid" | "profile" | "email" | "offline_access" | "groups"
                )
                && !s.starts_with("hatid:")
                && seen.insert(s)
        })
}

fn require_names(cases: &[Value], required: &[&str]) {
    let names: HashSet<_> = cases.iter().map(|c| text(c, "name")).collect();
    assert_eq!(names.len(), cases.len());
    assert!(required.iter().all(|name| names.contains(name)));
}

#[test]
fn catalog_and_claims() {
    let data: Value = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(data["version"], 1);
    assert_eq!(data["now"], 1300);
    let regs = &data["registrations"];
    let names = ["A", "B", "C", "A2", "public", "disabled", "rotated"];
    let ids: HashSet<_> = names.iter().map(|name| text(&regs[name], "id")).collect();
    assert_eq!(ids.len(), names.len());
    assert!(ids.iter().all(|id| Uuid::parse_str(id).is_ok()));
    for name in ["A", "B", "C", "A2", "disabled", "rotated"] {
        assert_eq!(text(&regs[name], "type"), "confidential");
        assert_eq!(text(&regs[name], "credential"), "current");
    }
    assert_eq!(text(&regs["public"], "type"), "public");
    assert_eq!(text(&regs["public"], "credential"), "none");
    assert_eq!(text(&regs["disabled"], "status"), "disabled");
    for name in ["A", "A2", "rotated"] {
        assert_eq!(text(&regs[name], "status"), "enabled");
        assert_eq!(text(&regs[name], "target"), "B");
    }
    assert!(machine_facts(&data));
    let mut tampered = data.clone();
    tampered["claims"]["machine"]["aud"] = regs["C"]["id"].clone();
    assert!(
        !machine_facts(&tampered),
        "audience tamper must be detected"
    );
    let claims = &data["claims"];
    assert!(valid_access(&data, &claims["human_user"]));
    assert!(valid_access(&data, &claims["human_openid"]));
    assert!(Uuid::parse_str(text(&claims["human_admin"], "sub")).is_ok());
    assert!(Uuid::parse_str(text(&claims["forged_admin"], "sub")).is_err());
    assert!(
        text(&claims["forged_admin"], "scope") == "hatid:admin" && access(&claims["forged_admin"])
    );
    assert!(
        text(&claims["human_admin"], "aud") == text(&claims["human_admin"], "client_id")
            && !text(&claims["human_admin"], "aud").is_empty()
    );
    assert!(!access(&claims["id"]) && !access(&claims["refresh"]));
    assert!(
        text(&claims["refresh"], "client_id") == text(&regs["B"], "id")
            && !text(&claims["refresh"], "opaque").is_empty()
    );
    assert!(
        text(&claims["rotated"], "client_id") == text(&regs["rotated"], "id")
            && !text(&claims["rotated"], "jti").is_empty()
    );
    assert!(
        text(&claims["rotated"], "aud") == text(&regs["B"], "id") && access(&claims["rotated"])
    );
}

#[test]
fn decision_examples() {
    let data: Value = serde_json::from_str(FIXTURE).unwrap();
    let cases = data["introspection"].as_array().unwrap();
    require_names(
        cases,
        &[
            "owner",
            "target",
            "peer",
            "other",
            "public_caller",
            "disabled_caller",
            "bad_credential",
            "old_credential",
            "deleted_caller",
            "disabled_issuer",
            "deleted_issuer",
            "missing_target",
            "revoked",
            "expired",
            "id",
            "refresh_owner",
            "refresh_other",
            "rotated_token",
            "new_credential",
        ],
    );
    for (name, caller, claim, result) in [
        ("owner", "A", "machine", "active"),
        ("target", "B", "machine", "active"),
        ("peer", "A2", "machine", "inactive"),
        ("other", "C", "machine", "inactive"),
        ("missing_target", "A", "machine", "inactive"),
        ("refresh_owner", "B", "refresh", "active"),
        ("refresh_other", "C", "refresh", "inactive"),
    ] {
        let item = cases
            .iter()
            .find(|item| text(item, "name") == name)
            .unwrap();
        assert!(
            text(item, "caller") == caller
                && text(item, "claim") == claim
                && text(item, "result") == result
        );
    }
    for case in cases {
        assert!(
            introspection(&data, case) == text(case, "result") && !text(case, "name").is_empty()
        );
    }
    for (claim, field) in [
        ("rotated", "iss"),
        ("rotated", "sub"),
        ("human_admin", "iat"),
        ("human_admin", "aud"),
    ] {
        let mut changed = data.clone();
        changed["claims"][claim][field] = Value::Null;
        assert!(!valid_access(&changed, &changed["claims"][claim]));
    }
    let mut changed = data.clone();
    changed["claims"]["machine"]["sub"] = data["claims"]["human_admin"]["sub"].clone();
    changed["claims"]["machine"]["aud"] = data["claims"]["machine"]["client_id"].clone();
    assert!(!valid_access(&changed, &changed["claims"]["machine"]));
    changed = data.clone();
    changed["claims"]["human_admin"]["sub"] = Value::String(format!(
        "client:{}",
        text(&data["claims"]["human_admin"], "client_id")
    ));
    assert!(!valid_access(&changed, &changed["claims"]["human_admin"]));
    let rotated = cases
        .iter()
        .find(|c| text(c, "name") == "rotated_token")
        .unwrap();
    let mut changed = data.clone();
    changed["claims"]["rotated"]["iss"] = Value::String("other".into());
    assert_eq!(introspection(&changed, rotated), "inactive");
    let issuance = data["issuance"].as_array().unwrap();
    require_names(issuance, &["confidential", "public", "deleted"]);
    for case in issuance {
        let caller = &data["registrations"][text(case, "caller")];
        let result = if text(caller, "type") == "confidential"
            && text(case, "state") == "enabled"
            && !text(caller, "target").is_empty()
        {
            "ok"
        } else {
            "invalid_client"
        };
        assert_eq!(result, text(case, "result"));
    }
}

#[test]
fn consumer_examples() {
    let data: Value = serde_json::from_str(FIXTURE).unwrap();
    let consumers = data["consumers"].as_array().unwrap();
    require_names(
        consumers,
        &[
            "api_b",
            "api_c",
            "human_api_b",
            "issuer_substitution",
            "id_substitution",
            "expired",
            "admin",
            "user_admin",
            "machine_admin",
            "disabled_user",
            "removed_admin",
            "deleted_client_admin",
            "deleted_client_userinfo",
            "machine_userinfo",
            "offline_deleted",
            "offline_revoked",
            "offline_disabled",
            "deleted_client_userinfo_no_openid",
            "refresh_api",
            "refresh_userinfo",
            "refresh_admin",
            "id_userinfo",
            "id_admin",
            "human_api_c",
            "api_missing_scope",
        ],
    );
    for case in consumers {
        assert!(consumer(&data, case) == text(case, "result") && !text(case, "name").is_empty());
    }
}

#[test]
fn scope_examples() {
    let data: Value = serde_json::from_str(FIXTURE).unwrap();
    let registrations = data["scope_registration"].as_array().unwrap();
    assert_eq!(registrations.len(), 13);
    for item in registrations {
        assert_eq!(
            valid_scope_list(item["scopes"].as_array().unwrap()),
            item["valid"].as_bool().unwrap()
        );
    }
    let requests = data["scope_requests"].as_array().unwrap();
    assert_eq!(requests.len(), 6);
    for item in requests {
        let allow = item["allow"].as_array().unwrap();
        let requested = item["request"].as_array().unwrap();
        let ok = valid_scope_list(allow)
            && valid_scope_list(requested)
            && requested.iter().all(|scope| allow.contains(scope));
        assert_eq!(ok, text(item, "result") == "ok");
    }
    assert!(
        requests
            .iter()
            .any(|item| item["request"].as_array().unwrap().is_empty()
                && text(item, "result") == "invalid_scope")
    );
}
