use axum::{Json, Router, extract::State as AxumState, http::StatusCode, response::IntoResponse, routing::get};
use serde_json::{Value, json};

use crate::AppState;
use crate::api::ciphers::Extras;
use crate::api::collections::collection_to_json_for;
use crate::api::folders::folder_to_json;
use crate::api::organizations::membership_json;
use crate::api::sends::send_json;
use crate::auth::Headers;
use crate::db::models::{Cipher, Collection, Folder, Membership, OrgPolicy, Organization, Send, TwoFactor};

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/sync", get(get_sync))
}

fn profile_for_sync(
    u: &crate::db::models::User,
    organizations: &[Value],
    two_factor_enabled: bool,
) -> Value {
    json!({
        "Object": "profile",
        "Id": u.uuid,
        "Name": u.name,
        "Email": u.email,
        "EmailVerified": u.verified_at.is_some(),
        "Premium": true,
        "PremiumFromOrganization": false,
        "MasterPasswordHint": u.password_hint,
        "Culture": "en-US",
        "TwoFactorEnabled": two_factor_enabled,
        "Key": u.akey,
        "PrivateKey": u.private_key,
        "SecurityStamp": u.security_stamp,
        "ForcePasswordReset": false,
        "UsesKeyConnector": false,
        "AvatarColor": u.avatar_color,
        "Organizations": organizations,
        "Providers": [],
        "ProviderOrganizations": [],
    })
}

fn policy_to_json(p: &OrgPolicy) -> Value {
    let data: Value = serde_json::from_str(&p.data).unwrap_or(Value::Null);
    json!({
        "Object": "policy",
        "Id": p.uuid,
        "OrganizationId": p.org_uuid,
        "Type": p.atype,
        "Data": data,
        "Enabled": p.enabled == 1,
    })
}

#[worker::send]
async fn get_sync(AxumState(state): AxumState<AppState>, headers: Headers) -> impl IntoResponse {
    let user = &headers.user;

    let folders = Folder::find_by_user(&state.db, &user.uuid).await.unwrap_or_default();
    let access = match crate::access::load_access(&state, &user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let extras = match Extras::load(&state, &user.uuid).await {
        Ok(e) => e,
        Err(e) => return e,
    };
    let ciphers = match Cipher::find_visible(&state.db, &access, &extras).await {
        Ok(c) => c,
        Err(_) => return crate::access::db_error(),
    };
    let memberships = Membership::find_by_user(&state.db, &user.uuid).await.unwrap_or_default();
    let mut organizations_json = Vec::new();
    let mut collections_json: Vec<Value> = Vec::new();
    let mut policies_json: Vec<Value> = Vec::new();
    // Nothing about an organisation is sent until the membership is confirmed.
    for m in memberships.iter().filter(|m| m.status == crate::access::CONFIRMED) {
        let org_name = match Organization::find_by_uuid(&state.db, &m.org_uuid).await {
            Ok(Some(o)) => o.name,
            _ => "(unknown)".to_owned(),
        };
        organizations_json.push(membership_json(m, &org_name));
        if let Ok(cs) = Collection::find_by_org(&state.db, &m.org_uuid).await {
            for c in cs.iter().filter(|c| access.collection_in_sync(c)) {
                collections_json.push(collection_to_json_for(c, &access));
            }
        }
        if let Ok(ps) = OrgPolicy::find_by_org(&state.db, &m.org_uuid).await {
            policies_json.extend(ps.iter().map(policy_to_json));
        }
    }

    let folders_json: Vec<Value> = folders.iter().map(folder_to_json).collect();
    let ciphers_json: Vec<Value> = ciphers.iter().map(|c| extras.response(&state, &access, c)).collect();

    let sends = Send::find_by_user(&state.db, &user.uuid).await.unwrap_or_default();
    let sends_json: Vec<Value> = sends.iter().map(send_json).collect();

    let two_factor_enabled = TwoFactor::find_by_user(&state.db, &user.uuid)
        .await
        .map(|fs| fs.iter().any(|f| f.enabled == 1))
        .unwrap_or(false);

    let equivalent_domains: Value = serde_json::from_str(&user.equivalent_domains).unwrap_or(Value::Null);
    let excluded_globals: Value = serde_json::from_str(&user.excluded_globals).unwrap_or(json!([]));

    let body = json!({
        "Object": "sync",
        "Profile": profile_for_sync(user, &organizations_json, two_factor_enabled),
        "Folders": folders_json,
        "Collections": collections_json,
        "Policies": policies_json,
        "Ciphers": ciphers_json,
        "Domains": {
            "Object": "domains",
            "EquivalentDomains": equivalent_domains,
            "GlobalEquivalentDomains": [],
            "ExcludedGlobalEquivalentDomains": excluded_globals,
        },
        "Sends": sends_json,
        "unofficialServer": true,
    });
    (StatusCode::OK, Json(body))
}
