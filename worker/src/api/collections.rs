use axum::{
    Json, Router,
    extract::{Path, State as AxumState},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;
use crate::access::{self, Role, UserAccess, deny};
use crate::auth::Headers;
use crate::db::models::{Collection, CollectionGroup, Membership, UserCollection};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/collections", get(list_all_collections))
        .route(
            "/api/organizations/{org_id}/collections",
            get(list_org_collections).post(post_collection),
        )
        .route(
            "/api/organizations/{org_id}/collections/details",
            get(list_org_collection_details),
        )
        .route(
            "/api/organizations/{org_id}/collections/{col_id}",
            get(get_collection).put(put_collection).post(put_collection).delete(delete_collection),
        )
        .route(
            "/api/organizations/{org_id}/collections/{col_id}/details",
            get(get_collection),
        )
        .route(
            "/api/organizations/{org_id}/collections/{col_id}/users",
            get(list_collection_users).put(set_collection_users),
        )
        .route("/api/organizations/{org_id}/collections/{col_id}/delete", post(delete_collection))
        .route("/api/organizations/{org_id}/collections/bulk-access", post(bulk_collection_access))
}

pub(crate) fn collection_to_json(c: &Collection) -> Value {
    json!({
        "Object": "collectionDetails",
        "Id": c.uuid,
        "OrganizationId": c.org_uuid,
        "Name": c.name,
        "ExternalId": c.external_id,
        "ReadOnly": false,
        "HidePasswords": false,
        "Manage": true,
    })
}

/// A collection as one user sees it.
pub(crate) fn collection_to_json_for(c: &Collection, access: &UserAccess) -> Value {
    let flags = access.collection_flags(c);
    let mut v = collection_to_json(c);
    v["ReadOnly"] = json!(flags.is_none_or(|f| f.read_only));
    v["HidePasswords"] = json!(flags.is_some_and(|f| f.hide_passwords));
    v["Manage"] = json!(access.collection_manageable(c));
    v
}

/// Admin console shape: adds who is assigned. Only built for callers who may manage.
async fn collection_details(state: &AppState, c: &Collection, access: &UserAccess) -> Value {
    let mut v = collection_to_json_for(c, access);
    let mut users = Vec::new();
    for a in UserCollection::find_by_collection(&state.db, &c.uuid).await.unwrap_or_default() {
        if let Ok(Some(m)) = Membership::find_by_user_and_org(&state.db, &a.user_uuid, &c.org_uuid).await {
            users.push(json!({
                "id": m.uuid, "readOnly": a.read_only == 1,
                "hidePasswords": a.hide_passwords == 1, "manage": a.manage == 1,
            }));
        }
    }
    let groups: Vec<Value> = CollectionGroup::find_by_collection(&state.db, &c.uuid)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|g| json!({
            "id": g.groups_uuid, "readOnly": g.read_only == 1,
            "hidePasswords": g.hide_passwords == 1, "manage": g.manage == 1,
        }))
        .collect();
    v["Object"] = json!("collectionAccessDetails");
    v["Assigned"] = json!(access.collection_in_sync(c));
    v["Unmanaged"] = json!(users.iter().all(|u| u["manage"] != json!(true)) && groups.iter().all(|g| g["manage"] != json!(true)));
    v["Users"] = Value::Array(users);
    v["Groups"] = Value::Array(groups);
    v
}

fn list(data: Vec<Value>) -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(json!({ "Object": "list", "Data": data, "ContinuationToken": Value::Null })))
}

#[derive(Deserialize)]
struct CollectionData {
    name: String,
    #[serde(default, alias = "externalId")]
    external_id: Option<String>,
    /// Full PUT shape: re-key the collection's user ACLs in the same call.
    /// `id` here is a Membership uuid (translated to user_uuid below).
    #[serde(default)]
    users: Option<Vec<CollectionUserEntry>>,
    /// Full PUT shape: re-key the collection's group ACLs in the same call.
    #[serde(default)]
    groups: Option<Vec<CollectionGroupEntry>>,
}

#[worker::send]
async fn list_all_collections(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
) -> impl IntoResponse {
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let mut data = Vec::new();
    for org_id in access.org_ids() {
        for c in Collection::find_by_org(&state.db, org_id).await.unwrap_or_default() {
            if access.collection_in_sync(&c) {
                data.push(collection_to_json_for(&c, &access));
            }
        }
    }
    list(data)
}

/// Collections of one organisation for the admin console (Manager and above).
/// Without full access a manager only sees the ones assigned to them.
async fn org_collection_list(
    state: &AppState,
    headers: &Headers,
    org_id: &str,
    details: bool,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = access::require(state, &headers.user.uuid, org_id, Role::Manager).await {
        return e;
    }
    let access = match access::load_access(state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Ok(cs) = Collection::find_by_org(&state.db, org_id).await else { return access::db_error() };
    let mut data = Vec::new();
    for c in cs.iter().filter(|c| access.full(org_id) || access.collection_flags(c).is_some()) {
        data.push(if details {
            collection_details(state, c, &access).await
        } else {
            collection_to_json_for(c, &access)
        });
    }
    list(data)
}

#[worker::send]
async fn list_org_collections(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(org_id): Path<String>,
) -> impl IntoResponse {
    org_collection_list(&state, &headers, &org_id, false).await
}

#[worker::send]
async fn list_org_collection_details(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(org_id): Path<String>,
) -> impl IntoResponse {
    org_collection_list(&state, &headers, &org_id, true).await
}

/// Validate a requested user/group assignment against the organisation before
/// anything is written. Returns `(entry, membership)` pairs.
async fn check_assignment<'a>(
    state: &AppState,
    org_id: &str,
    users: &'a [CollectionUserEntry],
    groups: &[CollectionGroupEntry],
) -> Result<Vec<(&'a CollectionUserEntry, Membership)>, access::Denied> {
    let ids: Vec<String> = users.iter().map(|u| u.id.clone()).collect();
    let members = access::org_members(state, org_id, &ids).await?;
    let group_ids: Vec<String> = groups.iter().map(|g| g.id.clone()).collect();
    access::org_groups(state, org_id, &group_ids).await?;
    Ok(users.iter().zip(members).collect())
}

async fn write_users(state: &AppState, col_id: &str, users: Vec<(&CollectionUserEntry, Membership)>) {
    let _drop = UserCollection::delete_all_by_collection(&state.db, col_id).await;
    for (entry, m) in users {
        // Members with access_all need no per-collection row.
        if m.access_all == 1 {
            continue;
        }
        let acl = UserCollection::new(m.user_uuid, col_id.to_owned(), entry.read_only, entry.hide_passwords, entry.manage);
        let _save = acl.upsert(&state.db).await;
    }
}

async fn write_groups(state: &AppState, col_id: &str, groups: &[CollectionGroupEntry]) {
    let _drop = CollectionGroup::delete_all_by_collection(&state.db, col_id).await;
    for g in groups {
        let cg = CollectionGroup::new(col_id.to_owned(), g.id.clone(), g.read_only, g.hide_passwords, g.manage);
        let _set = cg.set(&state.db).await;
    }
}

async fn changed(state: &AppState, headers: &Headers, org_id: &str, event: i32) {
    crate::api::events::log_org_event(state, event, org_id, &headers.user.uuid, None, headers.device.atype).await;
    crate::api::notify::notify_org(state, org_id, crate::api::notify::kind::SYNC_VAULT, org_id).await;
}

#[worker::send]
async fn post_collection(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(org_id): Path<String>,
    Json(body): Json<CollectionData>,
) -> impl IntoResponse {
    let actor = match access::require(&state, &headers.user.uuid, &org_id, Role::Manager).await {
        Ok(m) => m,
        Err(e) => return e,
    };
    if actor.atype == access::MANAGER && actor.access_all != 1 {
        return deny(StatusCode::BAD_REQUEST, "You don't have permission to create collections");
    }
    let users = body.users.unwrap_or_default();
    let groups = body.groups.unwrap_or_default();
    let members = match check_assignment(&state, &org_id, &users, &groups).await {
        Ok(m) => m,
        Err(e) => return e,
    };
    let mut col = Collection::new(org_id.clone(), body.name);
    col.external_id = body.external_id;
    if col.save(&state.db).await.is_err() {
        return deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to save collection");
    }
    write_users(&state, &col.uuid, members).await;
    write_groups(&state, &col.uuid, &groups).await;
    changed(&state, &headers, &org_id, crate::api::events::event_type::COLLECTION_CREATED).await;
    match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => (StatusCode::OK, Json(collection_details(&state, &col, &a).await)),
        Err(e) => e,
    }
}

/// The collection, provided the caller is Manager+ and manages this one.
async fn load_managed_collection(
    state: &AppState,
    headers: &Headers,
    org_id: &str,
    col_id: &str,
) -> Result<(Collection, UserAccess), access::Denied> {
    access::require(state, &headers.user.uuid, org_id, Role::Manager).await?;
    let access = access::load_access(state, &headers.user.uuid).await?;
    let c = Collection::find_by_uuid(&state.db, col_id)
        .await
        .map_err(|_| access::db_error())?
        .filter(|c| c.org_uuid == org_id)
        .ok_or_else(|| deny(StatusCode::NOT_FOUND, "Collection not found"))?;
    if !access.collection_manageable(&c) {
        return Err(deny(StatusCode::NOT_FOUND, "Collection not found"));
    }
    Ok((c, access))
}

#[worker::send]
async fn get_collection(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path((org_id, col_id)): Path<(String, String)>,
) -> impl IntoResponse {
    match load_managed_collection(&state, &headers, &org_id, &col_id).await {
        Ok((c, a)) => (StatusCode::OK, Json(collection_details(&state, &c, &a).await)),
        Err(e) => e,
    }
}

#[worker::send]
async fn put_collection(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path((org_id, col_id)): Path<(String, String)>,
    Json(body): Json<CollectionData>,
) -> impl IntoResponse {
    let mut c = match load_managed_collection(&state, &headers, &org_id, &col_id).await {
        Ok((c, _)) => c,
        Err(e) => return e,
    };
    let users = body.users;
    let groups = body.groups;
    let members = match check_assignment(
        &state,
        &org_id,
        users.as_deref().unwrap_or_default(),
        groups.as_deref().unwrap_or_default(),
    )
    .await
    {
        Ok(m) => m,
        Err(e) => return e,
    };
    c.name = body.name;
    c.external_id = body.external_id;
    if c.save(&state.db).await.is_err() {
        return deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to save collection");
    }
    if users.is_some() {
        write_users(&state, &col_id, members).await;
    }
    if let Some(groups) = groups.as_deref() {
        write_groups(&state, &col_id, groups).await;
    }
    changed(&state, &headers, &org_id, crate::api::events::event_type::COLLECTION_UPDATED).await;
    match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => (StatusCode::OK, Json(collection_details(&state, &c, &a).await)),
        Err(e) => e,
    }
}

#[worker::send]
async fn delete_collection(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path((org_id, col_id)): Path<(String, String)>,
) -> impl IntoResponse {
    let c = match load_managed_collection(&state, &headers, &org_id, &col_id).await {
        Ok((c, _)) => c,
        Err(e) => return e,
    };
    // D1 doesn't enforce the foreign keys, so clean up by hand.
    let bind = worker::wasm_bindgen::JsValue::from_str(&col_id);
    for sql in [
        "DELETE FROM ciphers_collections WHERE collection_uuid = ?1",
        "DELETE FROM users_collections WHERE collection_uuid = ?1",
        "DELETE FROM collections_groups WHERE collections_uuid = ?1",
    ] {
        if let Ok(stmt) = state.db.prepare(sql).bind(&[bind.clone()]) {
            let _r = stmt.run().await;
        }
    }
    if c.delete(&state.db).await.is_err() {
        return deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to delete collection");
    }
    changed(&state, &headers, &org_id, crate::api::events::event_type::COLLECTION_DELETED).await;
    (StatusCode::OK, Json(json!({})))
}

#[worker::send]
async fn list_collection_users(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path((org_id, col_id)): Path<(String, String)>,
) -> impl IntoResponse {
    let (c, a) = match load_managed_collection(&state, &headers, &org_id, &col_id).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    let details = collection_details(&state, &c, &a).await;
    let mut data: Vec<Value> = details["Users"].as_array().cloned().unwrap_or_default();
    data.extend(details["Groups"].as_array().cloned().unwrap_or_default());
    (StatusCode::OK, Json(Value::Array(data)))
}

#[derive(Deserialize)]
struct CollectionGroupEntry {
    id: String,
    #[serde(default, rename = "readOnly")]
    read_only: bool,
    #[serde(default, rename = "hidePasswords")]
    hide_passwords: bool,
    #[serde(default)]
    manage: bool,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct CollectionUsersBody {
    #[serde(default)]
    users: Vec<CollectionUserEntry>,
    #[serde(default)]
    groups: Vec<CollectionGroupEntry>,
}

#[derive(Deserialize)]
struct CollectionUserEntry {
    id: String,
    #[serde(default, rename = "readOnly")]
    read_only: bool,
    #[serde(default, rename = "hidePasswords")]
    hide_passwords: bool,
    #[serde(default)]
    manage: bool,
}

#[worker::send]
async fn set_collection_users(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path((org_id, col_id)): Path<(String, String)>,
    Json(body): Json<CollectionUsersBody>,
) -> impl IntoResponse {
    if let Err(e) = load_managed_collection(&state, &headers, &org_id, &col_id).await {
        return e;
    }
    let members = match check_assignment(&state, &org_id, &body.users, &body.groups).await {
        Ok(m) => m,
        Err(e) => return e,
    };
    write_users(&state, &col_id, members).await;
    write_groups(&state, &col_id, &body.groups).await;
    changed(&state, &headers, &org_id, crate::api::events::event_type::COLLECTION_UPDATED).await;
    (StatusCode::OK, Json(json!([])))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkCollectionAccessBody {
    collection_ids: Vec<String>,
    #[serde(default)]
    groups: Vec<CollectionGroupEntry>,
    #[serde(default)]
    users: Vec<CollectionUserEntry>,
}

/// Replace the user/group ACLs on each named collection with a fresh set.
/// Mirrors upstream `post_bulk_access_collections`.
#[worker::send]
async fn bulk_collection_access(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(org_id): Path<String>,
    Json(body): Json<BulkCollectionAccessBody>,
) -> impl IntoResponse {
    // Check every collection before changing any.
    let mut collections = Vec::new();
    for col_id in &body.collection_ids {
        match load_managed_collection(&state, &headers, &org_id, col_id).await {
            Ok((c, _)) => collections.push(c),
            Err(e) => return e,
        }
    }
    for c in &collections {
        let members = match check_assignment(&state, &org_id, &body.users, &body.groups).await {
            Ok(m) => m,
            Err(e) => return e,
        };
        write_users(&state, &c.uuid, members).await;
        write_groups(&state, &c.uuid, &body.groups).await;
        changed(&state, &headers, &org_id, crate::api::events::event_type::COLLECTION_UPDATED).await;
    }
    (StatusCode::OK, Json(json!({})))
}
