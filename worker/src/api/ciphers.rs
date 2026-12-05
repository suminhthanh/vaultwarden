use axum::{
    Json, Router,
    extract::{Path, State as AxumState},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post, put},
};
use chrono::{SecondsFormat, Utc};
use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;
use crate::access::{self, CONFIRMED, Denied, Flags, Role, UserAccess, deny};
use crate::api::notify::{kind, notify_user};
use crate::auth::Headers;
use crate::db::models::{Archive, Attachment, CipherCollection, Cipher, Collection, Favorite, FolderCipher};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/ciphers", get(list_ciphers).post(post_cipher))
        .route(
            "/api/ciphers/{uuid}",
            get(get_cipher).put(put_cipher).delete(delete_cipher_soft),
        )
        .route("/api/ciphers/{uuid}/details", get(get_cipher))
        .route("/api/ciphers/{uuid}/delete", put(delete_cipher_soft).post(delete_cipher_soft))
        .route("/api/ciphers/{uuid}/restore", put(restore_cipher).post(restore_cipher))
        .route("/api/ciphers/{uuid}/restore-admin", put(restore_cipher).post(restore_cipher))
        .route("/api/ciphers/{uuid}/delete-admin", delete(delete_cipher_hard).put(delete_cipher_soft).post(delete_cipher_soft))
        .route(
            "/api/ciphers/{uuid}/partial",
            put(put_cipher_partial).post(put_cipher_partial),
        )
        .route(
            "/api/ciphers/{uuid}/collections",
            put(put_cipher_collections).post(put_cipher_collections),
        )
        .route(
            "/api/ciphers/{uuid}/collections_v2",
            put(put_cipher_collections).post(put_cipher_collections),
        )
        .route(
            "/api/ciphers/{uuid}/collections-admin",
            put(put_cipher_collections).post(put_cipher_collections),
        )
        .route(
            "/api/ciphers/{uuid}/share",
            put(share_cipher).post(share_cipher),
        )
        .route("/api/ciphers/delete", put(bulk_delete_soft).post(bulk_delete_soft))
        .route("/api/ciphers/delete-admin", put(bulk_delete_soft).post(bulk_delete_soft))
        .route("/api/ciphers/restore", put(bulk_restore).post(bulk_restore))
        .route("/api/ciphers/restore-admin", put(bulk_restore).post(bulk_restore))
        .route("/api/ciphers/move", put(bulk_move).post(bulk_move))
        .route("/api/ciphers/share", put(bulk_share).post(bulk_share))
        .route("/api/ciphers/bulk-collections", put(bulk_collections).post(bulk_collections))
        .route("/api/ciphers/create", post(post_cipher))
        .route("/api/ciphers/purge", post(purge_user_ciphers))
        .route("/api/ciphers/import", post(import_ciphers))
        .route("/api/ciphers/import-organization", post(import_ciphers))
        .route("/api/ciphers/organization-details", get(list_org_ciphers))
        .route("/api/ciphers/{uuid}/archive", put(archive_cipher).post(archive_cipher))
        .route("/api/ciphers/{uuid}/unarchive", put(unarchive_cipher).post(unarchive_cipher))
        .route("/api/ciphers/archive", put(bulk_archive))
        .route("/api/ciphers/unarchive", put(bulk_unarchive))
        .route("/api/ciphers/{uuid}/admin", get(get_cipher).put(put_cipher).post(put_cipher).delete(delete_cipher_hard))
        .route("/api/ciphers/admin", post(post_cipher))
}

#[derive(Deserialize)]
pub(crate) struct AttachmentRekey {
    #[serde(default, rename = "fileName")]
    pub file_name: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
}

/// Wire shape for `/api/ciphers` POST/PUT bodies — Bitwarden client format.
#[allow(dead_code)]
#[derive(Deserialize)]
pub(crate) struct CipherData {
    #[serde(default)]
    pub id: Option<String>,
    /// `{attachmentId: {fileName, key}}`, sent when attachments are re-keyed.
    #[serde(default)]
    pub attachments2: Option<HashMap<String, AttachmentRekey>>,
    #[serde(default, rename = "folderId", alias = "folder_id", alias = "folderID")]
    pub folder_id: Option<String>,
    #[serde(default, rename = "organizationId", alias = "organization_id", alias = "organizationID")]
    pub organization_id: Option<String>,
    #[serde(default, rename = "collectionIds", alias = "collection_ids", alias = "CollectionIds")]
    pub collection_ids: Option<Vec<String>>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(rename = "type")]
    pub atype: i32,
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub fields: Option<Value>,
    #[serde(default)]
    pub login: Option<Value>,
    #[serde(default, rename = "secureNote", alias = "secure_note")]
    pub secure_note: Option<Value>,
    #[serde(default)]
    pub card: Option<Value>,
    #[serde(default)]
    pub identity: Option<Value>,
    #[serde(default, rename = "sshKey", alias = "ssh_key")]
    pub ssh_key: Option<Value>,
    #[serde(default)]
    pub favorite: Option<bool>,
    #[serde(default)]
    pub reprompt: Option<i32>,
    #[serde(default, rename = "passwordHistory", alias = "password_history")]
    pub password_history: Option<Value>,
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn err_json(code: StatusCode, msg: &str) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "ErrorModel": { "Message": msg }, "Object": "error", "Message": msg })))
}

/// Parses any string that already looks like a JSON value, otherwise wraps in null.
/// Upstream stores typed sub-objects (login, card, identity, …) plus password_history /
/// fields as JSON strings on the cipher row, then re-parses them on the way out.
/// For a given user, return the folder UUID a cipher is linked to (if any).
/// `folders_ciphers` is many-to-many globally, but Bitwarden semantics expect
/// at most one folder per `(cipher, user)`, so we filter to folders the user
/// actually owns.
async fn folder_for_user_cipher(
    state: &AppState,
    user_uuid: &str,
    cipher_uuid: &str,
) -> Option<String> {
    let folder_ids = FolderCipher::list_by_cipher(&state.db, cipher_uuid).await.ok()?;
    if folder_ids.is_empty() {
        return None;
    }
    let user_folders = crate::db::models::Folder::find_by_user(&state.db, user_uuid).await.ok()?;
    let owned: HashSet<String> = user_folders.into_iter().map(|f| f.uuid).collect();
    folder_ids.into_iter().find(|id| owned.contains(id))
}

/// Replace the user's folder linkage for a cipher. Other users' linkages on
/// org-shared ciphers stay untouched.
async fn set_cipher_folder(
    state: &AppState,
    user_uuid: &str,
    cipher_uuid: &str,
    folder_id: Option<&str>,
) {
    if let (Ok(existing), Ok(user_folders)) = (
        FolderCipher::list_by_cipher(&state.db, cipher_uuid).await,
        crate::db::models::Folder::find_by_user(&state.db, user_uuid).await,
    ) {
        let owned: HashSet<String> =
            user_folders.into_iter().map(|f| f.uuid).collect();
        for fid in existing.iter().filter(|id| owned.contains(id.as_str())) {
            let _result = FolderCipher::unset(&state.db, cipher_uuid, fid).await;
        }
        if let Some(fid) = folder_id.filter(|s| owned.contains(*s)) {
            let _result = FolderCipher::set(&state.db, cipher_uuid, fid).await;
        }
    }
}

fn data_text_for(d: &CipherData) -> String {
    let v = match d.atype {
        1 => d.login.clone().unwrap_or(Value::Null),
        2 => d.secure_note.clone().unwrap_or(Value::Null),
        3 => d.card.clone().unwrap_or(Value::Null),
        4 => d.identity.clone().unwrap_or(Value::Null),
        5 => d.ssh_key.clone().unwrap_or(Value::Null),
        _ => Value::Null,
    };
    serde_json::to_string(&v).unwrap_or_else(|_| "{}".into())
}

fn parse_json_or_null(s: Option<&str>) -> Value {
    s.and_then(|s| serde_json::from_str::<Value>(s).ok()).unwrap_or(Value::Null)
}

#[allow(dead_code)]
pub(crate) fn cipher_to_json_with_collections(
    c: &Cipher,
    favorite: bool,
    collection_ids: &[String],
) -> Value {
    cipher_to_json_full(c, favorite, collection_ids, None)
}

pub(crate) fn cipher_to_json_full(
    c: &Cipher,
    favorite: bool,
    collection_ids: &[String],
    folder_id: Option<&str>,
) -> Value {
    cipher_to_json_inner(c, favorite, collection_ids, folder_id, Value::Null)
}

/// Build the full cipher response with attachments resolved through R2's url
/// shape. Use this from handlers that have an AppState (sync, single-cipher
/// fetch) so the client gets an immediately-usable Url for each attachment.
pub(crate) async fn cipher_to_json_with_attachments(
    state: &AppState,
    c: &Cipher,
    favorite: bool,
    collection_ids: &[String],
    folder_id: Option<&str>,
) -> Value {
    use crate::db::models::Attachment;
    let attachments_value = match Attachment::find_by_cipher(&state.db, &c.uuid).await {
        Ok(rows) if !rows.is_empty() => Value::Array(
            rows.iter()
                .map(|a| crate::api::attachments::attachment_json(state, a))
                .collect(),
        ),
        _ => Value::Null,
    };
    cipher_to_json_inner(c, favorite, collection_ids, folder_id, attachments_value)
}

fn cipher_to_json_inner(
    c: &Cipher,
    favorite: bool,
    collection_ids: &[String],
    folder_id: Option<&str>,
    attachments: Value,
) -> Value {
    let data = parse_json_or_null(Some(c.data.as_str()));
    let fields = parse_json_or_null(c.fields.as_deref());
    let password_history = parse_json_or_null(c.password_history.as_deref());

    let (login, secure_note, card, identity, ssh_key) = match c.atype {
        1 => (data.clone(), Value::Null, Value::Null, Value::Null, Value::Null),
        2 => (Value::Null, data.clone(), Value::Null, Value::Null, Value::Null),
        3 => (Value::Null, Value::Null, data.clone(), Value::Null, Value::Null),
        4 => (Value::Null, Value::Null, Value::Null, data.clone(), Value::Null),
        5 => (Value::Null, Value::Null, Value::Null, Value::Null, data.clone()),
        _ => (Value::Null, Value::Null, Value::Null, Value::Null, Value::Null),
    };

    json!({
        "Object": "cipherDetails",
        "Id": c.uuid,
        "Type": c.atype,
        "Name": c.name,
        "Notes": c.notes,
        "Fields": fields,
        "Login": login,
        "SecureNote": secure_note,
        "Card": card,
        "Identity": identity,
        "SshKey": ssh_key,
        "Key": c.key,
        "FolderId": folder_id,
        "OrganizationId": c.organization_uuid,
        "OrganizationUseTotp": c.organization_uuid.is_some(),
        "Favorite": favorite,
        "Reprompt": c.reprompt.unwrap_or(0),
        "Edit": true,
        "ViewPassword": true,
        "Attachments": attachments,
        "PasswordHistory": password_history,
        "CollectionIds": collection_ids,
        "RevisionDate": c.updated_at,
        "CreationDate": c.created_at,
        "DeletedDate": c.deleted_at,
    })
}

/// Collection ids of one cipher, restricted to collections of its own organisation.
pub(crate) async fn cipher_collection_ids(state: &AppState, c: &Cipher) -> Vec<String> {
    if c.organization_uuid.is_none() {
        return Vec::new();
    }
    CipherCollection::list_by_cipher_same_org(&state.db, &c.uuid).await.unwrap_or_default()
}

/// Load a cipher and what the caller may do with it. No access reads as "not found".
pub(crate) async fn load_cipher(
    state: &AppState,
    access: &UserAccess,
    uuid: &str,
) -> Result<(Cipher, Vec<String>, Flags), Denied> {
    let cipher = Cipher::find_by_uuid(&state.db, uuid)
        .await
        .map_err(|_| access::db_error())?
        .ok_or_else(|| deny(StatusCode::NOT_FOUND, "Cipher not found"))?;
    let cols = cipher_collection_ids(state, &cipher).await;
    let flags = access.cipher(&cipher, &cols).ok_or_else(|| deny(StatusCode::NOT_FOUND, "Cipher not found"))?;
    Ok((cipher, cols, flags))
}

async fn load_for_write(
    state: &AppState,
    access: &UserAccess,
    uuid: &str,
) -> Result<(Cipher, Vec<String>, Flags), Denied> {
    let loaded = load_cipher(state, access, uuid).await?;
    if !loaded.2.write() {
        return Err(deny(StatusCode::BAD_REQUEST, "Cipher is not write accessible"));
    }
    Ok(loaded)
}

/// Everything a cipher response needs beyond the row itself, fetched for all of
/// a user's candidate ciphers at once: lists must not query D1 per item.
pub(crate) struct Extras {
    /// cipher uuid -> collection ids of the cipher's own organisation
    pub cols: HashMap<String, Vec<String>>,
    favorites: HashSet<String>,
    folders: HashMap<String, String>,
    attachments: HashMap<String, Vec<Attachment>>,
}

/// Own ciphers and those of organisations where `?1` is confirmed.
const IN_SCOPE: &str = "(x.user_uuid = ?1 OR x.organization_uuid IN \
    (SELECT org_uuid FROM users_organizations WHERE user_uuid = ?1 AND status = 2))";

impl Extras {
    pub async fn load(state: &AppState, user_uuid: &str) -> Result<Self, Denied> {
        #[derive(Deserialize)]
        struct Pair {
            cipher_uuid: String,
            value: String,
        }
        async fn rows<T: serde::de::DeserializeOwned>(state: &AppState, user: &str, sql: String) -> Result<Vec<T>, Denied> {
            let stmt = state
                .db
                .prepare(sql)
                .bind(&[worker::wasm_bindgen::JsValue::from_str(user)])
                .map_err(|_| access::db_error())?;
            stmt.all().await.and_then(|r| r.results::<T>()).map_err(|_| access::db_error())
        }

        let mut cols: HashMap<String, Vec<String>> = HashMap::new();
        let sql = format!(
            "SELECT cc.cipher_uuid AS cipher_uuid, cc.collection_uuid AS value FROM ciphers_collections cc \
             JOIN ciphers x ON x.uuid = cc.cipher_uuid \
             JOIN collections c ON c.uuid = cc.collection_uuid AND c.org_uuid = x.organization_uuid WHERE {IN_SCOPE}"
        );
        for r in rows::<Pair>(state, user_uuid, sql).await? {
            cols.entry(r.cipher_uuid).or_default().push(r.value);
        }
        let sql = "SELECT cipher_uuid, user_uuid AS value FROM favorites WHERE user_uuid = ?1".to_owned();
        let favorites = rows::<Pair>(state, user_uuid, sql).await?.into_iter().map(|r| r.cipher_uuid).collect();
        let sql = "SELECT fc.cipher_uuid AS cipher_uuid, fc.folder_uuid AS value FROM folders_ciphers fc \
                   JOIN folders f ON f.uuid = fc.folder_uuid WHERE f.user_uuid = ?1"
            .to_owned();
        let folders = rows::<Pair>(state, user_uuid, sql).await?.into_iter().map(|r| (r.cipher_uuid, r.value)).collect();
        let sql = format!("SELECT a.* FROM attachments a JOIN ciphers x ON x.uuid = a.cipher_uuid WHERE {IN_SCOPE}");
        let mut attachments: HashMap<String, Vec<Attachment>> = HashMap::new();
        for a in rows::<Attachment>(state, user_uuid, sql).await? {
            attachments.entry(a.cipher_uuid.clone()).or_default().push(a);
        }
        Ok(Self { cols, favorites, folders, attachments })
    }

    pub fn collections(&self, cipher_uuid: &str) -> &[String] {
        self.cols.get(cipher_uuid).map_or(&[], Vec::as_slice)
    }

    /// The response for one cipher as seen by `access.user_uuid`.
    pub fn response(&self, state: &AppState, access: &UserAccess, c: &Cipher) -> Value {
        let cols = self.collections(&c.uuid);
        let attachments = self.attachments.get(&c.uuid).map_or(Value::Null, |rows| {
            Value::Array(rows.iter().map(|a| crate::api::attachments::attachment_json(state, a)).collect())
        });
        let v = cipher_to_json_inner(
            c,
            self.favorites.contains(&c.uuid),
            &access.visible_ids(c, cols),
            self.folders.get(&c.uuid).map(String::as_str),
            attachments,
        );
        with_flags(v, access, c, cols)
    }
}

fn with_flags(mut v: Value, access: &UserAccess, c: &Cipher, cols: &[String]) -> Value {
    let flags = access.cipher(c, cols).unwrap_or(Flags { read_only: true, hide_passwords: true, manage: false });
    v["Edit"] = json!(flags.write());
    v["ViewPassword"] = json!(!flags.hide_passwords);
    v["permissions"] = json!({ "delete": flags.write(), "restore": flags.write() });
    v
}

/// The response for a single cipher (use `Extras` for lists).
pub(crate) async fn cipher_response(state: &AppState, access: &UserAccess, c: &Cipher) -> Value {
    let cols = cipher_collection_ids(state, c).await;
    let favorite = Favorite::is_favorite(&state.db, &access.user_uuid, &c.uuid).await.unwrap_or(false);
    let folder = folder_for_user_cipher(state, &access.user_uuid, &c.uuid).await;
    let v = cipher_to_json_with_attachments(state, c, favorite, &access.visible_ids(c, &cols), folder.as_deref()).await;
    with_flags(v, access, c, &cols)
}

async fn respond(state: &AppState, user_uuid: &str, c: &Cipher) -> (StatusCode, Json<Value>) {
    match access::load_access(state, user_uuid).await {
        Ok(a) => (StatusCode::OK, Json(cipher_response(state, &a, c).await)),
        Err(e) => e,
    }
}

async fn changed(state: &AppState, headers: &Headers, c: &Cipher, notify_kind: i32, event: i32) {
    notify_user(state, &headers.user.uuid, notify_kind, &c.uuid).await;
    if let Some(org_id) = c.organization_uuid.as_deref() {
        crate::api::notify::notify_org(state, org_id, notify_kind, &c.uuid).await;
    }
    crate::api::events::log_cipher_event(
        state,
        event,
        &c.uuid,
        &headers.user.uuid,
        c.organization_uuid.as_deref(),
        headers.device.atype,
    )
    .await;
}

fn apply_data(cipher: &mut Cipher, d: &CipherData) {
    cipher.atype = d.atype;
    cipher.name = d.name.clone();
    cipher.notes = d.notes.clone();
    cipher.fields = d.fields.as_ref().and_then(|v| serde_json::to_string(v).ok());
    cipher.password_history = d.password_history.as_ref().and_then(|v| serde_json::to_string(v).ok());
    cipher.reprompt = d.reprompt;
    cipher.key = d.key.clone();
    cipher.data = data_text_for(d);
}

async fn rekey_attachments(state: &AppState, cipher_uuid: &str, d: &CipherData) {
    for (id, rekey) in d.attachments2.iter().flatten() {
        if let Ok(Some(mut a)) = Attachment::find_by_id(&state.db, id).await
            && a.cipher_uuid == cipher_uuid
        {
            if let Some(name) = rekey.file_name.clone() {
                a.file_name = name;
            }
            if let Some(key) = rekey.key.clone() {
                a.akey = Some(key);
            }
            let _save = a.save(&state.db).await;
        }
    }
}

/// The collections an item may be put in: all of `org_id`, all writable by the caller.
async fn writable_targets(
    state: &AppState,
    access: &UserAccess,
    org_id: &str,
    ids: &[String],
) -> Result<Vec<Collection>, Denied> {
    if access.membership(org_id).is_none() {
        return Err(deny(StatusCode::NOT_FOUND, "Organization not found"));
    }
    if ids.is_empty() {
        return Err(deny(StatusCode::BAD_REQUEST, "collectionIds is required for org-owned ciphers"));
    }
    let cols = access::org_collections(state, org_id, ids).await?;
    if cols.iter().any(|c| !access.collection_writable(c)) {
        return Err(deny(StatusCode::BAD_REQUEST, "No rights to modify the collection"));
    }
    Ok(cols)
}

#[worker::send]
async fn list_ciphers(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
) -> impl IntoResponse {
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let extras = match Extras::load(&state, &headers.user.uuid).await {
        Ok(e) => e,
        Err(e) => return e,
    };
    let ciphers = match Cipher::find_visible(&state.db, &access, &extras).await {
        Ok(c) => c,
        Err(_) => return access::db_error(),
    };
    let data: Vec<Value> = ciphers.iter().map(|c| extras.response(&state, &access, c)).collect();
    (
        StatusCode::OK,
        Json(json!({ "Object": "list", "Data": data, "ContinuationToken": Value::Null })),
    )
}

/// Clients send either a bare cipher (personal) or `{cipher, collectionIds}`
/// (`/ciphers/create` and `/ciphers/admin`, used for organisation items).
fn parse_create(mut body: Value) -> Result<CipherData, Denied> {
    let bad = |e: serde_json::Error| deny(StatusCode::UNPROCESSABLE_ENTITY, &format!("invalid cipher: {e}"));
    let wrapper = body.get("cipher").or_else(|| body.get("Cipher")).is_some();
    if !wrapper {
        return serde_json::from_value(body).map_err(bad);
    }
    let ids = body
        .get_mut("collectionIds")
        .map(Value::take)
        .unwrap_or(Value::Null);
    let inner = match body.get_mut("cipher") {
        Some(v) => v.take(),
        None => body["Cipher"].take(),
    };
    let mut data: CipherData = serde_json::from_value(inner).map_err(bad)?;
    if !ids.is_null() {
        data.collection_ids = Some(serde_json::from_value(ids).map_err(bad)?);
    }
    Ok(data)
}

#[worker::send]
async fn post_cipher(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Json(raw): Json<Value>,
) -> impl IntoResponse {
    let body = match parse_create(raw) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let org_id = body.organization_id.clone().filter(|s| !s.is_empty());
    // Personal items are never linked to collections.
    let mut targets = Vec::new();
    if let Some(org_id) = org_id.as_deref() {
        let ids = body.collection_ids.clone().unwrap_or_default();
        targets = match writable_targets(&state, &access, org_id, &ids).await {
            Ok(t) => t,
            Err(e) => return e,
        };
    }

    let mut cipher = Cipher::new(body.atype, body.name.clone());
    cipher.user_uuid = if org_id.is_some() { None } else { Some(headers.user.uuid.clone()) };
    cipher.organization_uuid = org_id;
    apply_data(&mut cipher, &body);
    if cipher.save(&state.db).await.is_err() {
        return deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to save cipher");
    }
    for c in &targets {
        if CipherCollection::set(&state.db, &cipher.uuid, &c.uuid).await.is_err() {
            return deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to link collection");
        }
    }
    if body.favorite.unwrap_or(false) && Favorite::set(&state.db, &headers.user.uuid, &cipher.uuid, true).await.is_err() {
        return deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to set favorite");
    }
    set_cipher_folder(&state, &headers.user.uuid, &cipher.uuid, body.folder_id.as_deref()).await;
    changed(&state, &headers, &cipher, kind::SYNC_CIPHER_CREATE, crate::api::events::event_type::CIPHER_CREATED).await;
    respond(&state, &headers.user.uuid, &cipher).await
}

#[worker::send]
async fn get_cipher(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(uuid): Path<String>,
) -> impl IntoResponse {
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    match load_cipher(&state, &access, &uuid).await {
        Ok((c, _, _)) => (StatusCode::OK, Json(cipher_response(&state, &access, &c).await)),
        Err(e) => e,
    }
}

#[worker::send]
async fn put_cipher(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(uuid): Path<String>,
    Json(body): Json<CipherData>,
) -> impl IntoResponse {
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let mut cipher = match load_for_write(&state, &access, &uuid).await {
        Ok((c, _, _)) => c,
        Err(e) => return e,
    };
    // An update never moves an item between owners; that is what /share is for.
    if cipher.organization_uuid.is_some()
        && cipher.organization_uuid.as_deref() != body.organization_id.as_deref()
    {
        return deny(StatusCode::BAD_REQUEST, "Organization mismatch. Please resync the client");
    }
    if cipher.organization_uuid.is_none() && body.organization_id.as_deref().is_some_and(|s| !s.is_empty()) {
        return deny(StatusCode::BAD_REQUEST, "Use share to move an item into an organization");
    }
    apply_data(&mut cipher, &body);
    if cipher.save(&state.db).await.is_err() {
        return deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to save cipher");
    }
    rekey_attachments(&state, &cipher.uuid, &body).await;
    if let Some(fav) = body.favorite {
        let _result = Favorite::set(&state.db, &headers.user.uuid, &cipher.uuid, fav).await;
    }
    // The PUT body always carries folderId — explicit null clears the folder.
    set_cipher_folder(&state, &headers.user.uuid, &cipher.uuid, body.folder_id.as_deref()).await;
    changed(&state, &headers, &cipher, kind::SYNC_CIPHER_UPDATE, crate::api::events::event_type::CIPHER_UPDATED).await;
    respond(&state, &headers.user.uuid, &cipher).await
}

/// Load every id with write access, or fail the whole request before touching anything.
async fn load_all_for_write(state: &AppState, user_uuid: &str, ids: &[String]) -> Result<Vec<Cipher>, Denied> {
    let access = access::load_access(state, user_uuid).await?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(load_for_write(state, &access, id).await?.0);
    }
    Ok(out)
}

/// `deleted_at = Some(now)` is trash, `None` is restore.
async fn set_trashed(state: &AppState, headers: &Headers, ids: &[String], trashed: bool) -> Result<Vec<Cipher>, Denied> {
    let mut ciphers = load_all_for_write(state, &headers.user.uuid, ids).await?;
    let now = now_iso();
    for cipher in &mut ciphers {
        cipher.deleted_at = trashed.then(|| now.clone());
        if cipher.save(&state.db).await.is_err() {
            return Err(deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to save cipher"));
        }
        let event = if trashed {
            crate::api::events::event_type::CIPHER_SOFT_DELETED
        } else {
            crate::api::events::event_type::CIPHER_RESTORED
        };
        changed(state, headers, cipher, kind::SYNC_CIPHER_UPDATE, event).await;
    }
    Ok(ciphers)
}

#[worker::send]
async fn delete_cipher_soft(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(uuid): Path<String>,
) -> impl IntoResponse {
    match set_trashed(&state, &headers, &[uuid], true).await {
        Ok(_) => (StatusCode::OK, Json(json!({}))),
        Err(e) => e,
    }
}

#[worker::send]
async fn restore_cipher(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(uuid): Path<String>,
) -> impl IntoResponse {
    match set_trashed(&state, &headers, &[uuid], false).await {
        Ok(c) => respond(&state, &headers.user.uuid, &c[0]).await,
        Err(e) => e,
    }
}

/// Remove a cipher with everything hanging off it (D1 does not cascade).
pub(crate) async fn destroy_cipher(state: &AppState, cipher: Cipher) -> bool {
    if let Ok(attachments) = Attachment::find_by_cipher(&state.db, &cipher.uuid).await {
        for a in attachments {
            let _r2 = state.attachments.delete(format!("{}/{}", cipher.uuid, a.id)).await;
            let _row = a.delete(&state.db).await;
        }
    }
    let id = worker::wasm_bindgen::JsValue::from_str(&cipher.uuid);
    for sql in [
        "DELETE FROM ciphers_collections WHERE cipher_uuid = ?1",
        "DELETE FROM folders_ciphers WHERE cipher_uuid = ?1",
        "DELETE FROM favorites WHERE cipher_uuid = ?1",
    ] {
        if let Ok(stmt) = state.db.prepare(sql).bind(&[id.clone()]) {
            let _run = stmt.run().await;
        }
    }
    cipher.delete(&state.db).await.is_ok()
}

#[worker::send]
async fn delete_cipher_hard(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(uuid): Path<String>,
) -> impl IntoResponse {
    let cipher = match load_all_for_write(&state, &headers.user.uuid, &[uuid]).await {
        Ok(mut c) => c.remove(0),
        Err(e) => return e,
    };
    let cipher_uuid = cipher.uuid.clone();
    let cipher_org = cipher.organization_uuid.clone();
    if !destroy_cipher(&state, cipher).await {
        return deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to delete cipher");
    }
    notify_user(&state, &headers.user.uuid, kind::SYNC_CIPHER_DELETE, &cipher_uuid).await;
    if let Some(org_id) = cipher_org.as_deref() {
        crate::api::notify::notify_org(&state, org_id, kind::SYNC_CIPHER_DELETE, &cipher_uuid).await;
    }
    crate::api::events::log_cipher_event(
        &state,
        crate::api::events::event_type::CIPHER_DELETED,
        &cipher_uuid,
        &headers.user.uuid,
        cipher_org.as_deref(),
        headers.device.atype,
    )
    .await;
    (StatusCode::OK, Json(json!({})))
}

#[derive(Deserialize, Default)]
struct PartialUpdate {
    #[serde(default, rename = "folderId", alias = "folder_id")]
    folder_id: Option<String>,
    #[serde(default)]
    favorite: Option<bool>,
}

#[worker::send]
async fn put_cipher_partial(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(uuid): Path<String>,
    Json(body): Json<PartialUpdate>,
) -> impl IntoResponse {
    // Folder and favourite are per-user, so read access is enough.
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let cipher = match load_cipher(&state, &access, &uuid).await {
        Ok((c, _, _)) => c,
        Err(e) => return e,
    };
    set_cipher_folder(&state, &headers.user.uuid, &cipher.uuid, body.folder_id.as_deref()).await;
    if let Some(fav) = body.favorite {
        let _result = Favorite::set(&state.db, &headers.user.uuid, &cipher.uuid, fav).await;
    }
    notify_user(&state, &headers.user.uuid, kind::SYNC_CIPHER_UPDATE, &cipher.uuid).await;
    (StatusCode::OK, Json(cipher_response(&state, &access, &cipher).await))
}

#[derive(Deserialize)]
struct CollectionsBody {
    #[serde(rename = "collectionIds", alias = "collection_ids", alias = "CollectionIds")]
    collection_ids: Vec<String>,
}

#[worker::send]
async fn put_cipher_collections(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(uuid): Path<String>,
    Json(body): Json<CollectionsBody>,
) -> impl IntoResponse {
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let (cipher, current, flags) = match load_cipher(&state, &access, &uuid).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    if !flags.editable() {
        return deny(StatusCode::BAD_REQUEST, "Collection cannot be changed");
    }
    let Some(org_id) = cipher.organization_uuid.as_deref() else {
        return deny(StatusCode::BAD_REQUEST, "Cipher is not org-owned");
    };
    // Only the difference to what the caller can see changes; links in
    // collections hidden from them are left alone.
    let visible: HashSet<String> = access.visible_ids(&cipher, &current).into_iter().collect();
    let posted: HashSet<String> = body.collection_ids.iter().cloned().collect();
    let diff: Vec<String> = posted.symmetric_difference(&visible).cloned().collect();
    let cols = match access::org_collections(&state, org_id, &diff).await {
        Ok(c) => c,
        Err(e) => return e,
    };
    if cols.iter().any(|c| !access.collection_writable(c)) {
        return deny(StatusCode::BAD_REQUEST, "No rights to modify the collection");
    }
    for c in &cols {
        if posted.contains(&c.uuid) {
            let _set = CipherCollection::set(&state.db, &cipher.uuid, &c.uuid).await;
        } else {
            let _unset = CipherCollection::unset(&state.db, &cipher.uuid, &c.uuid).await;
        }
    }
    changed(&state, &headers, &cipher, kind::SYNC_CIPHER_UPDATE, crate::api::events::event_type::CIPHER_UPDATED_COLLECTIONS).await;
    respond(&state, &headers.user.uuid, &cipher).await
}

#[derive(Deserialize)]
struct ShareCipherBody {
    #[serde(rename = "cipher", alias = "Cipher")]
    cipher: CipherData,
    #[serde(rename = "collectionIds", alias = "collection_ids", alias = "CollectionIds")]
    collection_ids: Vec<String>,
}

/// Check a share without writing anything.
async fn check_share(
    state: &AppState,
    access: &UserAccess,
    uuid: &str,
    data: &CipherData,
    collection_ids: &[String],
) -> Result<(Cipher, String, Vec<Collection>), Denied> {
    let (cipher, _, flags) = load_cipher(state, access, uuid).await?;
    if !flags.write() {
        return Err(deny(StatusCode::BAD_REQUEST, "Cipher is not write accessible"));
    }
    let org_id = data
        .organization_id
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| deny(StatusCode::BAD_REQUEST, "organizationId is required to share"))?;
    if cipher.organization_uuid.as_ref().is_some_and(|o| *o != org_id) {
        return Err(deny(StatusCode::BAD_REQUEST, "Organization mismatch. Please resync the client"));
    }
    let targets = writable_targets(state, access, &org_id, collection_ids).await?;
    Ok((cipher, org_id, targets))
}

async fn apply_share(
    state: &AppState,
    headers: &Headers,
    mut cipher: Cipher,
    org_id: String,
    targets: &[Collection],
    data: &CipherData,
) -> Result<Cipher, Denied> {
    cipher.organization_uuid = Some(org_id);
    cipher.user_uuid = None;
    // The body carries the version re-encrypted for the organisation key.
    apply_data(&mut cipher, data);
    if cipher.save(&state.db).await.is_err() {
        return Err(deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to save cipher"));
    }
    rekey_attachments(state, &cipher.uuid, data).await;
    for c in targets {
        let _set = CipherCollection::set(&state.db, &cipher.uuid, &c.uuid).await;
    }
    changed(state, headers, &cipher, kind::SYNC_CIPHER_UPDATE, crate::api::events::event_type::CIPHER_SHARED).await;
    Ok(cipher)
}

#[worker::send]
async fn share_cipher(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(uuid): Path<String>,
    Json(body): Json<ShareCipherBody>,
) -> impl IntoResponse {
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let (cipher, org_id, targets) =
        match check_share(&state, &access, &uuid, &body.cipher, &body.collection_ids).await {
            Ok(v) => v,
            Err(e) => return e,
        };
    match apply_share(&state, &headers, cipher, org_id, &targets, &body.cipher).await {
        Ok(c) => respond(&state, &headers.user.uuid, &c).await,
        Err(e) => e,
    }
}

#[derive(Deserialize)]
struct BulkIds {
    #[serde(default, rename = "ids", alias = "Ids")]
    ids: Vec<String>,
}

#[worker::send]
async fn bulk_delete_soft(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Json(body): Json<BulkIds>,
) -> impl IntoResponse {
    match set_trashed(&state, &headers, &body.ids, true).await {
        Ok(_) => (StatusCode::OK, Json(json!({}))),
        Err(e) => e,
    }
}

#[worker::send]
async fn bulk_restore(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Json(body): Json<BulkIds>,
) -> impl IntoResponse {
    let ciphers = match set_trashed(&state, &headers, &body.ids, false).await {
        Ok(c) => c,
        Err(e) => return e,
    };
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let mut data = Vec::new();
    for c in &ciphers {
        data.push(cipher_response(&state, &access, c).await);
    }
    (StatusCode::OK, Json(json!({ "Object": "list", "Data": data, "ContinuationToken": Value::Null })))
}

#[derive(Deserialize)]
struct BulkMoveBody {
    #[serde(rename = "ids")]
    ids: Vec<String>,
    #[serde(default, rename = "folderId", alias = "folder_id")]
    folder_id: Option<String>,
}

#[worker::send]
async fn bulk_move(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Json(body): Json<BulkMoveBody>,
) -> impl IntoResponse {
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    for id in &body.ids {
        if load_cipher(&state, &access, id).await.is_ok() {
            set_cipher_folder(&state, &headers.user.uuid, id, body.folder_id.as_deref()).await;
            notify_user(&state, &headers.user.uuid, kind::SYNC_CIPHER_UPDATE, id).await;
        }
    }
    (StatusCode::OK, Json(json!({})))
}

/// Official clients send `{ciphers: [...], collectionIds}` (each cipher
/// re-encrypted). `{ids, organizationId, collectionIds}` is the form this port
/// had before and stays accepted.
#[derive(Deserialize)]
struct BulkShareBody {
    #[serde(default, alias = "Ciphers")]
    ciphers: Vec<CipherData>,
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default, rename = "organizationId", alias = "organization_id")]
    organization_id: Option<String>,
    #[serde(default, rename = "collectionIds", alias = "collection_ids")]
    collection_ids: Vec<String>,
}

#[worker::send]
async fn bulk_share(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Json(body): Json<BulkShareBody>,
) -> impl IntoResponse {
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !body.ciphers.is_empty() {
        let mut checked = Vec::new();
        for data in &body.ciphers {
            let Some(id) = data.id.as_deref() else {
                return deny(StatusCode::BAD_REQUEST, "Request missing ids field");
            };
            match check_share(&state, &access, id, data, &body.collection_ids).await {
                Ok(v) => checked.push((v, data)),
                Err(e) => return e,
            }
        }
        for ((cipher, org_id, targets), data) in checked {
            if let Err(e) = apply_share(&state, &headers, cipher, org_id, &targets, data).await {
                return e;
            }
        }
        return (StatusCode::OK, Json(json!({})));
    }

    let Some(org_id) = body.organization_id.as_deref().filter(|s| !s.is_empty()) else {
        return deny(StatusCode::BAD_REQUEST, "organizationId is required");
    };
    let targets = match writable_targets(&state, &access, org_id, &body.collection_ids).await {
        Ok(t) => t,
        Err(e) => return e,
    };
    let mut ciphers = Vec::new();
    for id in &body.ids {
        match load_for_write(&state, &access, id).await {
            Ok((c, _, _)) if c.organization_uuid.as_deref().is_none_or(|o| o == org_id) => ciphers.push(c),
            Ok(_) => return deny(StatusCode::BAD_REQUEST, "Organization mismatch"),
            Err(e) => return e,
        }
    }
    for mut cipher in ciphers {
        cipher.organization_uuid = Some(org_id.to_owned());
        cipher.user_uuid = None;
        if cipher.save(&state.db).await.is_err() {
            return deny(StatusCode::INTERNAL_SERVER_ERROR, "failed to save cipher");
        }
        for c in &targets {
            let _set = CipherCollection::set(&state.db, &cipher.uuid, &c.uuid).await;
        }
        changed(&state, &headers, &cipher, kind::SYNC_CIPHER_UPDATE, crate::api::events::event_type::CIPHER_SHARED).await;
    }
    (StatusCode::OK, Json(json!({})))
}

#[derive(Deserialize)]
struct BulkCollectionsBody {
    #[serde(rename = "cipherIds", alias = "ids", default)]
    cipher_ids: Vec<String>,
    #[serde(rename = "collectionIds", alias = "collection_ids", default)]
    collection_ids: Vec<String>,
    #[serde(default, rename = "removeCollections")]
    remove_collections: Option<bool>,
}

#[worker::send]
async fn bulk_collections(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Json(body): Json<BulkCollectionsBody>,
) -> impl IntoResponse {
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let mut cols = Vec::new();
    for id in &body.collection_ids {
        match Collection::find_by_uuid(&state.db, id).await {
            Ok(Some(c)) if access.collection_writable(&c) => cols.push(c),
            _ => return deny(StatusCode::BAD_REQUEST, "No rights to modify the collection"),
        }
    }
    let remove = body.remove_collections.unwrap_or(false);
    for id in &body.cipher_ids {
        let Ok((cipher, _, flags)) = load_cipher(&state, &access, id).await else { continue };
        if !flags.editable() {
            continue;
        }
        for c in &cols {
            // Never link across organisations.
            if cipher.organization_uuid.as_deref() != Some(c.org_uuid.as_str()) {
                continue;
            }
            if remove {
                let _unset = CipherCollection::unset(&state.db, &cipher.uuid, &c.uuid).await;
            } else {
                let _set = CipherCollection::set(&state.db, &cipher.uuid, &c.uuid).await;
            }
        }
        changed(&state, &headers, &cipher, kind::SYNC_CIPHER_UPDATE, crate::api::events::event_type::CIPHER_UPDATED_COLLECTIONS).await;
    }
    (StatusCode::OK, Json(json!({})))
}

#[derive(Deserialize, Default)]
struct OrgQuery {
    #[serde(default, rename = "organizationId", alias = "organization_id")]
    organization_id: Option<String>,
}

/// Admin console: every item of one organisation, for members with full access.
#[worker::send]
async fn list_org_ciphers(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    axum::extract::Query(q): axum::extract::Query<OrgQuery>,
) -> impl IntoResponse {
    let Some(org_id) = q.organization_id else {
        return deny(StatusCode::BAD_REQUEST, "organizationId is required");
    };
    if let Err(e) = access::require(&state, &headers.user.uuid, &org_id, Role::Manager).await {
        return e;
    }
    let access = match access::load_access(&state, &headers.user.uuid).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !access.full(&org_id) {
        return deny(StatusCode::BAD_REQUEST, "Full organization access required");
    }
    let extras = match Extras::load(&state, &headers.user.uuid).await {
        Ok(e) => e,
        Err(e) => return e,
    };
    let ciphers = Cipher::find_by_org(&state.db, &org_id).await.unwrap_or_default();
    let data: Vec<Value> = ciphers.iter().map(|c| extras.response(&state, &access, c)).collect();
    (
        StatusCode::OK,
        Json(json!({ "Object": "list", "Data": data, "ContinuationToken": Value::Null })),
    )
}

#[derive(Deserialize)]
struct PurgeBody {
    #[serde(default, rename = "masterPasswordHash")]
    master_password_hash: Option<String>,
}

#[derive(Deserialize, Default)]
struct PurgeQuery {
    #[serde(default, rename = "organizationId", alias = "organization_id")]
    organization_id: Option<String>,
}

#[worker::send]
async fn purge_user_ciphers(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    axum::extract::Query(q): axum::extract::Query<PurgeQuery>,
    Json(body): Json<PurgeBody>,
) -> impl IntoResponse {
    let pw = match body.master_password_hash.as_deref() {
        Some(p) => p,
        None => return err_json(StatusCode::BAD_REQUEST, "masterPasswordHash is required"),
    };
    if !headers.user.check_valid_password(pw) {
        return err_json(StatusCode::UNAUTHORIZED, "Invalid password");
    }

    // Org-scoped purge: only the org Owner may run it. Mirrors upstream's
    // /ciphers/purge?organization=... shape.
    if let Some(org_id) = q.organization_id.as_deref() {
        if let Err(e) = access::require(&state, &headers.user.uuid, org_id, Role::Owner).await {
            return e;
        }
        let ciphers = Cipher::find_by_org(&state.db, org_id).await.unwrap_or_default();
        for c in ciphers {
            if let Ok(attachments) = Attachment::find_by_cipher(&state.db, &c.uuid).await {
                for a in attachments {
                    let key = format!("{}/{}", c.uuid, a.id);
                    let _r2 = state.attachments.delete(key).await;
                    let _row = a.delete(&state.db).await;
                }
            }
            let _delete = c.delete(&state.db).await;
        }
        crate::api::events::log_org_event(
            &state,
            crate::api::events::event_type::ORG_PURGED_VAULT,
            org_id,
            &headers.user.uuid,
            None,
            headers.device.atype,
        )
        .await;
        notify_user(&state, &headers.user.uuid, kind::SYNC_VAULT, "").await;
        crate::api::notify::notify_org(&state, org_id, kind::SYNC_VAULT, org_id).await;
        return (StatusCode::OK, Json(json!({})));
    }

    let ciphers = Cipher::find_owned_by_user(&state.db, &headers.user.uuid).await.unwrap_or_default();
    for c in ciphers {
        // Best-effort: delete every attachment from R2 first so the user
        // doesn't pay storage for orphaned files, then drop the rows.
        if let Ok(attachments) = Attachment::find_by_cipher(&state.db, &c.uuid).await {
            for a in attachments {
                let key = format!("{}/{}", c.uuid, a.id);
                let _r2 = state.attachments.delete(key).await;
                let _row = a.delete(&state.db).await;
            }
        }
        let _result = Favorite::set(&state.db, &headers.user.uuid, &c.uuid, false).await;
        let _delete = c.delete(&state.db).await;
    }
    notify_user(&state, &headers.user.uuid, kind::SYNC_VAULT, "").await;
    (StatusCode::OK, Json(json!({})))
}

#[derive(Deserialize)]
struct ImportBody {
    #[serde(default)]
    folders: Vec<ImportFolder>,
    #[serde(default)]
    ciphers: Vec<CipherData>,
    #[serde(default, alias = "FolderRelationships", alias = "folderRelationships")]
    folder_relationships: Vec<FolderRelation>,
    /// Set when importing into an organization. Sourced from the
    /// `organizationId` query string on `/api/ciphers/import-organization`,
    /// or from the body field on legacy clients. When present, ciphers are
    /// org-owned (user_uuid = NULL) and linked to the specified collections.
    #[serde(default, rename = "organizationId", alias = "organization_id")]
    organization_id: Option<String>,
    #[serde(default, alias = "Collections", alias = "collections")]
    collections: Vec<ImportCollection>,
    #[serde(
        default,
        rename = "collectionRelationships",
        alias = "CollectionRelationships",
        alias = "collection_relationships"
    )]
    collection_relationships: Vec<FolderRelation>,
}

#[derive(Deserialize)]
struct ImportCollection {
    name: String,
    #[serde(default, alias = "externalId")]
    external_id: Option<String>,
}

#[derive(Deserialize)]
struct ImportFolder {
    name: String,
}

#[derive(Deserialize)]
struct FolderRelation {
    key: usize,   // cipher index
    value: usize, // folder index
}

#[worker::send]
async fn import_ciphers(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    axum::extract::Query(q): axum::extract::Query<OrgQuery>,
    Json(mut body): Json<ImportBody>,
) -> impl IntoResponse {
    // The web vault names the target organisation in the query string.
    if q.organization_id.is_some() {
        body.organization_id = q.organization_id;
    }
    // Organisation imports create collections and items, so they need full access.
    if let Some(org_id) = body.organization_id.as_deref().filter(|s| !s.is_empty()) {
        let access = match access::load_access(&state, &headers.user.uuid).await {
            Ok(a) => a,
            Err(e) => return e,
        };
        if access.membership(org_id).is_none_or(|m| m.status != CONFIRMED) || !access.full(org_id) {
            return err_json(StatusCode::BAD_REQUEST, "Insufficient permissions to import to organization");
        }
    }

    let target_org = body.organization_id.as_deref().filter(|s| !s.is_empty()).map(str::to_owned);

    // 1. Create folders or org collections in input order, capturing UUIDs.
    let mut folder_ids: Vec<String> = Vec::with_capacity(body.folders.len());
    if target_org.is_none() {
        for f in &body.folders {
            let mut folder = crate::db::models::Folder::new(headers.user.uuid.clone(), f.name.clone());
            if folder.save(&state.db).await.is_err() {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "failed to save folder");
            }
            folder_ids.push(folder.uuid);
        }
    }

    let mut collection_ids: Vec<String> = Vec::with_capacity(body.collections.len());
    if let Some(org_id) = target_org.as_deref() {
        for col in &body.collections {
            let mut c = Collection::new(org_id.to_owned(), col.name.clone());
            c.external_id = col.external_id.clone();
            if c.save(&state.db).await.is_err() {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, "failed to save collection");
            }
            collection_ids.push(c.uuid);
        }
    }

    // 2. Create ciphers, scoping by user or org based on target_org.
    let mut cipher_ids: Vec<String> = Vec::with_capacity(body.ciphers.len());
    for c in &body.ciphers {
        let mut cipher = Cipher::new(c.atype, c.name.clone());
        if let Some(ref org_id) = target_org {
            cipher.user_uuid = None;
            cipher.organization_uuid = Some(org_id.clone());
        } else {
            cipher.user_uuid = Some(headers.user.uuid.clone());
        }
        cipher.notes = c.notes.clone();
        cipher.fields = c.fields.as_ref().and_then(|v| serde_json::to_string(v).ok());
        cipher.password_history = c.password_history.as_ref().and_then(|v| serde_json::to_string(v).ok());
        cipher.reprompt = c.reprompt;
        cipher.key = c.key.clone();
        cipher.data = data_text_for(c);
        if cipher.save(&state.db).await.is_err() {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "failed to save cipher");
        }
        if c.favorite.unwrap_or(false) {
            let _result = Favorite::set(&state.db, &headers.user.uuid, &cipher.uuid, true).await;
        }
        crate::api::events::log_cipher_event(
            &state,
            crate::api::events::event_type::CIPHER_CREATED,
            &cipher.uuid,
            &headers.user.uuid,
            cipher.organization_uuid.as_deref(),
            headers.device.atype,
        )
        .await;
        cipher_ids.push(cipher.uuid);
    }

    // 3. Apply folder relationships (cipher index → folder index) for personal
    //    imports, or collection relationships for org imports.
    if target_org.is_some() {
        for rel in &body.collection_relationships {
            if let (Some(cid), Some(coll_id)) =
                (cipher_ids.get(rel.key), collection_ids.get(rel.value))
            {
                let _result = CipherCollection::set(&state.db, cid, coll_id).await;
            }
        }
    } else {
        for rel in &body.folder_relationships {
            if let (Some(cid), Some(fid)) = (cipher_ids.get(rel.key), folder_ids.get(rel.value)) {
                let _result = FolderCipher::set(&state.db, cid, fid).await;
            }
        }
    }

    notify_user(&state, &headers.user.uuid, kind::SYNC_VAULT, "").await;
    if let Some(org_id) = target_org.as_deref() {
        crate::api::notify::notify_org(&state, org_id, kind::SYNC_VAULT, org_id).await;
    }
    state.telemetry.record(
        "import",
        &[
            ("user", &headers.user.uuid),
            ("folders", &folder_ids.len().to_string()),
            ("ciphers", &cipher_ids.len().to_string()),
        ],
    );
    (StatusCode::OK, Json(json!({})))
}

async fn set_archived(state: AppState, headers: Headers, ids: &[String], archived: bool) -> Result<(UserAccess, Vec<Cipher>), Denied> {
    // Archive is a per-user view flag, so read access is enough.
    let access = access::load_access(&state, &headers.user.uuid).await?;
    let mut out = Vec::new();
    for id in ids {
        let (cipher, _, _) = load_cipher(&state, &access, id).await?;
        if archived {
            let _set = Archive::set(&state.db, &headers.user.uuid, &cipher.uuid).await;
        } else {
            let _unset = Archive::unset(&state.db, &headers.user.uuid, &cipher.uuid).await;
        }
        notify_user(&state, &headers.user.uuid, kind::SYNC_CIPHER_UPDATE, &cipher.uuid).await;
        out.push(cipher);
    }
    Ok((access, out))
}

#[worker::send]
async fn archive_cipher(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(uuid): Path<String>,
) -> impl IntoResponse {
    match set_archived(state.clone(), headers, &[uuid], true).await {
        Ok((a, c)) => (StatusCode::OK, Json(cipher_response(&state, &a, &c[0]).await)),
        Err(e) => e,
    }
}

#[worker::send]
async fn unarchive_cipher(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Path(uuid): Path<String>,
) -> impl IntoResponse {
    match set_archived(state.clone(), headers, &[uuid], false).await {
        Ok((a, c)) => (StatusCode::OK, Json(cipher_response(&state, &a, &c[0]).await)),
        Err(e) => e,
    }
}

#[worker::send]
async fn bulk_archive(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Json(body): Json<BulkIds>,
) -> impl IntoResponse {
    match set_archived(state, headers, &body.ids, true).await {
        Ok(_) => (StatusCode::OK, Json(json!({}))),
        Err(e) => e,
    }
}

#[worker::send]
async fn bulk_unarchive(
    AxumState(state): AxumState<AppState>,
    headers: Headers,
    Json(body): Json<BulkIds>,
) -> impl IntoResponse {
    match set_archived(state, headers, &body.ids, false).await {
        Ok(_) => (StatusCode::OK, Json(json!({}))),
        Err(e) => e,
    }
}
