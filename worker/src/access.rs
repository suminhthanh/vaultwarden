//! Server-side organisation authorisation. One place for the rules upstream
//! Vaultwarden 1.37.5 keeps in `auth.rs` (the `*Headers` guards) and in
//! `Cipher::get_access_restrictions` / `Collection::is_*_by_user`.

use std::collections::{HashMap, HashSet};

use axum::{Json, http::StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use worker::{D1Database, wasm_bindgen::JsValue};

use crate::AppState;
use crate::db::DbResult;
use crate::db::models::{Cipher, Collection, Membership};

pub const OWNER: i32 = 0;
pub const ADMIN: i32 = 1;
pub const USER: i32 = 2;
pub const MANAGER: i32 = 3;

pub const CONFIRMED: i32 = 2;
/// Revoked memberships are stored as `status - REVOKE_OFFSET` so that restore
/// returns them to exactly the state they had (upstream does the same).
pub const REVOKE_OFFSET: i32 = 128;

pub type Denied = (StatusCode, Json<Value>);

/// Permission refusals use 400, never 401/403: official clients log the user
/// out on either, and upstream answers these with 400 too.
pub fn deny(code: StatusCode, msg: &str) -> Denied {
    (code, Json(json!({ "ErrorModel": { "Message": msg }, "Object": "error", "Message": msg, "message": msg })))
}

pub fn db_error() -> Denied {
    deny(StatusCode::INTERNAL_SERVER_ERROR, "database error")
}

pub fn is_admin(atype: i32) -> bool {
    atype == OWNER || atype == ADMIN
}

pub fn is_revoked(status: i32) -> bool {
    status < 0
}

/// What the clients are told: any revoked state is -1.
pub fn public_status(status: i32) -> i32 {
    if is_revoked(status) { -1 } else { status }
}

// ---------------------------------------------------------------------------
// Route guards

#[derive(Clone, Copy)]
pub enum Role {
    /// Any non-revoked membership (may still be unconfirmed).
    Member,
    Confirmed,
    Manager,
    Admin,
    Owner,
}

pub async fn require(state: &AppState, user_uuid: &str, org_id: &str, role: Role) -> Result<Membership, Denied> {
    let m = Membership::find_by_user_and_org(&state.db, user_uuid, org_id)
        .await
        .map_err(|_| db_error())?
        .ok_or_else(|| deny(StatusCode::NOT_FOUND, "Organization not found"))?;
    let confirmed = m.status == CONFIRMED;
    let ok = match role {
        Role::Member => !is_revoked(m.status),
        Role::Confirmed => confirmed,
        Role::Manager => confirmed && (is_admin(m.atype) || m.atype == MANAGER),
        Role::Admin => confirmed && is_admin(m.atype),
        Role::Owner => confirmed && m.atype == OWNER,
    };
    if ok { Ok(m) } else { Err(deny(StatusCode::BAD_REQUEST, "You don't have permission to do this")) }
}

// ---------------------------------------------------------------------------
// Per-user view of what is reachable

#[derive(Clone, Copy)]
pub struct Flags {
    pub read_only: bool,
    pub hide_passwords: bool,
    pub manage: bool,
}

impl Flags {
    pub const FULL: Self = Self { read_only: false, hide_passwords: false, manage: true };

    pub fn write(self) -> bool {
        !self.read_only || self.manage
    }

    /// May change which collections an item is in.
    pub fn editable(self) -> bool {
        (!self.read_only && !self.hide_passwords) || self.manage
    }

    /// Upstream: restrictions apply only if every row has them; manage if any row has it.
    fn combine(rows: &[Self]) -> Option<Self> {
        if rows.is_empty() {
            return None;
        }
        Some(Self {
            read_only: rows.iter().all(|r| r.read_only),
            hide_passwords: rows.iter().all(|r| r.hide_passwords),
            manage: rows.iter().any(|r| r.manage),
        })
    }
}

#[derive(Deserialize)]
struct FlagRow {
    collection_uuid: String,
    read_only: i32,
    hide_passwords: i32,
    manage: i32,
}

impl FlagRow {
    fn flags(&self) -> Flags {
        Flags { read_only: self.read_only != 0, hide_passwords: self.hide_passwords != 0, manage: self.manage != 0 }
    }
}

pub struct UserAccess {
    pub user_uuid: String,
    /// Confirmed memberships only. Nothing else grants anything.
    confirmed: HashMap<String, Membership>,
    direct: HashMap<String, Flags>,
    group: HashMap<String, Vec<Flags>>,
    group_full: HashSet<String>,
}

async fn rows<T: for<'a> Deserialize<'a>>(db: &D1Database, sql: &str, bind: &str) -> DbResult<Vec<T>> {
    let stmt = db.prepare(sql).bind(&[JsValue::from_str(bind)])?;
    Ok(stmt.all().await?.results::<T>()?)
}

impl UserAccess {
    pub async fn load(db: &D1Database, user_uuid: &str) -> DbResult<Self> {
        let confirmed = Membership::find_by_user(db, user_uuid)
            .await?
            .into_iter()
            .filter(|m| m.status == CONFIRMED)
            .map(|m| (m.org_uuid.clone(), m))
            .collect();
        // Every join pins the collection to the same organisation as the
        // membership, so a stray cross-organisation row can never grant access.
        let direct = rows::<FlagRow>(
            db,
            "SELECT uc.collection_uuid, uc.read_only, uc.hide_passwords, uc.manage \
             FROM users_collections uc \
             JOIN collections c ON c.uuid = uc.collection_uuid \
             JOIN users_organizations m ON m.org_uuid = c.org_uuid AND m.user_uuid = uc.user_uuid \
             WHERE uc.user_uuid = ?1 AND m.status = 2",
            user_uuid,
        )
        .await?
        .into_iter()
        .map(|r| (r.collection_uuid.clone(), r.flags()))
        .collect();
        let mut group: HashMap<String, Vec<Flags>> = HashMap::new();
        for r in rows::<FlagRow>(
            db,
            "SELECT cg.collections_uuid AS collection_uuid, cg.read_only, cg.hide_passwords, cg.manage \
             FROM users_organizations m \
             JOIN groups_users gu ON gu.users_organizations_uuid = m.uuid \
             JOIN groups g ON g.uuid = gu.groups_uuid AND g.organizations_uuid = m.org_uuid \
             JOIN collections_groups cg ON cg.groups_uuid = g.uuid \
             JOIN collections c ON c.uuid = cg.collections_uuid AND c.org_uuid = m.org_uuid \
             WHERE m.user_uuid = ?1 AND m.status = 2",
            user_uuid,
        )
        .await?
        {
            group.entry(r.collection_uuid.clone()).or_default().push(r.flags());
        }
        #[derive(Deserialize)]
        struct OrgRow {
            org_uuid: String,
        }
        let group_full = rows::<OrgRow>(
            db,
            "SELECT m.org_uuid FROM users_organizations m \
             JOIN groups_users gu ON gu.users_organizations_uuid = m.uuid \
             JOIN groups g ON g.uuid = gu.groups_uuid AND g.organizations_uuid = m.org_uuid \
             WHERE m.user_uuid = ?1 AND m.status = 2 AND g.access_all = 1",
            user_uuid,
        )
        .await?
        .into_iter()
        .map(|r| r.org_uuid)
        .collect();
        Ok(Self { user_uuid: user_uuid.to_owned(), confirmed, direct, group, group_full })
    }

    pub fn membership(&self, org: &str) -> Option<&Membership> {
        self.confirmed.get(org)
    }

    pub fn org_ids(&self) -> impl Iterator<Item = &String> {
        self.confirmed.keys()
    }

    /// Owner/Admin, or access_all (own flag or through a group).
    pub fn full(&self, org: &str) -> bool {
        self.confirmed.get(org).is_some_and(|m| m.access_all == 1 || is_admin(m.atype)) || self.group_full.contains(org)
    }

    /// access_all only: what shows up in sync without an explicit assignment.
    fn sync_all(&self, org: &str) -> bool {
        self.confirmed.get(org).is_some_and(|m| m.access_all == 1) || self.group_full.contains(org)
    }

    /// `None` = no access at all. `collections` are the cipher's collection ids.
    pub fn cipher(&self, c: &Cipher, collections: &[String]) -> Option<Flags> {
        let Some(org) = c.organization_uuid.as_deref() else {
            return (c.user_uuid.as_deref() == Some(self.user_uuid.as_str())).then_some(Flags::FULL);
        };
        self.confirmed.get(org)?;
        if self.full(org) {
            return Some(Flags::FULL);
        }
        let direct: Vec<Flags> = collections.iter().filter_map(|id| self.direct.get(id).copied()).collect();
        if !direct.is_empty() {
            return Flags::combine(&direct);
        }
        let group: Vec<Flags> = collections.iter().filter_map(|id| self.group.get(id)).flatten().copied().collect();
        Flags::combine(&group)
    }

    pub fn in_sync(&self, c: &Cipher, collections: &[String]) -> bool {
        match c.organization_uuid.as_deref() {
            None => self.cipher(c, collections).is_some(),
            Some(org) => {
                self.confirmed.contains_key(org)
                    && (self.sync_all(org)
                        || collections.iter().any(|id| self.direct.contains_key(id) || self.group.contains_key(id)))
            }
        }
    }

    pub fn collection_in_sync(&self, c: &Collection) -> bool {
        self.confirmed.contains_key(&c.org_uuid)
            && (self.sync_all(&c.org_uuid) || self.direct.contains_key(&c.uuid) || self.group.contains_key(&c.uuid))
    }

    pub fn collection_flags(&self, c: &Collection) -> Option<Flags> {
        self.confirmed.get(&c.org_uuid)?;
        if self.full(&c.org_uuid) {
            return Some(Flags::FULL);
        }
        self.direct
            .get(&c.uuid)
            .copied()
            .or_else(|| self.group.get(&c.uuid).and_then(|g| Flags::combine(g)))
    }

    pub fn collection_writable(&self, c: &Collection) -> bool {
        self.confirmed.contains_key(&c.org_uuid)
            && (self.full(&c.org_uuid)
                || self.direct.get(&c.uuid).is_some_and(|f| !f.read_only)
                || self.group.get(&c.uuid).is_some_and(|g| g.iter().any(|f| !f.read_only)))
    }

    pub fn collection_manageable(&self, c: &Collection) -> bool {
        self.confirmed.contains_key(&c.org_uuid)
            && (self.full(&c.org_uuid)
                || self.direct.get(&c.uuid).is_some_and(|f| f.manage)
                || self.group.get(&c.uuid).is_some_and(|g| g.iter().any(|f| f.manage)))
    }

    /// Collection ids of an item that this user is allowed to know about.
    pub fn visible_ids(&self, c: &Cipher, collections: &[String]) -> Vec<String> {
        let Some(org) = c.organization_uuid.as_deref() else { return Vec::new() };
        collections
            .iter()
            .filter(|id| self.full(org) || self.direct.contains_key(*id) || self.group.contains_key(*id))
            .cloned()
            .collect()
    }
}

pub async fn load_access(state: &AppState, user_uuid: &str) -> Result<UserAccess, Denied> {
    UserAccess::load(&state.db, user_uuid).await.map_err(|_| db_error())
}

/// Every id must name a collection of `org_id`; returns the rows.
pub async fn org_collections(state: &AppState, org_id: &str, ids: &[String]) -> Result<Vec<Collection>, Denied> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        match Collection::find_by_uuid(&state.db, id).await.map_err(|_| db_error())? {
            Some(c) if c.org_uuid == org_id => out.push(c),
            _ => return Err(deny(StatusCode::BAD_REQUEST, "Invalid collection")),
        }
    }
    Ok(out)
}

/// Every id must be a membership of `org_id`.
pub async fn org_members(state: &AppState, org_id: &str, ids: &[String]) -> Result<Vec<Membership>, Denied> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        match Membership::find_by_uuid(&state.db, id).await.map_err(|_| db_error())? {
            Some(m) if m.org_uuid == org_id => out.push(m),
            _ => return Err(deny(StatusCode::BAD_REQUEST, "Invalid member")),
        }
    }
    Ok(out)
}

/// Every id must name a group of `org_id`.
pub async fn org_groups(state: &AppState, org_id: &str, ids: &[String]) -> Result<(), Denied> {
    for id in ids {
        match crate::db::models::Group::find_by_uuid(&state.db, id).await.map_err(|_| db_error())? {
            Some(g) if g.organizations_uuid == org_id => {}
            _ => return Err(deny(StatusCode::BAD_REQUEST, "Invalid group")),
        }
    }
    Ok(())
}
