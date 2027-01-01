//! Accounts of this server: sign-in, profiles, add-ons and library, kept only here.
//!
//! The players speak to `/api/<method>` with JSON and get `{"result": ...}` or
//! `{"error": {"message", "code"}}`, the contract that the core of the players already uses, so an
//! account behaves the same as before and only the address changes.
//!
//! One account is one "main" user. Its profiles are users too, with `parent` naming the main one.
//! Files, in `accounts/` of the configuration folder: `index.json` (users and sessions) and one
//! `<user id>.json` with the add-ons and library of each user. Passwords and PINs are kept as
//! Argon2 hashes, sessions as SHA-256 of the key the player holds.

use rand::RngCore;
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Path as UrlPath, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::state::AppState;

/// The players end the session when they get this code.
const NO_SESSION: u64 = 1;
const NO_USER: u64 = 2;
const WRONG_PASSWORD: u64 = 3;
const WRONG_PIN: u64 = 54;
const REFUSED: u64 = 100;

const MAX_PROFILES: usize = 10;
const MIN_PASSWORD: usize = 6;
/// After this many wrong passwords or PINs in a row, each new try waits.
const FREE_TRIES: u32 = 5;
const WAIT_AFTER_TRIES: Duration = Duration::from_secs(30);
const RESET_LASTS: Duration = Duration::from_secs(60 * 60);
const EXPORT_LASTS: Duration = Duration::from_secs(10 * 60);
/// Where the code to choose a new password is written: whoever reads it runs this server.
const RESET_FILE: &str = "krikasplayer-password-reset.txt";
/// Films and episodes whose last source is kept, and the most each one may take.
const MAX_SOURCES: usize = 1000;
const MAX_SOURCE: usize = 16 * 1024;
/// How long a device may manage the server after it last showed a session.
const KNOWN_LASTS: u64 = 7 * 24 * 60 * 60;
/// How old the note of a device gets before it is written again.
const KNOWN_AGAIN: u64 = 60 * 60;
const KNOWN_FILE: &str = "devices.json";
const LIBRARY: &str = "libraryItem";

#[derive(Debug)]
struct Refusal(u64, String);
type Answer = Result<Value, Refusal>;

fn refuse<T>(code: u64, message: &str) -> Result<T, Refusal> {
    Err(Refusal(code, message.to_owned()))
}

impl From<std::io::Error> for Refusal {
    fn from(error: std::io::Error) -> Self {
        tracing::error!(%error, "accounts could not be saved");
        Refusal(REFUSED, "The server could not save the change.".to_owned())
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct Account {
    id: String,
    /// The main user of a profile. `None` for the main user itself.
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    pin: Option<String>,
    #[serde(default = "yes")]
    can_manage_addons: bool,
    #[serde(default)]
    avatar: Option<i64>,
    #[serde(default)]
    gravatar: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
    registered: String,
    modified: String,
    #[serde(default)]
    consent: Value,
    #[serde(default)]
    catalog_weights: Value,
    #[serde(default)]
    stream_presets: Value,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, Default)]
struct Index {
    users: BTreeMap<String, Account>,
    /// SHA-256 of each session key, and whose it is.
    sessions: BTreeMap<String, String>,
}

/// `addons` is `None` until the first list is saved: the players then start with their own defaults.
#[derive(Clone, Serialize, Deserialize, Default)]
struct Belongings {
    #[serde(default)]
    addons: Option<Vec<Value>>,
    #[serde(default)]
    addons_modified: Option<String>,
    #[serde(default)]
    library: BTreeMap<String, Value>,
    /// What was liked, by id.
    #[serde(default)]
    ratings: BTreeMap<String, String>,
    /// The source played last for each film or episode, on any device: when (ms), and what the player said of it.
    #[serde(default)]
    sources: BTreeMap<String, (i64, Value)>,
}

#[derive(Default)]
struct Store {
    index: Index,
    belongings: HashMap<String, Belongings>,
    tries: HashMap<String, (u32, Instant)>,
    resets: HashMap<String, (String, Instant)>,
    exports: HashMap<String, (Value, Instant)>,
}

pub struct Accounts {
    dir: PathBuf,
    reset_file: PathBuf,
    default_addons: Vec<Value>,
    store: Mutex<Store>,
    /// Devices that showed a session, and when (seconds).
    known: Mutex<HashMap<IpAddr, u64>>,
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn seconds() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn random_hex(bytes: usize) -> String {
    let mut data = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut data);
    hex::encode(data)
}

fn session_id(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

fn hash_secret(secret: &str) -> Result<String, Refusal> {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    SaltString::encode_b64(&salt)
        .and_then(|salt| Argon2::default().hash_password(secret.as_bytes(), &salt).map(|h| h.to_string()))
        .map_err(|_| Refusal(REFUSED, "The password could not be saved.".to_owned()))
}

fn is_secret(secret: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|hash| Argon2::default().verify_password(secret.as_bytes(), &hash).is_ok())
}

/// Written beside and then moved over, so that a power cut never leaves half a file. Only the
/// account of the server reads it.
pub fn write_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let temporary = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary)?;
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temporary, path)
}

fn text<'a>(body: &'a Value, name: &str) -> &'a str {
    body[name].as_str().unwrap_or("")
}

fn item_time(item: &Value) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(item["_mtime"].as_str()?).ok().map(|t| t.to_utc())
}

fn addon_url(addon: &Value) -> &str {
    addon["transportUrl"].as_str().unwrap_or("")
}

fn success() -> Answer {
    Ok(json!({ "success": true }))
}

impl Accounts {
    pub fn new(config_dir: &Path) -> Self {
        let dir = config_dir.join("accounts");
        // The person sees where this file is: outside the folder with the technical name.
        let reset_file = match config_dir.parent() {
            Some(parent) if config_dir.ends_with("stremio-server") => parent.join(RESET_FILE),
            _ => config_dir.join(RESET_FILE),
        };
        let mut store = Store::default();
        match std::fs::read(dir.join("index.json")) {
            Ok(content) => match serde_json::from_slice(&content) {
                Ok(index) => store.index = index,
                Err(error) => {
                    // Kept aside: the next save would write over it.
                    tracing::error!(%error, "the list of accounts is damaged");
                    let _ = std::fs::rename(dir.join("index.json"), dir.join("index.damaged.json"));
                }
            },
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                tracing::error!(%error, "the list of accounts could not be read");
            }
            Err(_) => {}
        }
        let default_addons = serde_json::from_slice(&stremio_official_addons::get_addons_string()).unwrap_or_default();
        let known = std::fs::read(dir.join(KNOWN_FILE)).ok().and_then(|c| serde_json::from_slice(&c).ok()).unwrap_or_default();
        Self { dir, reset_file, default_addons, store: Mutex::new(store), known: Mutex::new(known) }
    }

    fn lock(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether the device at this address may manage the server: it showed a session not long ago,
    /// or there is no account here yet.
    pub fn knows(&self, device: IpAddr) -> bool {
        if self.lock().index.users.is_empty() {
            return true;
        }
        let known = self.known.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        known.get(&device.to_canonical()).is_some_and(|at| seconds().saturating_sub(*at) < KNOWN_LASTS)
    }

    /// Notes the device that made a call with a good session, and forgets the one that signed out.
    fn note_device(&self, device: IpAddr, method: &str, body: &Value, result: &Value) {
        let signed_in = [&body["authKey"], &body["authToken"], &result["authKey"]]
            .into_iter()
            .filter_map(Value::as_str)
            .any(|key| Self::user_of(&self.lock(), key).is_ok());
        let (device, now) = (device.to_canonical(), seconds());
        let mut known = self.known.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if signed_in {
            if known.get(&device).is_some_and(|at| now.saturating_sub(*at) < KNOWN_AGAIN) {
                return;
            }
            known.insert(device, now);
        } else if method != "logout" || known.remove(&device).is_none() {
            return;
        }
        known.retain(|_, at| now.saturating_sub(*at) < KNOWN_LASTS);
        let saved = serde_json::to_vec(&*known)
            .map_err(std::io::Error::from)
            .and_then(|content| write_private(&self.dir.join(KNOWN_FILE), &content));
        if let Err(error) = saved {
            tracing::warn!(%error, "the devices in use could not be saved");
        }
    }

    fn save_index(&self, store: &Store) -> Result<(), Refusal> {
        std::fs::create_dir_all(&self.dir)?;
        let content = serde_json::to_vec(&store.index).map_err(std::io::Error::from)?;
        Ok(write_private(&self.dir.join("index.json"), &content)?)
    }

    fn belongings<'a>(&self, store: &'a mut Store, id: &str) -> &'a mut Belongings {
        store.belongings.entry(id.to_owned()).or_insert_with(|| {
            let path = self.dir.join(format!("{id}.json"));
            let Ok(content) = std::fs::read(&path) else { return Belongings::default() };
            serde_json::from_slice(&content).unwrap_or_else(|error| {
                tracing::error!(%error, "the add-ons and library of an account are damaged");
                let _ = std::fs::rename(&path, path.with_extension("damaged.json"));
                Belongings::default()
            })
        })
    }

    fn save_belongings(&self, store: &mut Store, id: &str) -> Result<(), Refusal> {
        std::fs::create_dir_all(&self.dir)?;
        let content = serde_json::to_vec(self.belongings(store, id)).map_err(std::io::Error::from)?;
        Ok(write_private(&self.dir.join(format!("{id}.json")), &content)?)
    }

    fn user_of(store: &Store, key: &str) -> Result<Account, Refusal> {
        store
            .index
            .sessions
            .get(&session_id(key))
            .and_then(|id| store.index.users.get(id))
            .cloned()
            .ok_or_else(|| Refusal(NO_SESSION, "Session does not exist".to_owned()))
    }

    fn main_user_of(store: &Store, key: &str) -> Result<Account, Refusal> {
        let user = Self::user_of(store, key)?;
        if user.parent.is_some() {
            return refuse(REFUSED, "Only the main profile can do this.");
        }
        Ok(user)
    }

    /// The main user first, then its profiles in the order they were made.
    fn family(store: &Store, main: &str) -> Vec<Account> {
        let mut family: Vec<Account> =
            store.index.users.values().filter(|u| u.id == main || u.parent.as_deref() == Some(main)).cloned().collect();
        family.sort_by(|a, b| (a.parent.is_some(), &a.registered).cmp(&(b.parent.is_some(), &b.registered)));
        family
    }

    /// A user of the same account, by id.
    fn relative(store: &Store, main: &str, id: &str) -> Result<Account, Refusal> {
        Self::family(store, main)
            .into_iter()
            .find(|u| u.id == id)
            .ok_or_else(|| Refusal(NO_USER, "Profile not found.".to_owned()))
    }

    fn describe(store: &Store, user: &Account) -> Value {
        let main_id = user.parent.as_deref().unwrap_or(&user.id);
        let family = Self::family(store, main_id);
        let main = family.first().unwrap_or(user);
        let profiles: Map<String, Value> = family
            .iter()
            .map(|u| {
                let mut profile = Map::from_iter([
                    ("hasPin".to_owned(), json!(u.pin.is_some())),
                    ("canManageAddons".to_owned(), json!(u.parent.is_none() || u.can_manage_addons)),
                    ("name".to_owned(), json!(Self::display_name(u))),
                ]);
                if let Some(avatar) = u.avatar {
                    profile.insert("avatar".to_owned(), json!(avatar));
                }
                if let Some(gravatar) = &u.gravatar {
                    profile.insert("gravatar".to_owned(), json!(gravatar));
                }
                (u.id.clone(), Value::Object(profile))
            })
            .collect();
        let mut prefs = Map::from_iter([("userProfiles".to_owned(), Value::Object(profiles))]);
        for (name, value) in [("catalogWeights", &user.catalog_weights), ("streamPresets", &user.stream_presets)] {
            if !value.is_null() {
                prefs.insert(name.to_owned(), value.clone());
            }
        }
        json!({
            "_id": user.id,
            "email": main.email,
            "avatar": user.avatar_url,
            "lastModified": user.modified,
            "dateRegistered": user.registered,
            "trakt": null,
            "isDefault": Self::default_account(store).is_some_and(|id| id == main_id),
            // Nothing is sold here: every account has everything.
            "premium_expire": "2100-01-01T00:00:00.000Z",
            "premiumPrefs": prefs,
            "features": { "profiles": MAX_PROFILES, "catalogWeights": true, "streamPresets": true, "downloads": true },
            "parent_id": user.parent,
            "gdpr_consent": {
                "tos": main.consent["tos"].as_bool().unwrap_or(false),
                "privacy": main.consent["privacy"].as_bool().unwrap_or(false),
                "marketing": false,
                "from": main.consent["from"].as_str(),
            },
        })
    }

    fn display_name(user: &Account) -> String {
        user.name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| {
            user.email.split('@').next().filter(|n| !n.is_empty()).unwrap_or("KriKas").to_owned()
        })
    }

    fn open_session(&self, store: &mut Store, user: &Account) -> Answer {
        let key = random_hex(32);
        store.index.sessions.insert(session_id(&key), user.id.clone());
        self.save_index(store)?;
        Ok(json!({ "authKey": key, "user": Self::describe(store, user) }))
    }

    /// Slows down whoever tries many passwords or PINs.
    fn may_try(store: &Store, what: &str) -> Result<(), Refusal> {
        match store.tries.get(what) {
            Some((count, last)) if *count >= FREE_TRIES && last.elapsed() < WAIT_AFTER_TRIES => {
                refuse(REFUSED, "Too many wrong tries. Wait 30 seconds.")
            }
            _ => Ok(()),
        }
    }

    fn tried(store: &mut Store, what: &str, right: bool) {
        if right {
            store.tries.remove(what);
            return;
        }
        if store.tries.len() > 10_000 {
            store.tries.retain(|_, (_, last)| last.elapsed() < WAIT_AFTER_TRIES);
        }
        let entry = store.tries.entry(what.to_owned()).or_insert((0, Instant::now()));
        *entry = (entry.0 + 1, Instant::now());
    }

    /// Checks a password or a PIN outside of the lock, because it takes a while on purpose.
    fn check(&self, what: &str, secret: &str, hash: &str) -> Result<bool, Refusal> {
        {
            let mut store = self.lock();
            Self::may_try(&store, what)?;
            // Counted before the check, so that many at the same time do not all pass.
            Self::tried(&mut store, what, false);
        }
        let right = is_secret(secret, hash);
        if right {
            Self::tried(&mut self.lock(), what, true);
        }
        Ok(right)
    }

    fn new_id(store: &Store) -> String {
        loop {
            let id = random_hex(12);
            if !store.index.users.contains_key(&id) {
                return id;
            }
        }
    }

    /// The first account made on this server, and the next one when that is deleted. It is not better
    /// than the others: each has its own profiles, library and add-ons.
    fn default_account(store: &Store) -> Option<&str> {
        let mains = store.index.users.values().filter(|u| u.parent.is_none());
        mains.min_by_key(|u| &u.registered).map(|u| u.id.as_str())
    }

    fn by_email(store: &Store, email: &str) -> Option<Account> {
        store.index.users.values().find(|u| u.parent.is_none() && u.email == email).cloned()
    }

    fn checked_password(password: &str) -> Result<&str, Refusal> {
        if password.chars().count() < MIN_PASSWORD {
            return refuse(REFUSED, "The password needs at least 6 characters.");
        }
        Ok(password)
    }

    fn register(&self, body: &Value) -> Answer {
        let email = text(body, "email").trim().to_lowercase();
        if email.len() > 254 || !email.split_once('@').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty()) {
            return refuse(REFUSED, "Invalid email.");
        }
        let password = hash_secret(Self::checked_password(text(body, "password"))?)?;
        let mut store = self.lock();
        if Self::by_email(&store, &email).is_some() {
            return refuse(REFUSED, "There is already an account with this email on this server.");
        }
        let user = Account {
            id: Self::new_id(&store),
            email,
            password,
            can_manage_addons: true,
            registered: now(),
            modified: now(),
            consent: body["gdpr_consent"].clone(),
            ..Default::default()
        };
        store.index.users.insert(user.id.clone(), user.clone());
        self.open_session(&mut store, &user)
    }

    fn login(&self, body: &Value) -> Answer {
        let email = text(body, "email").trim().to_lowercase();
        let user = Self::by_email(&self.lock(), &email);
        let Some(user) = user else {
            return refuse(NO_USER, "There is no account with this email on this server.");
        };
        if !self.check(&user.id, text(body, "password"), &user.password)? {
            return refuse(WRONG_PASSWORD, "Wrong password.");
        }
        self.open_session(&mut self.lock(), &user)
    }

    fn close_sessions(store: &mut Store, users: &[String], except: Option<&str>) {
        store.index.sessions.retain(|session, id| except == Some(session) || !users.contains(id));
    }

    fn change_password(&self, body: &Value) -> Answer {
        let key = text(body, "authKey");
        let user = Self::main_user_of(&self.lock(), key)?;
        if !self.check(&user.id, text(body, "password"), &user.password)? {
            return refuse(WRONG_PASSWORD, "Wrong password.");
        }
        let hash = hash_secret(Self::checked_password(text(body, "newPassword"))?)?;
        self.set_password(&user.id, hash, Some(&session_id(key)))
    }

    /// The other devices have to sign in again.
    fn set_password(&self, id: &str, hash: String, keep: Option<&str>) -> Answer {
        let mut store = self.lock();
        let family: Vec<String> = Self::family(&store, id).into_iter().map(|u| u.id).collect();
        let Some(user) = store.index.users.get_mut(id) else { return refuse(NO_USER, "Account not found.") };
        user.password = hash;
        user.modified = now();
        Self::close_sessions(&mut store, &family, keep);
        self.save_index(&store)?;
        success()
    }

    /// There is no email here: the code goes to a file that only who runs the server can read.
    /// The answer does not say whether the account exists.
    fn ask_reset(&self, body: &Value) -> Answer {
        let email = text(body, "email").trim().to_lowercase();
        let mut store = self.lock();
        if let Some(user) = Self::by_email(&store, &email) {
            let recent = store.resets.get(&user.id).is_some_and(|(_, at)| at.elapsed() < Duration::from_secs(60));
            if !recent {
                let code = random_hex(5);
                std::fs::create_dir_all(&self.dir)?;
                let line = format!("{email}: {code}\n");
                write_private(&self.reset_file, line.as_bytes())?;
                store.resets.insert(user.id, (session_id(&code), Instant::now()));
            }
        }
        Ok(json!({ "success": true, "file": self.reset_file.display().to_string() }))
    }

    fn reset(&self, body: &Value) -> Answer {
        let email = text(body, "email").trim().to_lowercase();
        let hash = hash_secret(Self::checked_password(text(body, "newPassword"))?)?;
        let id = {
            let mut store = self.lock();
            let what = format!("reset {email}");
            Self::may_try(&store, &what)?;
            let code = session_id(text(body, "code").trim());
            let id = Self::by_email(&store, &email).map(|u| u.id).filter(|id| {
                store.resets.get(id).is_some_and(|(right, at)| *right == code && at.elapsed() < RESET_LASTS)
            });
            Self::tried(&mut store, &what, id.is_some());
            let Some(id) = id else { return refuse(REFUSED, "Wrong or old code.") };
            store.resets.remove(&id);
            id
        };
        let _ = std::fs::remove_file(&self.reset_file);
        self.set_password(&id, hash, None)
    }

    fn remove_users(&self, store: &mut Store, ids: &[String]) -> Result<(), Refusal> {
        Self::close_sessions(store, ids, None);
        for id in ids {
            store.index.users.remove(id);
            store.belongings.remove(id);
        }
        self.save_index(store)?;
        for id in ids {
            let _ = std::fs::remove_file(self.dir.join(format!("{id}.json")));
        }
        Ok(())
    }

    fn delete_account(&self, body: &Value) -> Answer {
        let user = Self::main_user_of(&self.lock(), text(body, "authKey"))?;
        if !self.check(&user.id, text(body, "password"), &user.password)? {
            return refuse(WRONG_PASSWORD, "Wrong password.");
        }
        let mut store = self.lock();
        let family: Vec<String> = Self::family(&store, &user.id).into_iter().map(|u| u.id).collect();
        self.remove_users(&mut store, &family)?;
        success()
    }

    fn addons_of(&self, store: &mut Store, user: &Account) -> Vec<Value> {
        self.belongings(store, &user.id).addons.clone().unwrap_or_else(|| self.default_addons.clone())
    }

    fn set_addons(&self, store: &mut Store, id: &str, addons: Vec<Value>) -> Result<(), Refusal> {
        let belongings = self.belongings(store, id);
        belongings.addons = Some(addons);
        belongings.addons_modified = Some(now());
        self.save_belongings(store, id)
    }

    /// `change` holds one of `addons` (the whole list), `addAddon` and `removeAddon`.
    fn change_addons(&self, store: &mut Store, user: &Account, change: &Value) -> Result<(), Refusal> {
        let mut addons = self.addons_of(store, user);
        if let Some(list) = change["addons"].as_array() {
            if user.parent.is_some() && !user.can_manage_addons {
                // Such a profile still receives the add-ons of the main one, and loses none.
                let main = Self::relative(store, user.parent.as_deref().unwrap_or(""), user.parent.as_deref().unwrap_or(""))?;
                let shared = self.addons_of(store, &main);
                for addon in list {
                    if shared.iter().any(|a| addon_url(a) == addon_url(addon))
                        && !addons.iter().any(|a| addon_url(a) == addon_url(addon))
                    {
                        addons.push(addon.clone());
                    }
                }
            } else {
                addons = list.clone();
            }
        } else if change["addAddon"].is_object() {
            let new = &change["addAddon"];
            match addons.iter_mut().find(|a| addon_url(a) == addon_url(new)) {
                Some(old) => *old = new.clone(),
                None => addons.push(new.clone()),
            }
        } else if let Some(url) = change["removeAddon"].as_str() {
            addons.retain(|a| addon_url(a) != url);
        } else {
            return refuse(REFUSED, "No add-ons in the request.");
        }
        self.set_addons(store, &user.id, addons)
    }

    fn addons_get(&self, body: &Value) -> Answer {
        let mut store = self.lock();
        let user = Self::user_of(&store, text(body, "authKey"))?;
        let addons = self.addons_of(&mut store, &user);
        let modified = self.belongings(&mut store, &user.id).addons_modified.clone();
        Ok(json!({ "addons": addons, "lastModified": modified.unwrap_or(user.registered) }))
    }

    fn addons_set(&self, body: &Value) -> Answer {
        let mut store = self.lock();
        let user = Self::user_of(&store, text(body, "authKey"))?;
        let one = body["addAddon"].is_object() || body["removeAddon"].is_string();
        if one && user.parent.is_some() && !user.can_manage_addons {
            return refuse(REFUSED, "This profile cannot change its add-ons.");
        }
        // One add-on added or removed by the main profile goes to all of them. A profile only
        // changes its own list.
        let changed = if one && user.parent.is_none() { Self::family(&store, &user.id) } else { vec![user] };
        for user in changed {
            self.change_addons(&mut store, &user, body)?;
        }
        success()
    }

    fn update_user(&self, store: &mut Store, id: &str, change: impl FnOnce(&mut Account)) -> Answer {
        if let Some(user) = store.index.users.get_mut(id) {
            change(user);
            user.modified = now();
        }
        self.save_index(store)?;
        success()
    }

    fn clean_gravatar(hash: &str) -> Option<String> {
        let valid = (32..=64).contains(&hash.len()) && hash.chars().all(|c| c.is_ascii_hexdigit());
        valid.then(|| format!("https://gravatar.com/avatar/{hash}"))
    }

    fn create_profile(&self, store: &mut Store, main: &Account, wanted: &Value) -> Result<Account, Refusal> {
        if Self::family(store, &main.id).len() >= MAX_PROFILES {
            return refuse(REFUSED, "This account has all the profiles it can have.");
        }
        let pin = match wanted["pin"].as_str().filter(|p| !p.is_empty()) {
            Some(pin) => Some(hash_secret(pin)?),
            None => None,
        };
        let user = Account {
            id: Self::new_id(store),
            parent: Some(main.id.clone()),
            name: wanted["name"].as_str().map(|n| n.trim().chars().take(60).collect()),
            pin,
            can_manage_addons: wanted["canManageAddons"].as_bool().unwrap_or(true),
            avatar: wanted["avatar"].as_i64(),
            gravatar: wanted["gravatarHash"].as_str().and_then(Self::clean_gravatar),
            registered: now(),
            modified: now(),
            ..Default::default()
        };
        store.index.users.insert(user.id.clone(), user.clone());
        self.save_index(store)?;
        Ok(user)
    }

    fn update_profile(&self, body: &Value) -> Answer {
        let mut store = self.lock();
        let user = Self::user_of(&store, text(body, "authKey"))?;
        let main = user.parent.clone().unwrap_or(user.id.clone());
        let target = Self::relative(&store, &main, text(body, "profileId"))?;
        if user.parent.is_some() && (target.id != user.id || body["canManageAddons"].is_boolean()) {
            return refuse(REFUSED, "Only the main profile can do this.");
        }
        let pin = match body["pin"].as_str() {
            Some("") => Some(None),
            Some(pin) => Some(Some(hash_secret(pin)?)),
            None => None,
        };
        self.update_user(&mut store, &target.id, |u| {
            if let Some(name) = body["name"].as_str() {
                u.name = Some(name.trim().chars().take(60).collect());
            }
            if let Some(pin) = pin {
                u.pin = pin;
            }
            if let Some(can) = body["canManageAddons"].as_bool().filter(|_| u.parent.is_some()) {
                u.can_manage_addons = can;
            }
            if let Some(avatar) = body["avatar"].as_i64() {
                u.avatar = Some(avatar);
            }
            if let Some(hash) = body["gravatarHash"].as_str() {
                u.gravatar = Self::clean_gravatar(hash);
            }
        })
    }

    fn enter_profile(&self, body: &Value) -> Answer {
        let target = {
            let store = self.lock();
            let user = Self::user_of(&store, text(body, "authKey"))?;
            let main = user.parent.clone().unwrap_or(user.id);
            Self::relative(&store, &main, text(body, "profileId"))?
        };
        if let Some(hash) = &target.pin
            && !self.check(&format!("pin {}", target.id), text(body, "pin"), hash)?
        {
            return refuse(WRONG_PIN, "Incorrect PIN.");
        }
        self.open_session(&mut self.lock(), &target)
    }

    fn profiles_addons(&self, body: &Value) -> Answer {
        let mut store = self.lock();
        let main = Self::main_user_of(&store, text(body, "authKey"))?;
        let mut profiles = Map::new();
        for user in Self::family(&store, &main.id).into_iter().filter(|u| u.parent.is_some()) {
            let mut entry = json!({ "addons": self.addons_of(&mut store, &user) });
            if !user.catalog_weights.is_null() {
                entry["catalogWeights"] = user.catalog_weights.clone();
            }
            profiles.insert(user.id, entry);
        }
        Ok(json!({ "profiles": profiles }))
    }

    /// Copies the add-ons and the library of another account of this server into a profile.
    fn import_account(&self, body: &Value) -> Answer {
        let mut store = self.lock();
        let main = Self::main_user_of(&store, text(body, "authKey"))?;
        let source = Self::user_of(&store, text(body, "sourceAuthKey"))?;
        let target = match body["profileId"].as_str() {
            Some(id) => Self::relative(&store, &main.id, id)?,
            None => self.create_profile(&mut store, &main, &body["newProfile"])?,
        };
        if target.id == source.id {
            return refuse(REFUSED, "It is the same account.");
        }
        let from = self.addons_of(&mut store, &source);
        let library = self.belongings(&mut store, &source.id).library.clone();
        let mut addons = self.addons_of(&mut store, &target);
        let (mut imported, mut skipped) = ([0u64; 2], [0u64; 2]);
        for addon in from {
            if addons.iter().any(|a| addon_url(a) == addon_url(&addon)) {
                skipped[1] += 1;
            } else {
                addons.push(addon);
                imported[1] += 1;
            }
        }
        let own = &mut self.belongings(&mut store, &target.id).library;
        for (id, item) in library {
            if own.get(&id).is_some_and(|old| item_time(old) >= item_time(&item)) {
                skipped[0] += 1;
            } else {
                own.insert(id, item);
                imported[0] += 1;
            }
        }
        self.set_addons(&mut store, &target.id, addons)?;
        let counts = |c: [u64; 2]| json!({ "libraryItems": c[0], "addons": c[1] });
        Ok(json!({ "profileId": target.id, "imported": counts(imported), "skipped": counts(skipped) }))
    }

    /// Everything in `found` that is a library item or an add-on, wherever it is in the file.
    fn collect(value: &Value, items: &mut Vec<Value>, addons: &mut Vec<Value>) {
        if value["_id"].is_string() && item_time(value).is_some() && value["state"].is_object() {
            items.push(value.clone());
        } else if value["transportUrl"].is_string() && value["manifest"].is_object() {
            addons.push(value.clone());
        } else {
            match value {
                Value::Array(all) => all.iter().for_each(|v| Self::collect(v, items, addons)),
                Value::Object(all) => all.values().for_each(|v| Self::collect(v, items, addons)),
                _ => {}
            }
        }
    }

    /// Adds the library and add-ons of an exported file to the ones of this profile. What is newer
    /// here stays, and nothing is taken out.
    fn import_file(&self, body: &Value) -> Answer {
        let mut store = self.lock();
        let user = Self::user_of(&store, text(body, "authKey"))?;
        let (mut items, mut new_addons) = (Vec::new(), Vec::new());
        Self::collect(&body["data"], &mut items, &mut new_addons);
        if items.is_empty() && new_addons.is_empty() {
            return refuse(REFUSED, "There is no library and no add-ons in this file.");
        }
        let library = &mut self.belongings(&mut store, &user.id).library;
        let mut counts = [0u64; 2];
        for item in items {
            let id = text(&item, "_id").to_owned();
            if library.get(&id).is_none_or(|old| item_time(old) < item_time(&item)) {
                library.insert(id, item);
                counts[0] += 1;
            }
        }
        let mut addons = self.addons_of(&mut store, &user);
        if user.parent.is_none() || user.can_manage_addons {
            for addon in new_addons {
                if !addons.iter().any(|a| addon_url(a) == addon_url(&addon)) {
                    addons.push(addon);
                    counts[1] += 1;
                }
            }
        }
        self.set_addons(&mut store, &user.id, addons)?;
        Ok(json!({ "libraryItems": counts[0], "addons": counts[1] }))
    }

    fn library(&self, method: &str, body: &Value) -> Answer {
        let mut store = self.lock();
        let user = Self::user_of(&store, text(body, "authKey"))?;
        if text(body, "collection") != LIBRARY {
            return refuse(REFUSED, "Unknown collection.");
        }
        let library = &mut self.belongings(&mut store, &user.id).library;
        match method {
            "datastoreMeta" => Ok(library
                .iter()
                .filter_map(|(id, item)| Some(json!([id, item_time(item)?.timestamp_millis()])))
                .collect()),
            "datastoreGet" if body["all"].as_bool() == Some(true) => Ok(library.values().cloned().collect()),
            "datastoreGet" => Ok(body["ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|id| library.get(id.as_str()?).cloned())
                .collect()),
            _ => {
                for item in body["changes"].as_array().into_iter().flatten() {
                    let (Some(id), Some(time)) = (item["_id"].as_str(), item_time(item)) else { continue };
                    // A device that was away does not undo what was seen since on another.
                    if library.get(id).and_then(item_time).is_none_or(|old| time >= old) {
                        library.insert(id.to_owned(), item.clone());
                    }
                }
                self.save_belongings(&mut store, &user.id)?;
                success()
            }
        }
    }

    fn rate(&self, body: &Value) -> Answer {
        let mut store = self.lock();
        let user = Self::user_of(&store, text(body, "authToken"))?;
        let ratings = &mut self.belongings(&mut store, &user.id).ratings;
        let id = text(body, "mediaId").to_owned();
        let status = body["status"].as_str().filter(|s| matches!(*s, "watched" | "liked" | "loved"));
        match status {
            Some(status) => ratings.insert(id, status.to_owned()),
            None => ratings.remove(&id),
        };
        self.save_belongings(&mut store, &user.id)?;
        Ok(json!({ "message": "saved", "rating": status.map(|s| json!({ "status": s })) }))
    }

    fn rating(&self, key: &str, id: &str) -> Answer {
        let mut store = self.lock();
        let user = Self::user_of(&store, key)?;
        Ok(json!({ "status": self.belongings(&mut store, &user.id).ratings.get(id) }))
    }

    fn save_source(&self, body: &Value) -> Answer {
        let (video, source) = (text(body, "videoId"), &body["source"]);
        if video.is_empty() || video.len() > 500 || !source.is_object() || source.to_string().len() > MAX_SOURCE {
            return refuse(REFUSED, "This source cannot be kept.");
        }
        let mut store = self.lock();
        let user = Self::user_of(&store, text(body, "authKey"))?;
        let sources = &mut self.belongings(&mut store, &user.id).sources;
        sources.insert(video.to_owned(), (Utc::now().timestamp_millis(), source.clone()));
        while sources.len() > MAX_SOURCES {
            let Some(oldest) = sources.iter().min_by_key(|(_, (at, _))| *at).map(|(id, _)| id.clone()) else { break };
            sources.remove(&oldest);
        }
        self.save_belongings(&mut store, &user.id)?;
        success()
    }

    fn last_source(&self, body: &Value) -> Answer {
        let mut store = self.lock();
        let user = Self::user_of(&store, text(body, "authKey"))?;
        let found = self.belongings(&mut store, &user.id).sources.get(text(body, "videoId"));
        Ok(json!({ "source": found.map(|(_, source)| source) }))
    }

    fn export(&self, body: &Value) -> Answer {
        let mut store = self.lock();
        let user = Self::user_of(&store, text(body, "authKey"))?;
        let addons = self.addons_of(&mut store, &user);
        let library: Vec<Value> = self.belongings(&mut store, &user.id).library.values().cloned().collect();
        let content = json!({ "user": Self::describe(&store, &user), "addons": addons, LIBRARY: library });
        let id = random_hex(16);
        store.exports.retain(|_, (_, at)| at.elapsed() < EXPORT_LASTS);
        store.exports.insert(id.clone(), (content, Instant::now()));
        Ok(json!({ "exportId": id }))
    }

    fn exported(&self, id: &str) -> Option<Value> {
        let store = self.lock();
        store.exports.get(id).filter(|(_, at)| at.elapsed() < EXPORT_LASTS).map(|(content, _)| content.clone())
    }

    fn answer(&self, method: &str, body: &Value) -> Answer {
        let key = text(body, "authKey");
        match method {
            "register" => self.register(body),
            "login" => self.login(body),
            // How the apps change profile: they already have the key, and ask whose it is.
            "loginWithToken" => {
                let key = text(body, "token");
                let store = self.lock();
                let user = Self::user_of(&store, key)?;
                Ok(json!({ "authKey": key, "user": Self::describe(&store, &user) }))
            }
            "changePassword" => self.change_password(body),
            "requestPasswordReset" => self.ask_reset(body),
            "resetPassword" => self.reset(body),
            "logout" => {
                let mut store = self.lock();
                store.index.sessions.remove(&session_id(key));
                self.save_index(&store)?;
                success()
            }
            "deleteUser" => self.delete_account(body),
            "getUser" => {
                let store = self.lock();
                Self::user_of(&store, key).map(|user| Self::describe(&store, &user))
            }
            // Of what the player sends back, only this is its own to change.
            "saveUser" => {
                let mut store = self.lock();
                let user = Self::user_of(&store, key)?;
                self.update_user(&mut store, &user.id, |u| u.avatar_url = body["avatar"].as_str().map(str::to_owned))
            }
            "addonCollectionGet" => self.addons_get(body),
            "addonCollectionSet" => self.addons_set(body),
            "datastoreMeta" | "datastoreGet" | "datastorePut" => self.library(method, body),
            "saveLastSource" => self.save_source(body),
            "getLastSource" => self.last_source(body),
            "dataExport" => self.export(body),
            "importData" => self.import_file(body),
            "premiumPrefs/saveCatalogWeights" => {
                let mut store = self.lock();
                let user = Self::user_of(&store, key)?;
                self.update_user(&mut store, &user.id, |u| u.catalog_weights = body["catalogWeights"].clone())
            }
            "premiumPrefs/saveStreamPresets" => {
                let mut store = self.lock();
                let user = Self::user_of(&store, key)?;
                self.update_user(&mut store, &user.id, |u| u.stream_presets = body["streamPresets"].clone())
            }
            "premiumPrefs/createProfile" => {
                let mut store = self.lock();
                let main = Self::main_user_of(&store, key)?;
                let user = self.create_profile(&mut store, &main, body)?;
                if body["cloneAddons"].as_bool() == Some(true) {
                    let addons = self.addons_of(&mut store, &main);
                    self.set_addons(&mut store, &user.id, addons)?;
                }
                success()
            }
            "premiumPrefs/updateProfile" => self.update_profile(body),
            "premiumPrefs/deleteProfile" => {
                let mut store = self.lock();
                let main = Self::main_user_of(&store, key)?;
                let user = Self::relative(&store, &main.id, text(body, "profileId"))?;
                if user.parent.is_none() {
                    return refuse(REFUSED, "The main profile goes only with the account.");
                }
                self.remove_users(&mut store, &[user.id])?;
                success()
            }
            "premiumPrefs/authenticateProfile" => self.enter_profile(body),
            "premiumPrefs/setProfileAddons" => {
                let mut store = self.lock();
                let main = Self::main_user_of(&store, key)?;
                let mut user = Self::relative(&store, &main.id, text(body, "profileId"))?;
                // It is the main profile that changes the list.
                user.can_manage_addons = true;
                self.change_addons(&mut store, &user, body)?;
                success()
            }
            "premiumPrefs/saveProfileCatalogWeights" => {
                let mut store = self.lock();
                let main = Self::main_user_of(&store, key)?;
                let user = Self::relative(&store, &main.id, text(body, "profileId"))?;
                self.update_user(&mut store, &user.id, |u| u.catalog_weights = body["catalogWeights"].clone())
            }
            "premiumPrefs/getProfilesAddons" => self.profiles_addons(body),
            "premiumPrefs/importAccount" => self.import_account(body),
            // What the players send for statistics is dropped, and there is no news to show.
            "events" | "configEvents" | "seekLog" | "putVideoInfo" => success(),
            "getModal" => Ok(Value::Null),
            // Read by the players before anyone signs in: it says nothing about who the accounts are.
            "getState" => Ok(json!({ "hasAccounts": !self.lock().index.users.is_empty() })),
            "getGeo" => Ok(json!({ "country": null })),
            "getSkipGaps" => Ok(json!({ "accuracy": "", "gaps": {} })),
            _ => refuse(REFUSED, "This server does not have this."),
        }
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/{*method}", post(handle))
        .route("/api/send", post(rate))
        .route("/api/get_status", get(rating))
        .route("/data-export/{id}/export.json", get(download_export))
        // A library of some years goes past the usual 2 MB.
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
}

/// The body of a call. The players send it without saying that it is JSON, so what keeps the pages
/// of other sites out is their `Origin`: the web player is always on this same address.
struct Asked(Value, Option<IpAddr>);

impl<S: Send + Sync> FromRequest<S> for Asked {
    type Rejection = StatusCode;

    async fn from_request(request: Request, state: &S) -> Result<Self, StatusCode> {
        let headers = request.headers();
        let of = |name: header::HeaderName| headers.get(name).and_then(|v: &axum::http::HeaderValue| v.to_str().ok());
        // HTTP/2 sends the host in the address.
        let host = of(header::HOST).or_else(|| request.uri().authority().map(|a| a.as_str()));
        if let Some(origin) = of(header::ORIGIN) {
            if origin.split_once("://").map(|(_, from)| from) != host {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        let device = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|info| info.0.ip());
        let body = Bytes::from_request(request, state).await.map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        serde_json::from_slice(&body).map(|body| Asked(body, device)).map_err(|_| StatusCode::BAD_REQUEST)
    }
}

async fn handle(State(state): State<AppState>, UrlPath(method): UrlPath<String>, Asked(body, device): Asked) -> Json<Value> {
    let accounts: Arc<Accounts> = state.accounts.clone();
    // Files and passwords take time: not on the threads that serve the films.
    let answer = tokio::task::spawn_blocking(move || {
        let answer = accounts.answer(&method, &body);
        if let (Some(device), Ok(result)) = (device, &answer) {
            accounts.note_device(device, &method, &body, result);
        }
        answer
    })
    .await;
    Json(match answer {
        Ok(Ok(result)) => json!({ "result": result }),
        Ok(Err(Refusal(code, message))) => json!({ "error": { "message": message, "code": code } }),
        Err(_) => json!({ "error": { "message": "The server failed.", "code": REFUSED } }),
    })
}

/// These two answer without `result` around, as the service that the players used before did.
async fn rate(State(state): State<AppState>, Asked(body, _): Asked) -> Response {
    let accounts = state.accounts.clone();
    plain(tokio::task::spawn_blocking(move || accounts.rate(&body)).await)
}

async fn rating(State(state): State<AppState>, Query(asked): Query<HashMap<String, String>>) -> Response {
    let accounts = state.accounts.clone();
    let of = move |name: &str| asked.get(name).cloned().unwrap_or_default();
    plain(tokio::task::spawn_blocking(move || accounts.rating(&of("authToken"), &of("mediaId"))).await)
}

fn plain(answer: Result<Answer, tokio::task::JoinError>) -> Response {
    match answer {
        Ok(Ok(result)) => Json(result).into_response(),
        Ok(Err(Refusal(_, message))) => (StatusCode::BAD_REQUEST, message).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn download_export(State(state): State<AppState>, UrlPath(id): UrlPath<String>) -> Response {
    match state.accounts.exported(&id) {
        Some(content) => {
            ([(header::CONTENT_DISPOSITION, "attachment; filename=\"krikas-player-export.json\"")], Json(content)).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(accounts: &Accounts, method: &str, body: Value) -> Value {
        accounts.answer(method, &body).unwrap_or_else(|Refusal(code, message)| panic!("{method}: {code} {message}"))
    }

    fn refused(accounts: &Accounts, method: &str, body: Value) -> u64 {
        accounts.answer(method, &body).expect_err(method).0
    }

    fn sign_up(accounts: &Accounts, email: &str) -> String {
        let body = json!({ "email": email, "password": "secret1", "gdpr_consent": { "tos": true, "privacy": true } });
        call(accounts, "register", body)["authKey"].as_str().unwrap().to_owned()
    }

    fn addon(name: &str) -> Value {
        json!({ "transportUrl": format!("https://{name}.example/manifest.json"), "manifest": { "id": name } })
    }

    fn urls(addons: &Value) -> Vec<&str> {
        addons["addons"].as_array().unwrap().iter().map(addon_url).collect()
    }

    fn item(id: &str, day: u32) -> Value {
        json!({ "_id": id, "_mtime": format!("2026-01-{day:02}T00:00:00Z"), "state": { "timeOffset": day } })
    }

    #[test]
    fn a_device_is_known_while_it_has_a_session() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::new(dir.path());
        let (here, there): (IpAddr, IpAddr) = ("192.0.2.7".parse().unwrap(), "192.0.2.8".parse().unwrap());
        assert!(accounts.knows(here), "a server without accounts has nobody to ask");
        let register = json!({ "email": "ana@example.com", "password": "secret1" });
        let made = accounts.answer("register", &register).unwrap();
        accounts.note_device(here, "register", &register, &made);
        assert!(accounts.knows(here) && !accounts.knows(there));
        accounts.note_device(there, "getUser", &json!({ "authKey": "wrong" }), &Value::Null);
        assert!(!accounts.knows(there));
        assert!(Accounts::new(dir.path()).knows(here), "kept after a restart");
        let logout = json!({ "authKey": made["authKey"] });
        let out = accounts.answer("logout", &logout).unwrap();
        accounts.note_device(here, "logout", &logout, &out);
        assert!(!accounts.knows(here));
    }

    #[test]
    fn accounts_survive_a_restart_and_nothing_secret_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::new(dir.path());
        let key = sign_up(&accounts, "Ana@Example.com");
        let accounts = Accounts::new(dir.path());
        assert_eq!(call(&accounts, "getUser", json!({ "authKey": key }))["email"], "ana@example.com");
        let written = std::fs::read_to_string(dir.path().join("accounts/index.json")).unwrap();
        assert!(!written.contains("secret1") && !written.contains(&key));
        assert_eq!(refused(&accounts, "login", json!({ "email": "ana@example.com", "password": "other" })), WRONG_PASSWORD);
        assert_eq!(refused(&accounts, "login", json!({ "email": "eva@example.com", "password": "secret1" })), NO_USER);
        call(&accounts, "logout", json!({ "authKey": key }));
        assert_eq!(refused(&accounts, "getUser", json!({ "authKey": key })), NO_SESSION);
    }

    #[test]
    fn a_new_account_has_the_usual_addons() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::new(dir.path());
        let key = sign_up(&accounts, "ana@example.com");
        assert!(!urls(&call(&accounts, "addonCollectionGet", json!({ "authKey": key }))).is_empty());
    }

    #[test]
    fn wrong_passwords_have_to_wait() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::new(dir.path());
        sign_up(&accounts, "ana@example.com");
        for _ in 0..FREE_TRIES {
            assert_eq!(refused(&accounts, "login", json!({ "email": "ana@example.com", "password": "x" })), WRONG_PASSWORD);
        }
        assert_eq!(refused(&accounts, "login", json!({ "email": "ana@example.com", "password": "secret1" })), REFUSED);
    }

    #[test]
    fn a_profile_gets_the_main_addons_and_never_changes_them() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::new(dir.path());
        let main = sign_up(&accounts, "ana@example.com");
        call(&accounts, "addonCollectionSet", json!({ "authKey": main, "addons": [addon("a")] }));
        let new = json!({ "authKey": main, "name": "Rui", "cloneAddons": true, "pin": "1234", "canManageAddons": true });
        call(&accounts, "premiumPrefs/createProfile", new);
        let user = call(&accounts, "getUser", json!({ "authKey": main }));
        let profiles = user["premiumPrefs"]["userProfiles"].as_object().unwrap();
        assert_eq!(profiles.len(), 2);
        let id = profiles.keys().find(|k| user["_id"] != ***k).unwrap().clone();

        let enter = |pin: &str| json!({ "authKey": main, "profileId": id, "pin": pin });
        assert_eq!(refused(&accounts, "premiumPrefs/authenticateProfile", enter("0000")), WRONG_PIN);
        let entered = call(&accounts, "premiumPrefs/authenticateProfile", enter("1234"));
        assert_eq!(entered["user"]["parent_id"], user["_id"]);
        let rui = entered["authKey"].as_str().unwrap();
        // The apps go in with the key alone, and an unknown one opens nothing.
        let opened = call(&accounts, "loginWithToken", json!({ "token": rui }));
        assert_eq!((&opened["authKey"], &opened["user"]["_id"]), (&json!(rui), &json!(id)));
        refused(&accounts, "loginWithToken", json!({ "token": "other" }));
        let list = |key: &str| call(&accounts, "addonCollectionGet", json!({ "authKey": key }));

        // The profile removes and adds: only its own list changes.
        call(&accounts, "addonCollectionSet", json!({ "authKey": rui, "removeAddon": "https://a.example/manifest.json" }));
        call(&accounts, "addonCollectionSet", json!({ "authKey": rui, "addAddon": addon("b") }));
        assert_eq!(urls(&list(&main)), ["https://a.example/manifest.json"]);
        assert_eq!(urls(&list(rui)), ["https://b.example/manifest.json"]);
        // The main one adds: everybody has it.
        call(&accounts, "addonCollectionSet", json!({ "authKey": main, "addAddon": addon("c") }));
        assert!(urls(&list(rui)).contains(&"https://c.example/manifest.json"));

        // Without permission it receives what the main one has, and nothing else.
        call(&accounts, "premiumPrefs/updateProfile", json!({ "authKey": main, "profileId": id, "canManageAddons": false }));
        assert_eq!(refused(&accounts, "addonCollectionSet", json!({ "authKey": rui, "addAddon": addon("d") })), REFUSED);
        call(&accounts, "addonCollectionSet", json!({ "authKey": rui, "addons": [addon("a"), addon("d")] }));
        assert_eq!(urls(&list(rui)).len(), 3);
        // It cannot act as the main one either.
        for method in ["premiumPrefs/createProfile", "premiumPrefs/getProfilesAddons", "deleteUser", "changePassword"] {
            assert_eq!(refused(&accounts, method, json!({ "authKey": rui, "password": "secret1" })), REFUSED);
        }
        assert_eq!(refused(&accounts, "premiumPrefs/updateProfile", json!({ "authKey": rui, "profileId": id, "canManageAddons": true })), REFUSED);

        call(&accounts, "deleteUser", json!({ "authKey": main, "password": "secret1" }));
        assert_eq!(refused(&accounts, "getUser", json!({ "authKey": rui })), NO_SESSION);
    }

    #[test]
    fn the_first_account_is_the_default_until_it_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::new(dir.path());
        assert_eq!(call(&accounts, "getState", json!({}))["hasAccounts"], false);
        let mut keys = Vec::new();
        for email in ["a@example.test", "b@example.test"] {
            let made = call(&accounts, "register", json!({ "email": email, "password": "secret1" }));
            keys.push(made["authKey"].as_str().unwrap().to_owned());
            std::thread::sleep(Duration::from_millis(5));
        }
        let is_default = |key: &str| call(&accounts, "getUser", json!({ "authKey": key }))["isDefault"] == true;
        assert_eq!(call(&accounts, "getState", json!({}))["hasAccounts"], true);
        assert!(is_default(&keys[0]) && !is_default(&keys[1]));
        // Both can have profiles.
        for key in &keys {
            call(&accounts, "premiumPrefs/createProfile", json!({ "authKey": key, "name": "Child" }));
            let user = call(&accounts, "getUser", json!({ "authKey": key }));
            assert_eq!(user["premiumPrefs"]["userProfiles"].as_object().unwrap().len(), 2);
        }
        call(&accounts, "deleteUser", json!({ "authKey": keys[0], "password": "secret1" }));
        assert!(is_default(&keys[1]));
    }

    #[test]
    fn one_account_cannot_reach_another() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::new(dir.path());
        let ana = sign_up(&accounts, "ana@example.com");
        let eva = sign_up(&accounts, "eva@example.com");
        let id = call(&accounts, "getUser", json!({ "authKey": eva }))["_id"].clone();
        for method in ["premiumPrefs/authenticateProfile", "premiumPrefs/setProfileAddons", "premiumPrefs/updateProfile", "premiumPrefs/deleteProfile"] {
            assert_eq!(refused(&accounts, method, json!({ "authKey": ana, "profileId": id, "pin": "", "addons": [] })), NO_USER);
        }
    }

    #[test]
    fn the_last_source_goes_with_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::new(dir.path());
        let ana = sign_up(&accounts, "ana@example.com");
        let eva = sign_up(&accounts, "eva@example.com");
        let save = |link: &str| json!({ "authKey": ana, "videoId": "tt1:1:2", "source": { "link": link } });
        call(&accounts, "saveLastSource", save("phone"));
        call(&accounts, "saveLastSource", save("tv"));
        let last = |accounts: &Accounts, key: &str, video: &str| {
            call(accounts, "getLastSource", json!({ "authKey": key, "videoId": video }))["source"].clone()
        };
        assert_eq!(last(&Accounts::new(dir.path()), &ana, "tt1:1:2"), json!({ "link": "tv" }));
        assert_eq!(last(&accounts, &ana, "tt1:1:3"), Value::Null);
        assert_eq!(last(&accounts, &eva, "tt1:1:2"), Value::Null);
        refused(&accounts, "saveLastSource", save(&"x".repeat(MAX_SOURCE)));
    }

    #[test]
    fn the_library_keeps_the_newest_of_each_item() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::new(dir.path());
        let key = sign_up(&accounts, "ana@example.com");
        let ask = |more: Value| {
            let mut body = json!({ "authKey": key, "collection": LIBRARY });
            body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            body
        };
        call(&accounts, "datastorePut", ask(json!({ "changes": [item("tt1", 5), item("tt2", 5)] })));
        call(&accounts, "datastorePut", ask(json!({ "changes": [item("tt1", 3), item("tt2", 9)] })));
        let all = call(&accounts, "datastoreGet", ask(json!({ "all": true, "ids": [] })));
        assert_eq!(all, json!([item("tt1", 5), item("tt2", 9)]));
        assert_eq!(call(&accounts, "datastoreMeta", ask(json!({})))[0], json!(["tt1", 1767571200000i64]));

        // A file from elsewhere adds what is missing and undoes nothing.
        let file = json!({ "any": { "name": [item("tt1", 1), item("tt3", 2)] }, "more": [addon("z")] });
        let counts = call(&accounts, "importData", json!({ "authKey": key, "data": file }));
        assert_eq!(counts, json!({ "libraryItems": 1, "addons": 1 }));
        assert_eq!(refused(&accounts, "importData", json!({ "authKey": key, "data": { "x": 1 } })), REFUSED);
    }

    #[test]
    fn a_forgotten_password_is_changed_with_the_code_in_the_server() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::new(dir.path());
        let old = sign_up(&accounts, "ana@example.com");
        call(&accounts, "requestPasswordReset", json!({ "email": "ana@example.com" }));
        let file = std::fs::read_to_string(dir.path().join(RESET_FILE)).unwrap();
        let code = file.trim().rsplit(' ').next().unwrap();
        let with = |code: &str| json!({ "email": "ana@example.com", "code": code, "newPassword": "another1" });
        assert_eq!(refused(&accounts, "resetPassword", with("0000000000")), REFUSED);
        call(&accounts, "resetPassword", with(code));
        assert_eq!(refused(&accounts, "resetPassword", with(code)), REFUSED);
        assert_eq!(refused(&accounts, "getUser", json!({ "authKey": old })), NO_SESSION);
        call(&accounts, "login", json!({ "email": "ana@example.com", "password": "another1" }));
    }
}
