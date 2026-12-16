//! SSH profile persistence. Secrets are not representable in the profile schema.

use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    env, fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, symlink},
    path::{Path, PathBuf},
    sync::Mutex,
};
use zeroize::Zeroizing;

static PROFILE_WRITES: Mutex<()> = Mutex::new(());
// Keep these old identifiers so upgrades can find existing profiles and secrets.
const LEGACY_CONFIG_DIR: &str = "tg-netutil";
const LEGACY_KEYRING_SERVICE: &str = "tg-netutil SSH";
const CONFIG_DIR: &str = "tg-network-toolkit";
const KEYRING_SERVICE: &str = "tg-network-toolkit SSH";
const MIGRATION_NOTE: &str = "README-MIGRATED.txt";

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    Password,
    Key,
    Agent,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth_method: AuthMethod,
    pub key_path: Option<String>,
}

impl Endpoint {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.port == 0
            || self.host.is_empty()
            || self.host.len() > 253
            || !(self.host.parse::<std::net::IpAddr>().is_ok()
                || self
                    .host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)))
        {
            return Err(
                "Enter a host name or unbracketed IP address and a port from 1 to 65535.".into(),
            );
        }
        if self.user.trim().is_empty() || self.user.chars().any(char::is_control) {
            return Err("Enter a valid SSH user name.".into());
        }
        if self.auth_method == AuthMethod::Key
            && self.key_path.as_deref().is_none_or(|p| p.trim().is_empty())
        {
            return Err("Enter an OpenSSH private-key file path.".into());
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    #[serde(flatten)]
    pub endpoint: Endpoint,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remember: bool,
}

impl Profile {
    fn validate(&self) -> Result<(), String> {
        if self.name.trim() != self.name
            || self.name.is_empty()
            || self.name.len() > 120
            || self.name.chars().any(char::is_control)
        {
            return Err("Enter a profile name of 1 to 120 bytes, without surrounding space or control characters.".into());
        }
        if self.remember && self.endpoint.auth_method == AuthMethod::Agent {
            return Err("Agent authentication does not use a saved secret.".into());
        }
        self.endpoint.validate()
    }

    fn keyring_account(&self) -> Result<String, String> {
        let identity =
            serde_json::to_vec(&(&self.name, &self.endpoint)).map_err(|e| e.to_string())?;
        use base64::Engine;
        Ok(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(
                &aws_lc_rs::digest::SHA256,
                &identity,
            )),
        )
    }

    fn keyring(&self) -> Result<keyring::Entry, String> {
        keyring::Entry::new(KEYRING_SERVICE, &self.keyring_account()?).map_err(keyring_error)
    }
}

fn keyring_error(error: keyring::Error) -> String {
    format!("Could not access the desktop Secret Service: {error}")
}

pub(crate) fn home() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| "HOME is not an absolute directory.".into())
}

fn config_root() -> Result<PathBuf, String> {
    match env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        Some(path) => Ok(path),
        None => Ok(home()?.join(".config")),
    }
}

fn prepare_config_root() -> Result<PathBuf, String> {
    let root = config_root()?;
    migrate_config_at(&root)
        .map_err(|error| format!("Cannot migrate app configuration: {error}"))?;
    Ok(root)
}

/// Copy legacy configuration before the desktop starts reading or writing profiles.
pub fn migrate_config() -> Result<(), String> {
    prepare_config_root().map(|_| ())
}

fn profile_path() -> Result<PathBuf, String> {
    // Retry failed startup copies rather than creating a new directory that would mask them.
    Ok(prepare_config_root()?
        .join(CONFIG_DIR)
        .join("sessions.json"))
}

fn parse_profiles(json: &str) -> Result<Vec<Profile>, String> {
    let profiles: Vec<Profile> =
        serde_json::from_str(json).map_err(|e| format!("Cannot parse SSH profiles: {e}"))?;
    let mut seen = HashSet::new();
    for profile in &profiles {
        profile.validate()?;
        if !seen.insert(&profile.name) {
            return Err(format!("Duplicate SSH profile name: {}", profile.name));
        }
    }
    Ok(profiles)
}

fn read_profiles(path: &Path) -> Result<Vec<Profile>, String> {
    match fs::read_to_string(path) {
        Ok(json) => parse_profiles(&json),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(format!("Cannot read SSH profiles: {error}")),
    }
}

fn write_profiles(path: &Path, profiles: &[Profile]) -> Result<(), String> {
    let root = path.parent().ok_or("Invalid SSH profile directory.")?;
    let save = || -> io::Result<()> {
        fs::create_dir_all(root)?;
        let mut file = tempfile::NamedTempFile::new_in(root)?;
        serde_json::to_writer_pretty(&mut file, profiles)?;
        file.write_all(b"\n")?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        Ok(())
    };
    save().map_err(|error| format!("Cannot write SSH profiles: {error}"))
}

pub fn list() -> Result<Vec<Profile>, String> {
    read_profiles(&profile_path()?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveRequest {
    pub profile: Profile,
    pub secret: Option<Zeroizing<String>>,
}

pub fn save(request: SaveRequest) -> Result<Vec<Profile>, String> {
    let SaveRequest { profile, secret } = request;
    profile.validate()?;
    let _guard = PROFILE_WRITES
        .lock()
        .map_err(|_| "SSH profile lock failed.")?;
    let path = profile_path()?;
    let mut profiles = read_profiles(&path)?;
    let old = profiles.iter().position(|p| p.name == profile.name);
    let previous = old.map(|index| &profiles[index]);
    let same = previous.is_some_and(|p| p.remember && p.endpoint == profile.endpoint);
    let secret = secret.as_deref().filter(|secret| !secret.is_empty());
    if profile.remember && secret.is_none() && !same {
        return Err("Enter the password or passphrase to remember.".into());
    }
    if let Some(previous) = previous.filter(|profile| profile.remember)
        && !(same && profile.remember)
    {
        forget(previous)?;
    }
    if profile.remember
        && let Some(secret) = secret
    {
        profile
            .keyring()?
            .set_password(secret)
            .map_err(keyring_error)?;
    }
    if let Some(index) = old {
        profiles[index] = profile;
    } else {
        profiles.push(profile);
    }
    profiles.sort_by(|a, b| a.name.cmp(&b.name));
    write_profiles(&path, &profiles)?;
    Ok(profiles)
}

fn forget(profile: &Profile) -> Result<(), String> {
    match profile.keyring()?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(keyring_error(error)),
    }
}

pub fn remove(name: &str) -> Result<Vec<Profile>, String> {
    let _guard = PROFILE_WRITES
        .lock()
        .map_err(|_| "SSH profile lock failed.")?;
    let path = profile_path()?;
    let mut profiles = read_profiles(&path)?;
    if let Some(index) = profiles.iter().position(|p| p.name == name) {
        if profiles[index].remember {
            forget(&profiles[index])?;
        }
        profiles.remove(index);
        write_profiles(&path, &profiles)?;
    }
    Ok(profiles)
}

pub(crate) fn saved_secret(name: &str, endpoint: &Endpoint) -> Result<Zeroizing<String>, String> {
    // A promotion must not race with saving or forgetting the same profile in this process.
    let _guard = PROFILE_WRITES
        .lock()
        .map_err(|_| "SSH profile lock failed.")?;
    let profile = list()?
        .into_iter()
        .find(|p| p.name == name && p.remember && &p.endpoint == endpoint)
        .ok_or("No remembered credential for these SSH connection settings.")?;
    let account = profile.keyring_account()?;
    load_secret(
        || keyring::Entry::new(KEYRING_SERVICE, &account)?.get_password(),
        || keyring::Entry::new(LEGACY_KEYRING_SERVICE, &account)?.get_password(),
        |password| keyring::Entry::new(KEYRING_SERVICE, &account)?.set_password(password),
    )
}

fn copy_config_contents(source: &Path, destination: &Path) -> io::Result<()> {
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source = entry.path();
        let target = destination.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            fs::create_dir(&target)?;
            copy_config_contents(&source, &target)?;
        } else if kind.is_file() {
            fs::copy(source, target)?;
        } else if kind.is_symlink() {
            // Preserve links as links, without traversing linked files or directories.
            symlink(fs::read_link(source)?, target)?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("Cannot copy special file {}", source.display()),
            ));
        }
    }
    Ok(())
}

fn migrate_config_at(root: &Path) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};

    let current = root.join(CONFIG_DIR);
    match fs::symlink_metadata(&current) {
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let legacy = root.join(LEGACY_CONFIG_DIR);
    match fs::metadata(&legacy) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err(io::Error::from(io::ErrorKind::NotADirectory)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }

    // Stage the complete copy beside the destination; never publish a partial tree
    // or replace an existing config, even if another instance starts concurrently.
    let staging = tempfile::Builder::new()
        .prefix(".tgnt-migration-")
        .tempdir_in(root)?;
    let copy = staging.path().join(CONFIG_DIR);
    fs::DirBuilder::new().mode(0o700).create(&copy)?;
    copy_config_contents(&legacy, &copy)?;
    match renameat_with(CWD, &copy, CWD, &current, RenameFlags::NOREPLACE) {
        Ok(()) => {}
        Err(rustix::io::Errno::EXIST) => return Ok(()),
        Err(error) => return Err(error.into()),
    }

    let note = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(legacy.join(MIGRATION_NOTE));
    match note {
        Ok(mut file) => writeln!(
            file,
            "TG Network Toolkit copied this configuration to the sibling directory {CONFIG_DIR}. This original was kept as a backup and will not receive updates from the renamed app."
        ),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

fn load_secret(
    load_current: impl Fn() -> keyring::Result<String>,
    load_legacy: impl FnOnce() -> keyring::Result<String>,
    save_current: impl FnOnce(&str) -> keyring::Result<()>,
) -> Result<Zeroizing<String>, String> {
    let error = match load_current() {
        Ok(password) => return Ok(Zeroizing::new(password)),
        Err(error) => error,
    };
    let password = match load_legacy() {
        Ok(password) => Zeroizing::new(password),
        Err(legacy_error) if matches!(error, keyring::Error::NoEntry) => {
            return Err(keyring_error(legacy_error));
        }
        Err(_) => return Err(keyring_error(error)),
    };

    // An inaccessible keyring entry is not necessarily absent. Recheck before
    // writing so a transient read error cannot clobber a newer password.
    if !matches!(error, keyring::Error::NoEntry) {
        match load_current() {
            Ok(current) => return Ok(Zeroizing::new(current)),
            Err(keyring::Error::NoEntry) => {}
            Err(_) => return Ok(password),
        }
    }
    if let Err(error) = save_current(&password) {
        // Let the connection use the old secret and retry the copy next time.
        eprintln!(
            "Could not copy the remembered SSH credential: {}",
            keyring_error(error)
        );
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_entry(service: &str) -> keyring::Entry {
        let credential = keyring::mock::default_credential_builder()
            .build(None, service, "test")
            .unwrap();
        keyring::Entry::new_with_credential(credential)
    }

    #[test]
    fn copies_legacy_secret_without_deleting_it() {
        let current = mock_entry("current");
        let legacy = mock_entry("legacy");
        legacy.set_password("legacy secret").unwrap();
        let result = load_secret(
            || current.get_password(),
            || legacy.get_password(),
            |password| current.set_password(password),
        );
        assert_eq!(result.unwrap().as_str(), "legacy secret");
        assert_eq!(current.get_password().unwrap(), "legacy secret");
        assert_eq!(legacy.get_password().unwrap(), "legacy secret");
    }

    #[test]
    fn prefers_the_current_secret_without_accessing_legacy() {
        let current = mock_entry("current");
        current.set_password("current secret").unwrap();
        let result = load_secret(
            || current.get_password(),
            || panic!("legacy must not be read"),
            |_| panic!("current secret must not be overwritten"),
        );
        assert_eq!(result.unwrap().as_str(), "current secret");
    }

    #[test]
    fn transient_read_error_does_not_replace_current_secret() {
        let current = mock_entry("current");
        current.set_password("current secret").unwrap();
        let credential = current
            .get_credential()
            .downcast_ref::<keyring::mock::MockCredential>()
            .unwrap();
        credential.set_error(keyring::Error::BadEncoding(Vec::new()));

        let result = load_secret(
            || current.get_password(),
            || Ok("legacy secret".into()),
            |_| panic!("current secret must not be overwritten"),
        );
        assert_eq!(result.unwrap().as_str(), "current secret");
    }

    #[test]
    fn can_use_the_legacy_secret_when_copy_fails() {
        let current = mock_entry("current");
        let legacy = mock_entry("legacy");
        legacy.set_password("legacy secret").unwrap();
        let result = load_secret(
            || current.get_password(),
            || legacy.get_password(),
            |_| Err(keyring::Error::NoEntry),
        );
        assert_eq!(result.unwrap().as_str(), "legacy secret");
        assert_eq!(legacy.get_password().unwrap(), "legacy secret");
    }

    #[test]
    fn migrates_config_as_a_copy_with_a_note_in_the_original() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join(LEGACY_CONFIG_DIR);
        let current = root.path().join(CONFIG_DIR);
        fs::create_dir_all(legacy.join("logs")).unwrap();
        fs::write(legacy.join("sessions.json"), "[]").unwrap();
        fs::write(legacy.join("logs/session.log"), b"some output").unwrap();

        migrate_config_at(root.path()).unwrap();

        for path in [legacy.as_path(), current.as_path()] {
            assert_eq!(fs::read(path.join("sessions.json")).unwrap(), b"[]");
            assert_eq!(
                fs::read(path.join("logs/session.log")).unwrap(),
                b"some output"
            );
        }
        assert!(
            fs::read_to_string(legacy.join(MIGRATION_NOTE))
                .unwrap()
                .contains("tg-network-toolkit")
        );
    }

    #[test]
    fn does_not_migrate_into_an_existing_config() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join(LEGACY_CONFIG_DIR);
        let current = root.path().join(CONFIG_DIR);
        fs::create_dir(&legacy).unwrap();
        fs::create_dir(&current).unwrap();
        fs::write(legacy.join("sessions.json"), b"old").unwrap();
        fs::write(current.join("sessions.json"), b"new").unwrap();

        migrate_config_at(root.path()).unwrap();

        assert_eq!(fs::read(current.join("sessions.json")).unwrap(), b"new");
        assert!(!legacy.join(MIGRATION_NOTE).exists());
    }

    #[test]
    fn failed_copy_leaves_original_and_does_not_publish_partial_config() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join(LEGACY_CONFIG_DIR);
        fs::create_dir(&legacy).unwrap();
        fs::write(legacy.join("sessions.json"), b"[]").unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(legacy.join("socket")).unwrap();

        assert!(migrate_config_at(root.path()).is_err());

        assert!(!root.path().join(CONFIG_DIR).exists());
        assert!(!legacy.join(MIGRATION_NOTE).exists());
        assert_eq!(fs::read(legacy.join("sessions.json")).unwrap(), b"[]");
    }

    #[test]
    fn profile_json_round_trips_without_secrets() {
        let input = r#"[{"name":"router","host":"router.example","port":22,"user":"admin","authMethod":"key","keyPath":"~/.ssh/router"}]"#;
        let profiles = parse_profiles(input).unwrap();
        assert_eq!(profiles[0].name, "router");
        let encoded = serde_json::to_string(&profiles).unwrap();
        assert_eq!(encoded, input);
        let remembered = input.replace("}]", r#", "remember":true}]"#);
        let remembered = parse_profiles(&remembered).unwrap();
        assert!(remembered[0].remember);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(CONFIG_DIR).join("sessions.json");
        write_profiles(&path, &remembered).unwrap();
        assert!(read_profiles(&path).unwrap()[0].remember);
    }

    #[test]
    fn rejects_unknown_fields_and_duplicate_names() {
        let profile = r#"{"name":"router","host":"router.example","port":22,"user":"admin","authMethod":"password","keyPath":null}"#;
        assert!(parse_profiles(&format!("[{profile},{profile}]")).is_err());
        assert!(
            parse_profiles(&format!(
                "[{}]",
                profile.replace("null", r#"null,"password":"test""#)
            ))
            .is_err()
        );
    }
}
