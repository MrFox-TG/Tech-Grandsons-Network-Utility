//! SSH profile persistence. Secrets are not representable in the profile schema.

use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use zeroize::Zeroizing;

static PROFILE_WRITES: Mutex<()> = Mutex::new(());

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

    fn keyring(&self) -> Result<keyring::Entry, String> {
        let identity =
            serde_json::to_vec(&(&self.name, &self.endpoint)).map_err(|e| e.to_string())?;
        use base64::Engine;
        let account = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &identity),
        );
        keyring::Entry::new("tg-netutil SSH", &account).map_err(keyring_error)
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

fn profile_path() -> Result<PathBuf, String> {
    let root = match env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        Some(path) => path,
        None => home()?.join(".config"),
    };
    Ok(root.join("tg-netutil/sessions.json"))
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
    let profile = list()?
        .into_iter()
        .find(|p| p.name == name && p.remember && &p.endpoint == endpoint)
        .ok_or("No remembered credential for these SSH connection settings.")?;
    profile
        .keyring()?
        .get_password()
        .map(Zeroizing::new)
        .map_err(keyring_error)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let path = temp.path().join("tg-netutil/sessions.json");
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
