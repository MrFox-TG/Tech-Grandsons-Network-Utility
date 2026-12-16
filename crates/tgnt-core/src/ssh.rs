//! Interactive SSH, including OpenSSH known_hosts verification.

use base64::{Engine, engine::general_purpose::STANDARD};
use russh::{
    Channel, ChannelMsg, Disconnect, client,
    keys::{
        Algorithm, HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
        agent::{AgentIdentity, client::AgentClient},
        load_secret_key,
    },
};
use serde::Deserialize;
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

use crate::{
    ssh_profiles::{self, AuthMethod, Endpoint},
    terminal::{Control, Decision, Event, Output, SessionIo, finish_log, log_bytes, open_log},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenRequest {
    pub endpoint: Endpoint,
    pub secret: Option<Zeroizing<String>>,
    pub saved_profile: Option<String>,
    pub log_path: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum Trust {
    Known,
    Unknown,
}

fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

fn check_hosts(text: &str, name: &str, key: &PublicKey) -> Result<Trust, String> {
    let mut listed = false;
    let mut matched = false;
    for (index, line) in text.lines().enumerate() {
        let mut fields = line.split_ascii_whitespace();
        let Some(first) = fields.next().filter(|s| !s.starts_with('#')) else {
            continue;
        };
        let (marker, patterns) = if first.starts_with('@') {
            (Some(first), fields.next().unwrap_or_default())
        } else {
            (None, first)
        };
        if !matches_host(patterns, name) {
            continue;
        }
        let entry = || -> Option<PublicKey> {
            let alg = fields.next()?;
            let body = fields.next()?;
            format!("{alg} {body}").parse().ok()
        };
        let mut entry = entry;
        match marker {
            // Raw host keys only; a CA-only match must not be treated as an unknown host.
            Some("@cert-authority") => {
                listed = true;
            }
            Some("@revoked") => {
                let recorded = entry().ok_or_else(|| {
                    format!(
                        "Cannot read revoked host key on known_hosts line {}.",
                        index + 1
                    )
                })?;
                if recorded.key_data() == key.key_data() {
                    return Err(format!(
                        "SSH HOST KEY REVOKED for {name}. Connection blocked. Presented {}.",
                        fingerprint(key)
                    ));
                }
            }
            Some(_) => {
                return Err(format!(
                    "Unsupported known_hosts marker on line {}. Connection blocked.",
                    index + 1
                ));
            }
            None => {
                listed = true;
                if entry().is_some_and(|recorded| recorded.key_data() == key.key_data()) {
                    matched = true;
                }
            }
        }
    }
    if matched {
        Ok(Trust::Known)
    } else if listed {
        Err(format!(
            "SSH HOST KEY CHANGED or is not pinned for {name}. Connection blocked. Presented {}. Verify the server and review ~/.ssh/known_hosts before reconnecting.",
            fingerprint(key)
        ))
    } else {
        Ok(Trust::Unknown)
    }
}

fn matches_host(patterns: &str, name: &str) -> bool {
    let mut positive = false;
    for pattern in patterns.split(',') {
        let (negated, pattern) = match pattern.strip_prefix('!') {
            Some(p) => (true, p),
            None => (false, pattern),
        };
        let matched = if let Some(hash) = pattern.strip_prefix("|1|") {
            hash.split_once('|').is_some_and(|(salt, hash)| {
                let (Ok(salt), Ok(hash)) = (STANDARD.decode(salt), STANDARD.decode(hash)) else {
                    return false;
                };
                let key = aws_lc_rs::hmac::Key::new(
                    aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
                    &salt,
                );
                aws_lc_rs::hmac::verify(&key, name.as_bytes(), &hash).is_ok()
            })
        } else {
            glob_match(pattern.as_bytes(), name.as_bytes())
        };
        if matched && negated {
            return false;
        }
        positive |= matched;
    }
    positive
}

fn glob_match(mut pattern: &[u8], mut name: &[u8]) -> bool {
    let mut retry = None;
    while let Some((&next, rest)) = name.split_first() {
        match pattern.split_first() {
            Some((b'*', rest)) => {
                retry = Some((rest, name));
                pattern = rest;
            }
            Some((&p, tail)) if p == b'?' || p.eq_ignore_ascii_case(&next) => {
                pattern = tail;
                name = rest;
            }
            _ => match retry {
                Some((tail, [_, rest @ ..])) => {
                    retry = Some((tail, rest));
                    pattern = tail;
                    name = rest;
                }
                _ => return false,
            },
        }
    }
    pattern.iter().all(|&p| p == b'*')
}

fn known_hosts_text(path: &Path) -> Result<String, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(format!("Cannot read ~/.ssh/known_hosts: {error}")),
    }
}

fn verify_file(path: &Path, name: &str, key: &PublicKey) -> Result<Trust, String> {
    check_hosts(&known_hosts_text(path)?, name, key)
}

// Prefer locally pinned algorithms without trusting the negotiated key or
// enabling algorithms outside russh's defaults.
fn preferred_host_keys(defaults: &[Algorithm], text: &str, name: &str) -> Vec<Algorithm> {
    let pinned: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split_ascii_whitespace();
            let hosts = words.next()?;
            if hosts.starts_with(['#', '@']) || !matches_host(hosts, name) {
                return None;
            }
            Algorithm::new(words.next()?).ok()
        })
        .collect();
    let mut preferred = defaults.to_vec();
    preferred.sort_by_key(|algo| {
        !pinned.iter().any(|p| {
            p == algo || matches!((p, algo), (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }))
        })
    });
    preferred
}

fn save_host(path: &Path, name: &str, key: &PublicKey) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    if let Some(parent) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(save_error)?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .map_err(save_error)?;
    file.lock().map_err(save_error)?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(save_error)?;
    if check_hosts(&text, name, key)? == Trust::Unknown {
        let prefix = if text.is_empty() || text.ends_with('\n') {
            ""
        } else {
            "\n"
        };
        let key = key.to_openssh().map_err(save_error)?;
        file.write_all(format!("{prefix}{name} {key}\n").as_bytes())
            .map_err(save_error)?;
        file.sync_data().map_err(save_error)?;
    }
    Ok(())
}

fn save_error(error: impl std::fmt::Display) -> String {
    format!("Cannot save SSH host key to ~/.ssh/known_hosts: {error}")
}

#[derive(Debug)]
struct ClientError(String);
impl From<russh::Error> for ClientError {
    fn from(error: russh::Error) -> Self {
        Self(error.to_string())
    }
}
impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ClientError {}

struct HostVerifier {
    target: String,
    path: PathBuf,
    output: Output,
    accepted: Option<PublicKey>,
}

impl client::Handler for HostVerifier {
    type Error = ClientError;

    async fn check_server_key(
        &mut self,
        server: &PublicKeyOrCertificate,
    ) -> Result<bool, ClientError> {
        if server.certificate().is_some() {
            return Err(ClientError(
                "SSH host certificates are not supported. Connection blocked.".into(),
            ));
        }
        let key = server.public_key();
        if let Some(first) = &self.accepted {
            if first.key_data() != key.key_data() {
                return Err(ClientError(
                    "SSH HOST KEY CHANGED during the session. Connection blocked.".into(),
                ));
            }
            return Ok(true);
        }
        let (target, path, offered) = (self.target.clone(), self.path.clone(), key.clone());
        let trust = blocking(move || verify_file(&path, &target, &offered))
            .await
            .map_err(ClientError)?;
        if trust == Trust::Unknown {
            let decision = self
                .output
                .trust(
                    self.target.clone(),
                    fingerprint(&key),
                    key.algorithm().to_string(),
                )
                .await
                .map_err(ClientError)?;
            let (target, path, offered) = (self.target.clone(), self.path.clone(), key.clone());
            match decision {
                Decision::Reject => return Err(ClientError("SSH host key was rejected.".into())),
                Decision::Once => {
                    blocking(move || verify_file(&path, &target, &offered))
                        .await
                        .map_err(ClientError)?;
                }
                Decision::Save => {
                    blocking(move || save_host(&path, &target, &offered))
                        .await
                        .map_err(ClientError)?;
                }
            }
        }
        self.accepted = Some(key);
        Ok(true)
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| format!("SSH worker failed: {error}"))?
}

async fn establish(
    request: OpenRequest,
    path: PathBuf,
    output: &Output,
) -> Result<client::Handle<HostVerifier>, String> {
    let endpoint = request.endpoint;
    endpoint.validate()?;
    let host = endpoint.host.to_ascii_lowercase();
    let target = if endpoint.port == 22 {
        host.clone()
    } else {
        format!("[{host}]:{}", endpoint.port)
    };
    let hosts_path = path.clone();
    let known_hosts = blocking(move || known_hosts_text(&hosts_path)).await?;
    let mut config = client::Config {
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 2,
        nodelay: true,
        ..Default::default()
    };
    config.preferred.key = preferred_host_keys(&config.preferred.key, &known_hosts, &target).into();
    let mut client = client::connect(
        Arc::new(config),
        (host.as_str(), endpoint.port),
        HostVerifier {
            target,
            path,
            output: output.clone(),
            accepted: None,
        },
    )
    .await
    .map_err(|error| format!("SSH connection failed: {error}"))?;

    let secret = if let Some(name) = request.saved_profile {
        let endpoint = endpoint.clone();
        Some(blocking(move || ssh_profiles::saved_secret(&name, &endpoint)).await?)
    } else {
        request.secret
    };
    let result = match endpoint.auth_method {
        AuthMethod::Password => {
            let password = secret.ok_or("Enter an SSH password or use a remembered credential.")?;
            client
                .authenticate_password(endpoint.user, password.as_str())
                .await
                .map_err(auth_error)?
                .success()
        }
        AuthMethod::Key => {
            let path = endpoint.key_path.ok_or("Enter a private-key path.")?;
            let path = if let Some(relative) = path.strip_prefix("~/") {
                ssh_profiles::home()?.join(relative)
            } else {
                PathBuf::from(path)
            };
            let key = blocking(move || {
                load_secret_key(&path, secret.as_ref().map(|s| s.as_str()))
                    .map_err(|error| format!("Cannot load private key {}: {error}", path.display()))
            })
            .await?;
            let hash = client
                .best_supported_rsa_hash()
                .await
                .map_err(auth_error)?
                .flatten();
            client
                .authenticate_publickey(
                    endpoint.user,
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                )
                .await
                .map_err(auth_error)?
                .success()
        }
        AuthMethod::Agent => {
            let mut agent = AgentClient::connect_env()
                .await
                .map_err(|error| format!("Cannot connect to SSH agent (SSH_AUTH_SOCK): {error}"))?;
            let hash = client
                .best_supported_rsa_hash()
                .await
                .map_err(auth_error)?
                .flatten();
            let mut accepted = false;
            let mut signer_error = None;
            for identity in agent.request_identities().await.map_err(auth_error)? {
                let attempt = match identity {
                    AgentIdentity::PublicKey { key, .. } => {
                        client
                            .authenticate_publickey_with(&endpoint.user, key, hash, &mut agent)
                            .await
                    }
                    AgentIdentity::Certificate { certificate, .. } => {
                        client
                            .authenticate_certificate_with(
                                &endpoint.user,
                                certificate,
                                hash,
                                &mut agent,
                            )
                            .await
                    }
                };
                match attempt {
                    Ok(result) if result.success() => {
                        accepted = true;
                        break;
                    }
                    Ok(_) => {}
                    Err(error) => signer_error = Some(error),
                }
            }
            if !accepted && let Some(error) = signer_error {
                return Err(auth_error(error));
            }
            accepted
        }
    };
    if !result {
        return Err("SSH authentication rejected by the server.".into());
    }
    Ok(client)
}

fn auth_error(error: impl std::fmt::Display) -> String {
    format!("SSH authentication failed: {error}")
}

async fn expect_success(channel: &mut Channel<client::Msg>, name: &str) -> Result<(), String> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            None | Some(ChannelMsg::Failure | ChannelMsg::Close | ChannelMsg::Eof) => {
                return Err(format!("SSH server did not accept the {name} request."));
            }
            _ => {}
        }
    }
}

pub async fn run(request: OpenRequest, io: SessionIo) -> Result<(), String> {
    run_with_hosts(request, ssh_profiles::home()?.join(".ssh/known_hosts"), io).await
}

async fn run_with_hosts(
    mut request: OpenRequest,
    path: PathBuf,
    mut io: SessionIo,
) -> Result<(), String> {
    let log_path = request.log_path.take();
    let client = tokio::select! {
        biased;
        _ = &mut io.cancel => return Ok(()),
        result = tokio::time::timeout(Duration::from_secs(90), establish(request, path, &io.output)) => result.map_err(|_| "SSH connection or authentication timed out.")??,
    };
    let mut log = None;
    let result = tokio::select! {
        biased;
        _ = &mut io.cancel => Ok(()),
        result = async {
            let mut channel = tokio::time::timeout(Duration::from_secs(15), async {
                let mut channel = client.channel_open_session().await.map_err(|e| format!("Cannot open SSH session channel: {e}"))?;
                let size = *io.size.borrow_and_update();
                channel.request_pty(true, "xterm-256color", size.cols.into(), size.rows.into(), size.pixel_width.into(), size.pixel_height.into(), &[])
                    .await.map_err(|e| format!("Cannot request SSH PTY: {e}"))?;
                expect_success(&mut channel, "PTY").await?;
                channel.request_shell(true).await.map_err(|e| format!("Cannot request SSH shell: {e}"))?;
                expect_success(&mut channel, "shell").await?;
                Ok::<_, String>(channel)
            }).await.map_err(|_| "SSH shell setup timed out.")??;
            log = open_log(log_path.as_deref()).await?;
            io.output.emit(Event::Ready)?;
            loop {
                tokio::select! {
                    msg = channel.wait() => match msg {
                        Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                            log_bytes(&mut log, &data).await?;
                            io.output.emit(Event::Output { bytes: data.to_vec() })?;
                        }
                        // EOF closes only the output direction. The exit status or channel close can follow it.
                        Some(ChannelMsg::Close | ChannelMsg::ExitStatus { exit_status: 0 }) => return Ok(()),
                        Some(ChannelMsg::ExitStatus { exit_status }) => return Err(format!("SSH shell exited with status {exit_status}.")),
                        Some(ChannelMsg::ExitSignal { signal_name, .. }) => return Err(format!("SSH shell exited on signal {signal_name:?}.")),
                        None => return Err("SSH connection lost or closed by the server.".into()),
                        _ => {},
                    },
                    ctl = io.control.recv() => match ctl {
                        Some(Control::Write { bytes }) => {
                            tokio::time::timeout(Duration::from_secs(10), channel.data_bytes(bytes)).await
                                .map_err(|_| "SSH write timed out.")?.map_err(|e| format!("SSH write failed: {e}"))?;
                        }
                        None => return Ok(()),
                        _ => {},
                    },
                    changed = io.size.changed() => {
                        if changed.is_err() { return Ok(()); }
                        let size = *io.size.borrow_and_update();
                        channel.window_change(size.cols.into(), size.rows.into(), size.pixel_width.into(), size.pixel_height.into()).await
                            .map_err(|e| format!("SSH resize failed: {e}"))?;
                    }
                }
            }
        } => result,
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        client.disconnect(Disconnect::ByApplication, "Terminal closed", "en"),
    )
    .await;
    result.and(finish_log(&mut log).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    const PUBLIC_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
    const OTHER_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF";

    #[test]
    fn known_hosts_matches_patterns_and_ports() {
        let key = PUBLIC_KEY.parse().unwrap();
        let entries = format!(
            "  # comment\n[host.example]:2222\t{PUBLIC_KEY}\n*.example,!deny.example {PUBLIC_KEY}\n"
        );
        assert_eq!(
            check_hosts(&entries, "[host.example]:2222", &key).unwrap(),
            Trust::Known
        );
        assert_eq!(
            check_hosts(&entries, "host.example", &key).unwrap(),
            Trust::Known
        );
        assert_eq!(
            check_hosts(&entries, "deny.example", &key).unwrap(),
            Trust::Unknown
        );
        assert_eq!(
            check_hosts(&entries, "[host.example]:2223", &key).unwrap(),
            Trust::Unknown
        );
    }

    #[test]
    fn changed_and_revoked_keys_are_refused() {
        let key = PUBLIC_KEY.parse().unwrap();
        assert!(
            check_hosts(&format!("host {OTHER_KEY}"), "host", &key)
                .unwrap_err()
                .contains("CHANGED")
        );
        assert!(
            check_hosts(
                &format!("host {PUBLIC_KEY}\n@revoked host {PUBLIC_KEY}"),
                "host",
                &key
            )
            .unwrap_err()
            .contains("REVOKED")
        );
    }

    #[test]
    fn recognizes_openssh_hashed_host() {
        let key = OTHER_KEY.parse().unwrap();
        let entries =
            format!("|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= {OTHER_KEY}");
        assert_eq!(
            check_hosts(&entries, "example.com", &key).unwrap(),
            Trust::Known
        );
    }

    #[tokio::test]
    #[ignore = "requires a loopback SSH listener"]
    async fn interactive_shell_pins_key_and_resizes_then_blocks_changed_key() {
        use crate::terminal::{Sessions, Size};
        use russh::{
            ChannelId, Pty,
            keys::{Algorithm, PrivateKey},
            server,
        };
        use tokio::{net::TcpListener, sync::mpsc};

        struct Shell {
            resize: mpsc::UnboundedSender<(u32, u32)>,
            pass: String,
            remote_exit: bool,
        }
        impl server::Handler for Shell {
            type Error = russh::Error;

            async fn auth_password(
                &mut self,
                user: &str,
                secret: &str,
            ) -> Result<server::Auth, Self::Error> {
                assert_eq!(user, "test-user");
                assert_eq!(secret, self.pass);
                Ok(server::Auth::Accept)
            }

            async fn channel_open_session(
                &mut self,
                _: Channel<server::Msg>,
                reply: server::ChannelOpenHandle,
                _: &mut server::Session,
            ) -> Result<(), Self::Error> {
                reply.accept().await;
                Ok(())
            }

            async fn pty_request(
                &mut self,
                id: ChannelId,
                term: &str,
                _: u32,
                _: u32,
                _: u32,
                _: u32,
                _: &[(Pty, u32)],
                session: &mut server::Session,
            ) -> Result<(), Self::Error> {
                assert_eq!(term, "xterm-256color");
                session.channel_success(id)
            }

            async fn shell_request(
                &mut self,
                id: ChannelId,
                session: &mut server::Session,
            ) -> Result<(), Self::Error> {
                session.channel_success(id)
            }

            async fn data(
                &mut self,
                id: ChannelId,
                bytes: &[u8],
                session: &mut server::Session,
            ) -> Result<(), Self::Error> {
                if self.remote_exit {
                    session.data(id, bytes.to_vec())?;
                    session.eof(id)?;
                    session.exit_status_request(id, 7)?;
                    session.close(id)
                } else {
                    session.data(id, bytes.to_vec())
                }
            }

            async fn window_change_request(
                &mut self,
                _: ChannelId,
                cols: u32,
                rows: u32,
                _: u32,
                _: u32,
                _: &mut server::Session,
            ) -> Result<(), Self::Error> {
                self.resize.send((cols, rows)).unwrap();
                Ok(())
            }
        }

        tokio::time::timeout(Duration::from_secs(10), async {
            let temp = tempfile::tempdir().unwrap();
            let hosts = temp.path().join("known_hosts");
            let log_path = temp.path().join("session.log");
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (resize, mut resized) = mpsc::unbounded_channel();
            let pass = format!("loopback-{port}");
            let fixture_secret = pass.clone();
            let server = tokio::spawn(async move {
                let initial_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
                for index in 0..3 {
                    let (socket, _) = listener.accept().await.unwrap();
                    let key = if index == 2 { PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap() } else { initial_key.clone() };
                    let config = Arc::new(server::Config { keys: vec![key], ..Default::default() });
                    let session = server::run_stream(config, socket, Shell { resize: resize.clone(), pass: fixture_secret.clone(), remote_exit: index == 1 }).await.unwrap();
                    let result = session.await;
                    if index == 0 { result.unwrap(); }
                }
            });
            let sessions = Sessions::default();
            let make_request = |log_path| OpenRequest { endpoint: Endpoint { host: "127.0.0.1".into(), port, user: "test-user".into(), auth_method: AuthMethod::Password, key_path: None }, secret: Some(Zeroizing::new(pass.clone())), saved_profile: None, log_path };
            let (tx, mut events) = mpsc::unbounded_channel();
            let first_hosts = hosts.clone();
            let first = make_request(Some(log_path.clone()));
            sessions.start("first".into(), move |e| tx.send(e).is_ok(), move |io| run_with_hosts(first, first_hosts, io)).unwrap();
            let Some(Event::HostKey { fingerprint, .. }) = events.recv().await else { panic!("missing host key prompt"); };
            assert!(sessions.decide("first", "different fingerprint", Decision::Save).is_err());
            sessions.decide("first", &fingerprint, Decision::Save).unwrap();
            assert!(matches!(events.recv().await, Some(Event::Ready)));
            assert!(fs::read_to_string(&hosts).unwrap().starts_with(&format!("[127.0.0.1]:{port} ssh-ed25519 ")));
            sessions.resize("first", Size { cols: 140, rows: 40, ..Size::default() }).unwrap();
            assert_eq!(resized.recv().await, Some((140, 40)));
            let test_bytes = b"hello \x1b[0m".to_vec();
            sessions.control("first", Control::Write { bytes: test_bytes.clone() }).unwrap();
            assert!(matches!(events.recv().await, Some(Event::Output { bytes }) if bytes == test_bytes));
            sessions.close("first");
            assert!(matches!(events.recv().await, Some(Event::Closed { error: None })));
            assert_eq!(fs::read(&log_path).unwrap(), test_bytes);

            let (tx, mut events) = mpsc::unbounded_channel();
            let remote = make_request(None);
            let remote_hosts = hosts.clone();
            sessions.start("remote".into(), move |e| tx.send(e).is_ok(), move |io| run_with_hosts(remote, remote_hosts, io)).unwrap();
            assert!(matches!(events.recv().await, Some(Event::Ready)));
            sessions.control("remote", Control::Write { bytes: test_bytes.clone() }).unwrap();
            assert!(matches!(events.recv().await, Some(Event::Output { bytes }) if bytes == test_bytes));
            let close_event = events.recv().await;
            assert!(matches!(close_event, Some(Event::Closed { error: Some(ref error) }) if error.contains("status 7")));
            assert!(sessions.control("remote", Control::Break).is_err());

            let (tx, mut events) = mpsc::unbounded_channel();
            let second = make_request(None);
            sessions.start("second".into(), move |e| tx.send(e).is_ok(), move |io| run_with_hosts(second, hosts, io)).unwrap();
            let event = events.recv().await;
            assert!(matches!(event, Some(Event::Closed { error: Some(ref error) }) if error.contains("SSH HOST KEY CHANGED")));
            server.await.unwrap();
        }).await.expect("SSH integration timed out");
    }

    #[tokio::test]
    #[ignore = "requires a configured loopback OpenSSH server and optional local ssh-agent"]
    async fn openssh_interactive_key_or_agent() {
        use crate::terminal::Sessions;
        use tokio::sync::mpsc;

        let user = std::env::var("TGNT_SSH_TEST_USER").expect("set TGNT_SSH_TEST_USER");
        let port = std::env::var("TGNT_SSH_TEST_PORT")
            .expect("set TGNT_SSH_TEST_PORT")
            .parse()
            .unwrap();
        let key_path = std::env::var("TGNT_SSH_TEST_KEY").ok();
        let auth_method = if key_path.is_some() {
            AuthMethod::Key
        } else {
            AuthMethod::Agent
        };
        let request = OpenRequest {
            endpoint: Endpoint {
                host: "127.0.0.1".into(),
                port,
                user,
                auth_method,
                key_path,
            },
            secret: std::env::var("TGNT_SSH_TEST_PASSPHRASE")
                .ok()
                .map(Zeroizing::new),
            saved_profile: None,
            log_path: None,
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            let temp = tempfile::tempdir().unwrap();
            let hosts = temp.path().join("known_hosts");
            let (tx, mut events) = mpsc::unbounded_channel();
            let sessions = Sessions::default();
            sessions
                .start(
                    "openssh".into(),
                    move |e| tx.send(e).is_ok(),
                    move |io| run_with_hosts(request, hosts, io),
                )
                .unwrap();
            let Some(Event::HostKey { fingerprint, .. }) = events.recv().await else {
                panic!("missing OpenSSH host key prompt");
            };
            sessions
                .decide("openssh", &fingerprint, Decision::Once)
                .unwrap();
            match events.recv().await {
                Some(Event::Ready) => {}
                Some(Event::Closed { error }) => panic!("OpenSSH startup failed: {error:?}"),
                _ => panic!("unexpected SSH event"),
            }
            sessions
                .control(
                    "openssh",
                    Control::Write {
                        bytes: b"printf '__TGNT_%s__\\n' OPENSSH\r".to_vec(),
                    },
                )
                .unwrap();
            let mut output = Vec::new();
            let marker = b"__TGNT_OPENSSH__";
            loop {
                match events.recv().await {
                    Some(Event::Output { bytes }) => output.extend(bytes),
                    Some(Event::Closed { error }) => panic!("OpenSSH shell closed: {error:?}"),
                    None => panic!("OpenSSH event stream closed"),
                    _ => {}
                }
                if output.windows(marker.len()).any(|window| window == marker) {
                    break;
                }
            }
            sessions.close("openssh");
            while let Some(event) = events.recv().await {
                if let Event::Closed { error } = event {
                    assert!(error.is_none());
                    break;
                }
            }
        })
        .await
        .expect("OpenSSH integration timed out");
    }

    #[test]
    fn prefers_pinned_host_algorithm_without_enabling_legacy_algorithms() {
        let entries = format!("other {PUBLIC_KEY}\nrouter {PUBLIC_KEY}");
        let modern_rsa = Algorithm::new("rsa-sha2-256").unwrap();
        assert_eq!(
            preferred_host_keys(
                &[modern_rsa.clone(), Algorithm::Ed25519],
                &entries,
                "router"
            ),
            [Algorithm::Ed25519, modern_rsa]
        );
        let no_ed25519 = [Algorithm::new("rsa-sha2-256").unwrap()];
        assert_eq!(
            preferred_host_keys(&no_ed25519, &entries, "router"),
            no_ed25519
        );
    }

    #[test]
    fn fingerprints_use_unpadded_sha256() {
        let key = PUBLIC_KEY.parse().unwrap();
        let value = fingerprint(&key);
        assert!(value.starts_with("SHA256:"));
        assert_eq!(value.len(), 50);
        assert!(!value.contains('='));
    }
}
