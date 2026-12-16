//! Shared terminal session lifecycle and byte logging.

use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt::Write,
    future::Future,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::{
    fs::{File, OpenOptions},
    io::AsyncWriteExt,
    sync::{mpsc, oneshot, watch},
};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Size {
    pub cols: u16,
    pub rows: u16,
    pub pixel_width: u16,
    pub pixel_height: u16,
}

impl Default for Size {
    fn default() -> Self {
        Self {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Event {
    Ready,
    DeviceRemoved,
    Output {
        bytes: Vec<u8>,
    },
    HostKey {
        host: String,
        fingerprint: String,
        algorithm: String,
    },
    Notice {
        message: String,
    },
    Closed {
        error: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Control {
    Write { bytes: Vec<u8> },
    Break,
    Hex { enabled: bool },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Decision {
    Reject,
    Once,
    Save,
}

type Prompt = Arc<Mutex<Option<(String, oneshot::Sender<Decision>)>>>;

#[derive(Clone)]
pub struct Output {
    send: Arc<dyn Fn(Event) -> bool + Send + Sync>,
    prompt: Prompt,
}

impl Output {
    pub(crate) fn emit(&self, event: Event) -> Result<(), String> {
        if (self.send)(event) {
            Ok(())
        } else {
            Err("Terminal view is no longer available.".into())
        }
    }

    pub(crate) async fn trust(
        &self,
        host: String,
        fingerprint: String,
        algorithm: String,
    ) -> Result<Decision, String> {
        let (send, receive) = oneshot::channel();
        self.prompt
            .lock()
            .map_err(|_| "Host key prompt lock failed.")?
            .replace((fingerprint.clone(), send));
        let result = match self.emit(Event::HostKey {
            host,
            fingerprint,
            algorithm,
        }) {
            Ok(()) => tokio::time::timeout(std::time::Duration::from_secs(60), receive)
                .await
                .map_err(|_| "Host key confirmation timed out.".to_owned())
                .and_then(|decision| {
                    decision.map_err(|_| "Host key confirmation cancelled.".to_owned())
                }),
            Err(error) => Err(error),
        };
        self.clear_prompt();
        result
    }

    fn clear_prompt(&self) {
        if let Ok(mut pending) = self.prompt.lock() {
            pending.take();
        }
    }
}

pub struct SessionIo {
    pub(crate) output: Output,
    pub(crate) control: mpsc::Receiver<Control>,
    pub(crate) size: watch::Receiver<Size>,
    pub(crate) cancel: oneshot::Receiver<()>,
}

struct Handle {
    control: mpsc::Sender<Control>,
    size: watch::Sender<Size>,
    cancel: Option<oneshot::Sender<()>>,
    prompt: Prompt,
}

#[derive(Default)]
pub struct Sessions {
    handles: Arc<Mutex<HashMap<String, Handle>>>,
}

impl Sessions {
    pub fn start<F, Task>(
        &self,
        id: String,
        send: impl Fn(Event) -> bool + Send + Sync + 'static,
        run: F,
    ) -> Result<(), String>
    where
        F: FnOnce(SessionIo) -> Task,
        Task: Future<Output = Result<(), String>> + Send + 'static,
    {
        let mut handles = self
            .handles
            .lock()
            .map_err(|_| "Session state is unavailable.")?;
        if handles.len() >= 16 || handles.contains_key(&id) || id.len() > 64 || id.is_empty() {
            return Err(
                "Cannot start terminal: invalid or duplicate ID, or 16 sessions already open."
                    .into(),
            );
        }
        let (control, receiver) = mpsc::channel(32);
        let (size, dimensions) = watch::channel(Size::default());
        let (cancel, stop) = oneshot::channel();
        let output = Output {
            send: Arc::new(send),
            prompt: Prompt::default(),
        };
        handles.insert(
            id.clone(),
            Handle {
                control,
                size,
                cancel: Some(cancel),
                prompt: output.prompt.clone(),
            },
        );
        let handles = Arc::downgrade(&self.handles);
        let task = run(SessionIo {
            output: output.clone(),
            control: receiver,
            size: dimensions,
            cancel: stop,
        });
        tokio::spawn(async move {
            let result = task.await;
            output.clear_prompt();
            if let Some(handles) = handles.upgrade()
                && let Ok(mut handles) = handles.lock()
            {
                handles.remove(&id);
            }
            let _ = output.emit(Event::Closed {
                error: result.err(),
            });
        });
        Ok(())
    }

    pub fn control(&self, id: &str, control: Control) -> Result<(), String> {
        if matches!(&control, Control::Write { bytes } if bytes.len() > 65536) {
            return Err("Send at most 64 KiB of terminal input at a time.".into());
        }
        self.with_handle(id, |handle| {
            handle
                .control
                .try_send(control)
                .map_err(|err| format!("Cannot send terminal input: {err}"))
        })
    }

    pub fn resize(&self, id: &str, size: Size) -> Result<(), String> {
        if size.cols == 0 || size.rows == 0 {
            return Err("Terminal dimensions must be positive.".into());
        }
        self.with_handle(id, |handle| {
            handle.size.send_replace(size);
            Ok(())
        })
    }

    pub fn decide(&self, id: &str, fingerprint: &str, decision: Decision) -> Result<(), String> {
        self.with_handle(id, |handle| {
            let mut prompt = handle
                .prompt
                .lock()
                .map_err(|_| "Host key prompt lock failed.")?;
            if !prompt
                .as_ref()
                .is_some_and(|(value, _)| value == fingerprint)
            {
                return Err("That fingerprint is not pending for this session.".into());
            }
            let (_, send) = prompt.take().ok_or("No host key prompt is pending.")?;
            send.send(decision)
                .map_err(|_| "The host key prompt is no longer active.".into())
        })
    }

    pub fn close(&self, id: &str) {
        let _ = self.with_handle(id, |handle| {
            if let Some(stop) = handle.cancel.take() {
                let _ = stop.send(());
            }
            if let Ok(mut prompt) = handle.prompt.lock() {
                prompt.take();
            }
            Ok(())
        });
    }

    fn with_handle<T>(
        &self,
        id: &str,
        f: impl FnOnce(&mut Handle) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut handles = self
            .handles
            .lock()
            .map_err(|_| "Session state is unavailable.")?;
        f(handles
            .get_mut(id)
            .ok_or("This terminal session is no longer open.")?)
    }

    #[cfg(test)]
    fn contains(&self, id: &str) -> bool {
        self.with_handle(id, |_| Ok(())).is_ok()
    }
}

pub(crate) async fn open_log(path: Option<&Path>) -> Result<Option<File>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    if !path.is_absolute() {
        return Err("Enter an absolute path for a new session log file.".into());
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .await
        .map(Some)
        .map_err(|error| format!("Cannot create session log: {error}"))
}

pub(crate) async fn log_bytes(log: &mut Option<File>, bytes: &[u8]) -> Result<(), String> {
    if let Some(file) = log {
        file.write_all(bytes)
            .await
            .map_err(|error| format!("Cannot write session log: {error}"))?;
    }
    Ok(())
}

pub(crate) async fn finish_log(log: &mut Option<File>) -> Result<(), String> {
    if let Some(file) = log {
        file.flush()
            .await
            .map_err(|error| format!("Cannot flush session log: {error}"))?;
    }
    Ok(())
}

pub(crate) fn hex_dump(bytes: &[u8], offset: u64) -> String {
    let mut text = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        let _ = write!(text, "{:08x}  ", offset + row as u64 * 16);
        for col in 0..16 {
            if let Some(byte) = chunk.get(col) {
                let _ = write!(text, "{byte:02x} ");
            } else {
                text.push_str("   ");
            }
        }
        text.push_str(" |");
        text.extend(chunk.iter().map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '.'
            }
        }));
        text.push_str("|\r\n");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_dump_labels_offset_and_printable_bytes() {
        let value = hex_dump(b"A\x00~\x1b", 16);
        assert!(value.starts_with("00000010  41 00 7e 1b "));
        assert!(value.ends_with(" |A.~.|\r\n"));
        assert_eq!(hex_dump(&[], 0), "");
    }

    #[tokio::test]
    async fn close_cancels_and_session_is_removed() {
        let registry = Sessions::default();
        let (events, mut received) = mpsc::unbounded_channel();
        registry
            .start(
                "test".into(),
                move |event| events.send(event).is_ok(),
                |mut io| async move {
                    let _ = (&mut io.cancel).await;
                    Ok(())
                },
            )
            .unwrap();
        assert!(registry.contains("test"));
        registry.close("test");
        assert!(matches!(
            received.recv().await,
            Some(Event::Closed { error: None })
        ));
        assert!(!registry.contains("test"));
    }
}
