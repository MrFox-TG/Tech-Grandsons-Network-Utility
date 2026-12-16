//! Serial console sessions.

use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use tokio_serial::{DataBits, SerialPortBuilderExt, SerialStream, StopBits};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Parity {
    None,
    Odd,
    Even,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowControl {
    None,
    Software,
    Hardware,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialSettings {
    pub port: String,
    pub baud: u32,
    pub data_bits: u8,
    pub parity: Parity,
    pub stop_bits: u8,
    pub flow_control: FlowControl,
}

fn is_port(name: &str) -> bool {
    ["ttyS", "ttyUSB", "ttyACM"].iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|c| c.is_ascii_digit()))
    })
}

impl SerialSettings {
    fn validate(&self) -> Result<(), String> {
        if !self.port.strip_prefix("/dev/").is_some_and(is_port) {
            return Err("Choose a /dev/ttyS*, /dev/ttyUSB* or /dev/ttyACM* port.".into());
        }
        if self.baud == 0 {
            return Err("Baud rate must be positive.".into());
        }
        if !(5..=8).contains(&self.data_bits) {
            return Err("Data bits must be between 5 and 8.".into());
        }
        if !(1..=2).contains(&self.stop_bits) {
            return Err("Select one or two stop bits.".into());
        }
        Ok(())
    }

    fn open(&self) -> Result<SerialStream, String> {
        self.validate()?;
        let bits = match self.data_bits {
            5 => DataBits::Five,
            6 => DataBits::Six,
            7 => DataBits::Seven,
            _ => DataBits::Eight,
        };
        let parity = match self.parity {
            Parity::None => tokio_serial::Parity::None,
            Parity::Odd => tokio_serial::Parity::Odd,
            Parity::Even => tokio_serial::Parity::Even,
        };
        let flow = match self.flow_control {
            FlowControl::None => tokio_serial::FlowControl::None,
            FlowControl::Software => tokio_serial::FlowControl::Software,
            FlowControl::Hardware => tokio_serial::FlowControl::Hardware,
        };
        tokio_serial::new(&self.port, self.baud)
            .data_bits(bits)
            .parity(parity)
            .stop_bits(if self.stop_bits == 1 {
                StopBits::One
            } else {
                StopBits::Two
            })
            .flow_control(flow)
            .open_native_async()
            .map_err(|error| {
                format!(
                    "Cannot open {}: {error}. Check membership in uucp (Arch) or dialout (Debian).",
                    self.port
                )
            })
    }
}

#[derive(Serialize)]
pub struct PortInfo {
    pub path: String,
    pub vid: Option<String>,
    pub pid: Option<String>,
    pub product: Option<String>,
}

pub fn list_ports() -> Result<Vec<PortInfo>, String> {
    use std::os::unix::fs::FileTypeExt;
    let mut ports = Vec::new();
    for entry in fs::read_dir("/dev")
        .map_err(|e| format!("Cannot read /dev: {e}"))?
        .flatten()
    {
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| is_port(name)) else {
            continue;
        };
        if !entry.file_type().is_ok_and(|kind| kind.is_char_device()) {
            continue;
        }
        let (mut vid, mut pid, mut product) = (None, None, None);
        if let Ok(device) = Path::new("/sys/class/tty")
            .join(name)
            .join("device")
            .canonicalize()
        {
            for parent in device.ancestors() {
                if let (Ok(v), Ok(p)) = (
                    fs::read_to_string(parent.join("idVendor")),
                    fs::read_to_string(parent.join("idProduct")),
                ) {
                    vid = Some(v.trim().to_owned());
                    pid = Some(p.trim().to_owned());
                    product = fs::read_to_string(parent.join("product"))
                        .ok()
                        .map(|s| s.trim().to_owned());
                    break;
                }
            }
        }
        ports.push(PortInfo {
            path: format!("/dev/{name}"),
            vid,
            pid,
            product,
        });
    }
    ports.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(ports)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenRequest {
    pub settings: SerialSettings,
    pub log_path: Option<std::path::PathBuf>,
    pub hex: bool,
}

pub async fn run(request: OpenRequest, io: crate::terminal::SessionIo) -> Result<(), String> {
    let port = request.settings.open()?;
    run_port(
        port,
        Some(Path::new(&request.settings.port)),
        request.log_path.as_deref(),
        request.hex,
        io,
    )
    .await
}

async fn run_port(
    mut port: SerialStream,
    device: Option<&Path>,
    log_path: Option<&Path>,
    mut hex: bool,
    mut io: crate::terminal::SessionIo,
) -> Result<(), String> {
    use crate::terminal::{Control, Event, finish_log, hex_dump, log_bytes, open_log};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_serial::SerialPort;

    let mut log = open_log(log_path).await?;
    io.output.emit(Event::Ready)?;
    let mut buf = [0; 4096];
    let mut offset = 0;
    let mut breaking = false;
    let result = tokio::select! {
        biased;
        _ = &mut io.cancel => Ok(()),
        _ = wait_for_removal(device) => io.output.emit(Event::DeviceRemoved),
        result = async {
            loop {
                tokio::select! {
                    read = port.read(&mut buf) => {
                        let len = read.map_err(|e| format!("Serial read failed: {e}"))?;
                        if len == 0 { return Ok(()); }
                        let bytes = &buf[..len];
                        log_bytes(&mut log, bytes).await?;
                        let bytes = if hex {
                            let dump = hex_dump(bytes, offset);
                            offset += len as u64;
                            dump.into_bytes()
                        } else { bytes.to_vec() };
                        io.output.emit(Event::Output { bytes })?;
                    }
                    input = io.control.recv() => match input {
                        Some(Control::Write { bytes }) => {
                            tokio::time::timeout(Duration::from_secs(5), port.write_all(&bytes)).await
                                .map_err(|_| "Serial write timed out; check flow control.")?
                                .map_err(|e| format!("Serial write failed: {e}"))?;
                        }
                        Some(Control::Break) => {
                            let sent = async {
                                port.set_break()?;
                                breaking = true;
                                tokio::time::sleep(Duration::from_millis(250)).await;
                                port.clear_break()?;
                                breaking = false;
                                Ok::<_, tokio_serial::Error>(())
                            }.await;
                            if let Err(error) = sent {
                                io.output.emit(Event::Notice { message: format!("Serial break failed: {error}") })?;
                            }
                        }
                        Some(Control::Hex { enabled }) => {
                            if enabled && !hex { offset = 0; }
                            hex = enabled;
                        }
                        None => return Ok(()),
                    }
                }
            }
        } => {
            // Linux can report EOF or EIO for a hang-up even when the serial
            // device is still present. Only a disappeared node removes its tab.
            if device_removed(device).await {
                let _ = io.output.emit(Event::DeviceRemoved);
            }
            result
        },
    };
    if breaking {
        let _ = port.clear_break();
    }
    result.and(finish_log(&mut log).await)
}

async fn device_removed(device: Option<&Path>) -> bool {
    if let Some(path) = device {
        return tokio::fs::metadata(path)
            .await
            .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound);
    }
    false
}

async fn wait_for_removal(device: Option<&Path>) {
    if device.is_none() {
        std::future::pending::<()>().await;
    }
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        if device_removed(device).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires Linux pseudo-terminals"]
    async fn pty_serial_round_trip_and_hex_view() {
        use crate::terminal::{Control, Event, Sessions};
        use std::time::Duration;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            sync::mpsc,
        };

        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut peer, port) = SerialStream::pair().unwrap();
            let (tx, mut events) = mpsc::unbounded_channel();
            let sessions = Sessions::default();
            sessions
                .start(
                    "loopback".into(),
                    move |e| tx.send(e).is_ok(),
                    |io| run_port(port, None, None, true, io),
                )
                .unwrap();
            assert!(matches!(events.recv().await, Some(Event::Ready)));
            sessions
                .control(
                    "loopback",
                    Control::Write {
                        bytes: b"go".to_vec(),
                    },
                )
                .unwrap();
            let mut received = [0; 2];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"go");
            peer.write_all(b"A\x00").await.unwrap();
            let Some(Event::Output { bytes }) = events.recv().await else {
                panic!("missing serial data");
            };
            assert!(
                std::str::from_utf8(&bytes)
                    .unwrap()
                    .starts_with("00000000  41 00 ")
            );
            sessions.close("loopback");
            assert!(matches!(
                events.recv().await,
                Some(Event::Closed { error: None })
            ));
        })
        .await
        .expect("serial integration timed out");
    }

    #[tokio::test]
    #[ignore = "requires Linux pseudo-terminals"]
    async fn removed_serial_port_emits_removal_then_releases_session() {
        use crate::terminal::{Control, Event, Sessions};
        use tokio::sync::mpsc;
        use tokio_serial::SerialPort;

        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            let (peer, port) = SerialStream::pair().unwrap();
            let device = std::path::PathBuf::from(port.name().unwrap());
            let (tx, mut events) = mpsc::unbounded_channel();
            let sessions = Sessions::default();
            sessions
                .start(
                    "removed".into(),
                    move |e| tx.send(e).is_ok(),
                    move |io| async move { run_port(port, Some(&device), None, false, io).await },
                )
                .unwrap();
            assert!(matches!(events.recv().await, Some(Event::Ready)));
            drop(peer);
            assert!(matches!(events.recv().await, Some(Event::DeviceRemoved)));
            assert!(matches!(events.recv().await, Some(Event::Closed { .. })));
            assert!(sessions.control("removed", Control::Break).is_err());
        })
        .await
        .unwrap();
    }

    #[test]
    fn validates_serial_settings() {
        let mut settings = SerialSettings {
            port: "/dev/ttyUSB0".into(),
            baud: 115200,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            flow_control: FlowControl::None,
        };
        assert!(settings.validate().is_ok());
        settings.baud = 0;
        assert!(settings.validate().is_err());
        settings.baud = 12345;
        settings.stop_bits = 3;
        assert!(settings.validate().is_err());
        settings.stop_bits = 2;
        settings.data_bits = 9;
        assert!(settings.validate().is_err());
        settings.data_bits = 7;
        settings.port = "/dev/ttyUSB0/../tty0".into();
        assert!(settings.validate().is_err());
    }
}
