//! IPC adapter for both scanners. A scan lease owns its cancellation slot.

use std::{net::IpAddr, sync::Mutex};

use futures_util::future::{AbortHandle, Abortable};
use tauri::{
    State,
    ipc::{Channel, IpcResponse},
};
use tgnu_core::{
    lan_scan::{self, LanResult, LanScanRequest},
    port_scan::{self, PortResult, PortScanRequest},
    scan_progress::ScanEvent,
};

#[derive(Default)]
pub struct ActiveScan(Mutex<Option<(String, AbortHandle)>>);

struct ScanLease<'a>(&'a ActiveScan);

impl Drop for ScanLease<'_> {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.0.0.lock() {
            *slot = None;
        }
    }
}

fn send<T>(channel: &Channel<ScanEvent<T>>, event: ScanEvent<T>) -> Result<(), String>
where
    ScanEvent<T>: IpcResponse,
{
    channel.send(event).map_err(|error| error.to_string())
}

async fn run_scan<T>(
    active: &ActiveScan,
    scan_id: String,
    progress: &Channel<ScanEvent<T>>,
    job: impl Future<Output = Result<(), String>>,
) -> Result<(), String>
where
    ScanEvent<T>: IpcResponse,
{
    let (handle, registration) = AbortHandle::new_pair();
    let lease = {
        let mut slot = active.0.lock().map_err(|error| error.to_string())?;
        if slot.is_some() {
            return Err(
                "Another scan is already running. Cancel it or wait for it to finish.".into(),
            );
        }
        *slot = Some((scan_id, handle));
        ScanLease(active)
    };
    // The UI can now cancel even while the scanner is resolving a hostname.
    send(progress, ScanEvent::Ready)?;
    let cancelled = match Abortable::new(job, registration).await {
        Ok(result) => {
            result?;
            false
        }
        Err(_) => true,
    };
    drop(lease);
    send(progress, ScanEvent::Finished { cancelled })
}

#[tauri::command]
pub async fn scan_tcp_ports(
    request: PortScanRequest,
    scan_id: String,
    progress: Channel<ScanEvent<PortResult>>,
    active: State<'_, ActiveScan>,
) -> Result<(), String> {
    run_scan(
        &active,
        scan_id,
        &progress,
        port_scan::scan(&request, |event| send(&progress, event)),
    )
    .await
}

#[tauri::command]
pub async fn scan_lan(
    request: LanScanRequest,
    scan_id: String,
    progress: Channel<ScanEvent<LanResult>>,
    active: State<'_, ActiveScan>,
) -> Result<(), String> {
    run_scan(
        &active,
        scan_id,
        &progress,
        lan_scan::scan(&request, |event| send(&progress, event)),
    )
    .await
}

#[tauri::command]
pub fn cancel_network_scan(scan_id: String, active: State<'_, ActiveScan>) -> Result<(), String> {
    let slot = active.0.lock().map_err(|error| error.to_string())?;
    if let Some((_, handle)) = slot.as_ref().filter(|(id, _)| id == &scan_id) {
        handle.abort();
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LanDestination {
    Http,
    Https,
    Web8006,
    Web8080,
    Web8443,
    Smb,
}

#[tauri::command]
pub async fn open_lan_service(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    ip: IpAddr,
    destination: LanDestination,
) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;

    if window.label() != "main" {
        return Err("Only the main window can open LAN services.".into());
    }
    // The plugin's frontend URL capability remains scoped to the release page.
    // Its Rust API accepts our fixed destinations without granting arbitrary URLs
    // to the frontend. No path, credentials, or application arguments cross IPC.
    let host = match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    let url = match destination {
        LanDestination::Http => format!("http://{host}/"),
        LanDestination::Https => format!("https://{host}/"),
        LanDestination::Web8006 => format!("https://{host}:8006/"),
        LanDestination::Web8080 => format!("http://{host}:8080/"),
        LanDestination::Web8443 => format!("https://{host}:8443/"),
        LanDestination::Smb => format!("smb://{host}"),
    };
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn wake_on_lan(mac: String) -> Result<(), String> {
    lan_scan::wake(&mac).await
}

#[tauri::command]
pub async fn export_lan_scan(
    app: tauri::AppHandle,
    format: String,
    contents: String,
) -> Result<bool, String> {
    use tauri_plugin_dialog::DialogExt;

    let (label, extension) = match format.as_str() {
        "csv" => ("CSV", "csv"),
        "json" => ("JSON", "json"),
        _ => return Err("Choose CSV or JSON.".into()),
    };
    if contents.len() > 8 * 1024 * 1024 {
        return Err("The export exceeds the 8 MiB limit.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        // The frontend cannot supply a path; the native picker authorizes it.
        let Some(destination) = app
            .dialog()
            .file()
            .set_title("Export LAN scan")
            .add_filter(label, &[extension])
            .set_file_name(format!("lan-scan.{extension}"))
            .blocking_save_file()
        else {
            return Ok(false);
        };
        let path = destination.into_path().map_err(|error| error.to_string())?;
        std::fs::write(path, contents).map_err(|error| error.to_string())?;
        Ok(true)
    })
    .await
    .map_err(|error| error.to_string())?
}
