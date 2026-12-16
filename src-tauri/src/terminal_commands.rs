use tauri::{State, ipc::Channel};
use tgnt_core::{
    serial, ssh, ssh_profiles,
    terminal::{Control, Decision, Event, Sessions, Size},
};

#[tauri::command]
pub async fn ssh_open(
    sessions: State<'_, Sessions>,
    id: String,
    request: ssh::OpenRequest,
    events: Channel<Event>,
) -> Result<(), String> {
    sessions.start(
        id,
        move |event| events.send(event).is_ok(),
        move |io| ssh::run(request, io),
    )
}

#[tauri::command]
pub async fn serial_open(
    sessions: State<'_, Sessions>,
    id: String,
    request: serial::OpenRequest,
    events: Channel<Event>,
) -> Result<(), String> {
    sessions.start(
        id,
        move |event| events.send(event).is_ok(),
        move |io| serial::run(request, io),
    )
}

#[tauri::command]
pub fn terminal_control(
    sessions: State<'_, Sessions>,
    id: String,
    control: Control,
) -> Result<(), String> {
    sessions.control(&id, control)
}

#[tauri::command]
pub fn terminal_resize(
    sessions: State<'_, Sessions>,
    id: String,
    size: Size,
) -> Result<(), String> {
    sessions.resize(&id, size)
}

#[tauri::command]
pub fn terminal_trust(
    sessions: State<'_, Sessions>,
    id: String,
    fingerprint: String,
    decision: Decision,
) -> Result<(), String> {
    sessions.decide(&id, &fingerprint, decision)
}

#[tauri::command]
pub fn terminal_close(sessions: State<'_, Sessions>, id: String) {
    sessions.close(&id);
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|error| format!("Terminal worker failed: {error}"))?
}

#[tauri::command]
pub async fn serial_ports() -> Result<Vec<serial::PortInfo>, String> {
    blocking(serial::list_ports).await
}

#[tauri::command]
pub async fn ssh_profiles_list() -> Result<Vec<ssh_profiles::Profile>, String> {
    blocking(ssh_profiles::list).await
}

#[tauri::command]
pub async fn ssh_profile_save(
    request: ssh_profiles::SaveRequest,
) -> Result<Vec<ssh_profiles::Profile>, String> {
    blocking(move || ssh_profiles::save(request)).await
}

#[tauri::command]
pub async fn ssh_profile_remove(name: String) -> Result<Vec<ssh_profiles::Profile>, String> {
    blocking(move || ssh_profiles::remove(&name)).await
}
