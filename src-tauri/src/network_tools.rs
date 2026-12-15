use std::{future::Future, sync::Mutex};

use serde::Serialize;
use tauri::{State, ipc::Channel};
use tgnu_core::{interfaces, ping, subnet, traceroute};
use tokio::sync::oneshot;

#[derive(Default)]
pub struct ProbeState(Mutex<Option<ActiveRun>>);

struct ActiveRun {
    id: u32,
    cancel: Option<oneshot::Sender<()>>,
}

struct ResetRun<'a>(&'a ProbeState);

impl Drop for ResetRun<'_> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.0.0.lock() {
            *active = None;
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "camelCase")]
pub enum RunEvent<T> {
    Started,
    Update(T),
    Finished {
        cancelled: bool,
        reached: Option<bool>,
        error: Option<String>,
    },
}

async fn stream<T: Serialize, F: Future<Output = Result<Option<bool>, String>>>(
    state: &ProbeState,
    run_id: u32,
    updates: Channel<RunEvent<T>>,
    run: impl FnOnce(Channel<RunEvent<T>>) -> F,
) -> Result<(), String> {
    let (cancel, cancelled) = oneshot::channel();
    {
        let mut active = state.0.lock().map_err(|_| "Probe state unavailable.")?;
        if active.is_some() {
            return Err("Another ping or traceroute is already running.".into());
        }
        *active = Some(ActiveRun {
            id: run_id,
            cancel: Some(cancel),
        });
    }
    let reset = ResetRun(state);
    // The frontend only cancels after this acknowledgement, including on navigation.
    updates
        .send(RunEvent::Started)
        .map_err(|error| error.to_string())?;
    let finished = tokio::select! {
        biased;
        _ = cancelled => RunEvent::Finished { cancelled: true, reached: None, error: None },
        result = run(updates.clone()) => match result {
            Ok(reached) => RunEvent::Finished { cancelled: false, reached, error: None },
            Err(error) => RunEvent::Finished { cancelled: false, reached: None, error: Some(error) },
        },
    };
    // Send completion on the same channel so queued results precede it.
    drop(reset);
    updates.send(finished).map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn ping_run(
    request: ping::PingRequest,
    run_id: u32,
    updates: Channel<RunEvent<ping::PingUpdate>>,
    state: State<'_, ProbeState>,
) -> Result<(), String> {
    stream(&state, run_id, updates, |updates| async move {
        ping::ping(request, |sample| {
            updates.send(RunEvent::Update(sample)).is_ok()
        })
        .await?;
        Ok(None)
    })
    .await
}

#[tauri::command]
pub async fn traceroute_run(
    request: traceroute::TraceRequest,
    run_id: u32,
    updates: Channel<RunEvent<traceroute::Hop>>,
    state: State<'_, ProbeState>,
) -> Result<(), String> {
    stream(&state, run_id, updates, |updates| async move {
        let result =
            traceroute::trace(request, |hop| updates.send(RunEvent::Update(hop)).is_ok()).await?;
        Ok(Some(result.reached))
    })
    .await
}

#[tauri::command]
pub fn probe_cancel(run_id: u32, state: State<'_, ProbeState>) -> Result<(), String> {
    let mut active = state.0.lock().map_err(|_| "Probe state unavailable.")?;
    if let Some(run) = active.as_mut().filter(|run| run.id == run_id)
        && let Some(cancel) = run.cancel.take()
    {
        let _ = cancel.send(());
    }
    Ok(())
}

#[tauri::command]
pub async fn network_details() -> Result<interfaces::LocalNetwork, String> {
    tauri::async_runtime::spawn_blocking(interfaces::local_network)
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
pub async fn network_public_ips() -> Result<interfaces::PublicIps, String> {
    interfaces::public_ips().await
}

#[tauri::command]
pub fn subnet_calculate(input: String) -> Result<subnet::Subnet, String> {
    subnet::calculate(&input)
}

#[tauri::command]
pub fn subnet_split(
    input: String,
    count: Option<u32>,
    prefix: Option<u8>,
) -> Result<Vec<String>, String> {
    subnet::split(&input, count, prefix)
}

#[tauri::command]
pub fn subnet_summarize(input: String) -> Result<subnet::Summary, String> {
    subnet::summarize(&input)
}
