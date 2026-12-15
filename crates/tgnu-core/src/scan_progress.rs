//! Shared progress protocol for the streaming scanners.

use std::{net::IpAddr, time::Duration};

use futures_util::{StreamExt, stream};
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ScanEvent<T> {
    Ready,
    Started {
        total: usize,
        target: Option<IpAddr>,
    },
    Rows {
        rows: Vec<T>,
    },
    Finished {
        cancelled: bool,
    },
}

pub(crate) fn validate_limits(
    concurrency: usize,
    timeout_ms: u64,
    max_concurrency: usize,
) -> Result<Duration, String> {
    if !(1..=max_concurrency).contains(&concurrency) {
        return Err(format!("Concurrency must be 1–{max_concurrency}."));
    }
    if !(50..=10_000).contains(&timeout_ms) {
        return Err("Timeout must be 50–10,000 ms.".into());
    }
    Ok(Duration::from_millis(timeout_ms))
}

/// At most `concurrency` futures run concurrently. Dropping the scan also drops
/// its pending probes; no per-target jobs have to be joined or explicitly aborted.
pub(crate) async fn stream_rows<F, T>(
    probes: impl Iterator<Item = F>,
    concurrency: usize,
    mut emit: impl FnMut(ScanEvent<T>) -> Result<(), String>,
) -> Result<(), String>
where
    F: Future<Output = T>,
{
    let mut batches = stream::iter(probes)
        .buffer_unordered(concurrency)
        .ready_chunks(32);
    while let Some(rows) = batches.next().await {
        emit(ScanEvent::Rows { rows })?;
        // A fast sequence of immediately-ready probes must still yield to cancel.
        tokio::task::yield_now().await;
    }
    Ok(())
}
