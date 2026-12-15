mod network_tools;

use tgnu_core::dns::{self, LookupRequest, LookupResult};

mod scanners;

#[tauri::command]
async fn dns_lookup(request: LookupRequest) -> Result<LookupResult, String> {
    dns::lookup(
        &request.name,
        &request.record_types,
        &request.resolver,
        request.protocol,
    )
    .await
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(scanners::ActiveScan::default())
        .manage(network_tools::ProbeState::default())
        .invoke_handler(tauri::generate_handler![
            dns_lookup,
            scanners::scan_tcp_ports,
            scanners::scan_lan,
            scanners::cancel_network_scan,
            scanners::wake_on_lan,
            scanners::export_lan_scan,
            network_tools::ping_run,
            network_tools::traceroute_run,
            network_tools::probe_cancel,
            network_tools::network_details,
            network_tools::network_public_ips,
            network_tools::subnet_calculate,
            network_tools::subnet_split,
            network_tools::subnet_summarize,
        ])
        .run(tauri::generate_context!())
        .expect("failed to run TG Network Utility");
}
