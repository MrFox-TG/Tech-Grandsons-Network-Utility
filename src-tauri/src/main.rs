mod network_tools;
mod scanners;
mod terminal_commands;

use tgnu_core::dns::{self, LookupRequest, LookupResult};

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
        .manage(tgnu_core::terminal::Sessions::default())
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
            terminal_commands::ssh_open,
            terminal_commands::serial_open,
            terminal_commands::terminal_control,
            terminal_commands::terminal_resize,
            terminal_commands::terminal_trust,
            terminal_commands::terminal_close,
            terminal_commands::serial_ports,
            terminal_commands::ssh_profiles_list,
            terminal_commands::ssh_profile_save,
            terminal_commands::ssh_profile_remove,
        ])
        .run(tauri::generate_context!())
        .expect("failed to run TG Network Utility");
}
