mod network_tools;
mod scanners;
mod terminal_commands;

use tgnt_core::dns::{self, LookupRequest, LookupResult};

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

#[tauri::command]
fn is_appimage() -> bool {
    std::env::var_os("APPIMAGE").is_some_and(|path| !path.is_empty())
}

fn main() {
    if let Err(error) = tgnt_core::ssh_profiles::migrate_config() {
        eprintln!("{error}");
    }
    let builder = tauri::Builder::default();
    let builder = if is_appimage() {
        builder
            .plugin(tauri_plugin_process::init())
            .plugin(tauri_plugin_updater::Builder::new().build())
    } else {
        builder
    };
    builder
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(
            tauri_plugin_opener::Builder::new()
                .open_js_links_on_click(false)
                .build(),
        )
        .manage(scanners::ActiveScan::default())
        .manage(network_tools::ProbeState::default())
        .manage(tgnt_core::terminal::Sessions::default())
        .invoke_handler(tauri::generate_handler![
            dns_lookup,
            is_appimage,
            scanners::scan_tcp_ports,
            scanners::scan_lan,
            scanners::cancel_network_scan,
            scanners::wake_on_lan,
            scanners::open_lan_service,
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
        .expect("failed to run TG Network Toolkit");
}
