use tgnu_core::dns::{self, LookupRequest, LookupResult};

mod terminal_commands;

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
        .manage(tgnu_core::terminal::Sessions::default())
        .invoke_handler(tauri::generate_handler![
            dns_lookup,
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
