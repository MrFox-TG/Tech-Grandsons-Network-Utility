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
        .invoke_handler(tauri::generate_handler![dns_lookup])
        .run(tauri::generate_context!())
        .expect("failed to run TG Network Utility");
}
