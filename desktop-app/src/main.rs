use jvmai_core::{dispatch, CoreState};
use serde_json::Value;
use std::sync::Mutex;

struct AppState(Mutex<CoreState>);

#[tauri::command]
fn ipc_dispatch(name: String, args: Option<Value>, state: tauri::State<'_, AppState>) -> Result<Value, String> {
    let core = state.0.lock().map_err(|_| "core state lock poisoned".to_owned())?;
    dispatch(&core, &name, args.unwrap_or(Value::Null)).map_err(|error| error.to_string())
}

fn main() {
    let core = CoreState::open(jvmai_core::default_state_path()).expect("open local JVMAI state");
    tauri::Builder::default()
        .manage(AppState(Mutex::new(core)))
        .invoke_handler(tauri::generate_handler![ipc_dispatch])
        .run(tauri::generate_context!())
        .expect("run JVMAI desktop application");
}
