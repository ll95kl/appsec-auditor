// Desktop shell: spawn the Python sidecar (hidden), wait for /health, open the main window,
// and terminate the sidecar process tree when the app exits.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tauri::{Manager, RunEvent, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const START_TIMEOUT: Duration = Duration::from_secs(90);
const LOG_HINT: &str = "See %APPDATA%\\AppSecAuditor\\logs\\backend.log";

struct Backend(Mutex<Option<Child>>);

fn free_port() -> std::io::Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn random_token() -> String {
    let mut buf = [0u8; 24];
    getrandom::getrandom(&mut buf).expect("OS random number generator unavailable");
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

fn health_ok(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(400)) {
        let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
        if s.write_all(b"GET /health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").is_ok() {
            let mut buf = [0u8; 16];
            if let Ok(n) = s.read(&mut buf) {
                return buf[..n].starts_with(b"HTTP/1.1 200") || buf[..n].starts_with(b"HTTP/1.0 200");
            }
        }
    }
    false
}

/// Installed layout and `tauri dev` both place the sidecar next to the main executable.
fn sidecar_path() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("cannot locate the application directory")?;
    let name = if cfg!(windows) { "appsec-backend.exe" } else { "appsec-backend" };
    let path = dir.join(name);
    if path.exists() {
        Ok(path)
    } else {
        Err(format!("Backend executable not found: {}", path.display()))
    }
}

fn spawn_backend(port: u16, token: &str) -> Result<Child, String> {
    let port_s = port.to_string();
    let pid_s = std::process::id().to_string();
    let mut cmd = Command::new(sidecar_path()?);
    cmd.args(["--host", "127.0.0.1", "--port", port_s.as_str(), "--parent-pid", pid_s.as_str()])
        .env("APPSEC_API_TOKEN", token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW); // no console window
    cmd.spawn().map_err(|e| format!("Could not start the backend: {e}"))
}

fn stop_backend(backend: &Backend) {
    if let Some(mut child) = backend.0.lock().unwrap().take() {
        // PyInstaller one-file exes run the app in a child process: kill the whole tree.
        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/PID", &child.id().to_string(), "/T", "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn wait_healthy(port: u16, backend: &Backend) -> Result<(), String> {
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        if health_ok(port) {
            return Ok(());
        }
        if let Some(child) = backend.0.lock().unwrap().as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("The backend exited during startup ({status}). {LOG_HINT}"));
            }
        }
        if Instant::now() > deadline {
            return Err(format!("The backend did not become ready in time. {LOG_HINT}"));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Returns (port, api_token). Dev override: APPSEC_BACKEND_PORT (+ optional APPSEC_API_TOKEN)
/// attaches to a backend you started yourself instead of the bundled sidecar.
fn launch_backend(app: &tauri::AppHandle) -> Result<(u16, String), String> {
    let state = app.state::<Backend>();
    if let Ok(p) = std::env::var("APPSEC_BACKEND_PORT") {
        let port: u16 = p.parse().map_err(|_| "APPSEC_BACKEND_PORT must be a number".to_string())?;
        wait_healthy(port, &state)?;
        return Ok((port, std::env::var("APPSEC_API_TOKEN").unwrap_or_default()));
    }
    let port = free_port().map_err(|e| format!("No free local port: {e}"))?;
    let token = random_token();
    let child = spawn_backend(port, &token)?;
    *state.0.lock().unwrap() = Some(child);
    wait_healthy(port, &state)?;
    Ok((port, token))
}

fn show_error(splash: &Option<WebviewWindow>, app: &tauri::AppHandle, msg: String) {
    match splash {
        Some(s) => {
            let _ = s.eval(&format!("window.__setError({})", serde_json::to_string(&msg).unwrap()));
        }
        None => {
            eprintln!("{msg}");
            app.exit(1);
        }
    }
}

fn start(app: tauri::AppHandle) {
    let splash = WebviewWindowBuilder::new(&app, "splash", WebviewUrl::App("splash.html".into()))
        .title("Posture Auditor")
        .inner_size(440.0, 260.0)
        .decorations(false)
        .resizable(false)
        .center()
        .build()
        .ok();

    match launch_backend(&app) {
        Ok((port, token)) => {
            let js = format!(
                "window.__APPSEC_API_URL__ = {}; window.__APPSEC_API_TOKEN__ = {};",
                serde_json::to_string(&format!("http://127.0.0.1:{port}")).unwrap(),
                serde_json::to_string(&token).unwrap()
            );
            let main = WebviewWindowBuilder::new(&app, "main", WebviewUrl::App("index.html".into()))
                .title("Posture Auditor")
                .inner_size(1280.0, 850.0)
                .min_inner_size(900.0, 600.0)
                .center()
                .initialization_script(&js)
                .build();
            match main {
                Ok(_) => {
                    if let Some(s) = &splash {
                        let _ = s.close();
                    }
                }
                Err(e) => show_error(&splash, &app, format!("Could not open the main window: {e}")),
            }
        }
        Err(e) => show_error(&splash, &app, e),
    }
}

fn main() {
    let app = tauri::Builder::default()
        .manage(Backend(Mutex::new(None)))
        .setup(|app| {
            let handle = app.handle().clone();
            std::thread::spawn(move || start(handle));
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to build the Tauri application");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            stop_backend(&handle.state::<Backend>());
        }
    });
}
