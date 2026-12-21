#![allow(dead_code)]

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const VAULTWARDEN_IMAGE: &str = "vaultwarden/server:1.32.7";
const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(60);

const RELAXED_RATE_LIMITS: [(&str, &str); 4] = [
    ("LOGIN_RATELIMIT_MAX_BURST", "1000"),
    ("LOGIN_RATELIMIT_SECONDS", "1"),
    ("ADMIN_RATELIMIT_MAX_BURST", "1000"),
    ("ADMIN_RATELIMIT_SECONDS", "1"),
];

enum Guard {
    External,
    Native { child: Child, data: PathBuf },
    Docker { container_id: String },
}

/// A throwaway Vaultwarden: an already-running server named by VAULTWARDEN_URL
/// (or RAGEWARDEN_VAULTWARDEN_URL), the binary named by RAGEWARDEN_VAULTWARDEN_BIN
/// (which the #ragewarden devshell exports) when set, otherwise a Docker
/// container when RAGEWARDEN_E2E=1. Stopped and its data removed on drop
/// (except for External).
pub struct Vaultwarden {
    pub url: String,
    guard: Guard,
}

impl Drop for Vaultwarden {
    fn drop(&mut self) {
        match &mut self.guard {
            Guard::External => {}
            Guard::Native { child, data } => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_dir_all(&*data);
            }
            Guard::Docker { container_id } => {
                let _ = Command::new("docker")
                    .args(["rm", "-f", container_id])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

/// `None` when no URL, native binary, or Docker was offered: the caller
/// skips with a note.
pub async fn start() -> Option<Vaultwarden> {
    if let Ok(url) = std::env::var("VAULTWARDEN_URL")
        .or_else(|_| std::env::var("RAGEWARDEN_VAULTWARDEN_URL"))
    {
        let url = url.trim_end_matches('/').to_string();
        if !url.is_empty() {
            wait_for_alive(&url).await;
            return Some(Vaultwarden {
                url,
                guard: Guard::External,
            });
        }
    }
    if let Ok(bin) = std::env::var("RAGEWARDEN_VAULTWARDEN_BIN") {
        return Some(start_native(&bin).await);
    }
    if matches!(std::env::var("RAGEWARDEN_E2E").as_deref(), Ok("1")) {
        return Some(start_docker().await);
    }
    eprintln!(
        "no Vaultwarden: set VAULTWARDEN_URL, RAGEWARDEN_VAULTWARDEN_BIN (the #ragewarden devshell does), or \
         RAGEWARDEN_E2E=1 for Docker; skipping"
    );
    None
}

async fn start_native(bin: &str) -> Vaultwarden {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port();
    let data = std::env::temp_dir().join(format!("ragewarden-vw-{}-{port}", random_suffix()));
    std::fs::create_dir_all(&data).expect("vaultwarden data dir");
    let log = std::fs::File::create(data.join("vaultwarden.log")).expect("log file");
    let url = format!("http://127.0.0.1:{port}");
    let mut cmd = Command::new(bin);
    cmd.env("DATA_FOLDER", &data)
        .env("ROCKET_ADDRESS", "127.0.0.1")
        .env("ROCKET_PORT", port.to_string())
        .env("SIGNUPS_ALLOWED", "true")
        .env("WEB_VAULT_ENABLED", "false")
        .env("DOMAIN", &url)
        .stdout(Stdio::from(log.try_clone().expect("log fd")))
        .stderr(Stdio::from(log));
    for (k, v) in RELAXED_RATE_LIMITS {
        cmd.env(k, v);
    }
    let child = cmd.spawn().expect("spawn vaultwarden");
    let vw = Vaultwarden {
        url,
        guard: Guard::Native { child, data },
    };
    wait_for_alive(&vw.url).await;
    vw
}

async fn start_docker() -> Vaultwarden {
    let mut cmd = Command::new("docker");
    cmd.args([
        "run",
        "-d",
        "--rm",
        "-p",
        "127.0.0.1::80",
        "-e",
        "SIGNUPS_ALLOWED=true",
        "-e",
        "WEB_VAULT_ENABLED=false",
        "-e",
        "ROCKET_PORT=80",
        "-e",
        "DOMAIN=http://localhost",
    ]);
    for (k, v) in RELAXED_RATE_LIMITS {
        cmd.args(["-e", &format!("{k}={v}")]);
    }
    cmd.arg(VAULTWARDEN_IMAGE);
    let out = cmd.output().expect("spawn docker run");
    assert!(
        out.status.success(),
        "docker run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let container_id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let port_out = Command::new("docker")
        .args(["port", &container_id, "80/tcp"])
        .output()
        .expect("docker port");
    assert!(port_out.status.success(), "docker port failed");
    let mapping = String::from_utf8_lossy(&port_out.stdout);
    let port = mapping
        .lines()
        .next()
        .and_then(|l| l.trim().rsplit(':').next())
        .expect("mapped port")
        .to_string();
    let vw = Vaultwarden {
        url: format!("http://127.0.0.1:{port}"),
        guard: Guard::Docker { container_id },
    };
    wait_for_alive(&vw.url).await;
    vw
}

pub async fn wait_for_alive(server_url: &str) {
    let alive = format!("{server_url}/alive");
    let client = reqwest::Client::new();
    let deadline = std::time::Instant::now() + HEALTHCHECK_TIMEOUT;
    loop {
        if let Ok(r) = client.get(&alive).send().await {
            if r.status().is_success() {
                return;
            }
        }
        if std::time::Instant::now() >= deadline {
            panic!("vaultwarden /alive never returned 2xx within {HEALTHCHECK_TIMEOUT:?}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub fn random_suffix() -> String {
    use rand::Rng;
    let mut b = [0u8; 4];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

pub fn client() -> ragewarden_core::http_reqwest::ReqwestClient {
    ragewarden_core::http_reqwest::ReqwestClient::new("rageterm-e2e-test/0.1")
        .expect("rustls client should always build")
}

pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
}
