use clap::Parser;
use pqc_guard::dashboard::{self, AppState, Storage};

#[derive(Parser)]
#[command(
    name = "pqc-guard-dashboard",
    version,
    about = "Org-wide pqc-guard drift dashboard"
)]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: String,
    #[arg(long, default_value = "./pqc-guard.db")]
    db: String,
    #[arg(long, env = "PQC_DASHBOARD_TOKEN")]
    token: Option<String>,
    #[arg(long, env = "PQC_DASHBOARD_WEBHOOK")]
    webhook_url: Option<String>,
    #[arg(long)]
    token_file: Option<String>,
    #[arg(long)]
    audit_log: Option<String>,
    #[arg(long, env = "PQC_GITHUB_TOKEN")]
    github_token: Option<String>,
    #[arg(long, env = "PQC_GITHUB_BASE_URL")]
    github_base_url: Option<String>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let storage = Storage::open(&cli.db).expect("failed to open database");
    let token = cli
        .token
        .or_else(|| {
            cli.token_file
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|s| s.trim().to_string())
        })
        .filter(|t| !t.is_empty());
    let mut tenants = std::collections::HashMap::new();
    let mut tenant_roles = std::collections::HashMap::new();
    if let Ok(map) = std::env::var("PQC_DASHBOARD_TENANTS") {
        for pair in map.split(',') {
            if let Some((tok, rest)) = pair.split_once('=') {
                let tok = tok.trim();
                // org may carry an optional ":role" suffix (admin or viewer).
                let (org, role) = match rest.trim().split_once(':') {
                    Some((o, r)) => (o.trim().to_string(), r.trim().to_string()),
                    None => (rest.trim().to_string(), "admin".to_string()),
                };
                if !tok.is_empty() && !org.is_empty() {
                    tenants.insert(tok.to_string(), org);
                    tenant_roles.insert(tok.to_string(), role);
                }
            }
        }
    }
    let addr = match dashboard::config::startup_bind(&cli.bind, token.as_deref(), tenants.len()) {
        Ok(addr) => addr,
        Err(message) => {
            eprintln!("ERROR: {message}");
            std::process::exit(1);
        }
    };
    let auth_required = !addr.ip().is_loopback() || token.is_some() || !tenants.is_empty();
    let state = AppState {
        storage: std::sync::Arc::new(storage),
        token,
        auth_required,
        tenants: std::sync::Arc::new(tenants),
        tenant_roles: std::sync::Arc::new(tenant_roles),
        secure_cookies: !addr.ip().is_loopback(),
        sso_states: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        webhook_url: cli.webhook_url,
        audit_log: cli.audit_log.clone(),
        github_token: cli.github_token,
        github_base_url: cli.github_base_url,
        rate: std::sync::Arc::new(std::sync::Mutex::new((0, std::time::Instant::now()))),
    };
    let app = dashboard::api::router(state);
    println!("pqc-guard-dashboard listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind failed");
    axum::serve(listener, app).await.expect("server error");
}
