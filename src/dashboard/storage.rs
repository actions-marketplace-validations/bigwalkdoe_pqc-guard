use std::sync::Mutex;

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::baseline::{self, Comparison};
use crate::scanner::ScanReport;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportRow {
    pub id: i64,
    pub repo: String,
    pub commit: String,
    pub branch: Option<String>,
    pub scanned_at: String,
    pub report: ScanReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoSummary {
    pub org: String,
    pub name: String,
    pub latest_commit: Option<String>,
    pub last_scanned_at: Option<String>,
    pub total: usize,
    pub critical: usize,
    pub moderate: usize,
    pub report_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgOverview {
    pub org: String,
    pub repo_count: usize,
    pub total_findings: usize,
    pub critical: usize,
    pub moderate: usize,
    pub repos: Vec<RepoSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelinePoint {
    pub commit: String,
    pub scanned_at: String,
    pub total: usize,
    pub critical: usize,
    pub moderate: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftResult {
    pub from_commit: String,
    pub to_commit: String,
    pub resolved: usize,
    pub remaining: usize,
    pub new: usize,
    pub new_findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingHit {
    pub repo: String,
    pub file_path: String,
    pub line_start: usize,
    pub primitive: String,
    pub risk: String,
    pub nist_replacement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgInfo {
    pub name: String,
    pub tier: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationItem {
    pub file_path: String,
    pub line_start: usize,
    pub primitive: String,
    pub risk: String,
    pub nist_replacement: String,
    pub recommended_crate_or_pkg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlConfig {
    pub org: String,
    pub idp_entity_id: String,
    pub idp_sso_url: String,
    pub sp_entity_id: String,
    pub certificate: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrTemplate {
    pub repo: String,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowTemplate {
    pub repo: String,
    pub workflow: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrimitiveCount {
    pub primitive: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopFinding {
    pub repo: String,
    pub file_path: String,
    pub line_start: usize,
    pub primitive: String,
    pub risk: String,
    pub nist_replacement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHistoryEntry {
    pub repo: String,
    pub commit: String,
    pub scanned_at: String,
    pub total: usize,
    pub critical: usize,
}

pub struct Storage {
    conn: Mutex<Connection>,
}

type RepoRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
);

impl Storage {
    pub fn open(path: &str) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init()?;
        Ok(storage)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init()?;
        Ok(storage)
    }

    fn init(&self) -> Result<(), StorageError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        fn table_sql(
            tx: &rusqlite::Transaction<'_>,
            table: &str,
        ) -> Result<Option<String>, StorageError> {
            Ok(tx
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
                    params![table],
                    |r| r.get(0),
                )
                .ok())
        }

        fn has_column(
            tx: &rusqlite::Transaction<'_>,
            table: &str,
            column: &str,
        ) -> Result<bool, StorageError> {
            let mut stmt = tx.prepare(&format!("PRAGMA table_info({table})"))?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let name: String = row.get(1)?;
                if name == column {
                    return Ok(true);
                }
            }
            Ok(false)
        }

        // Migrate legacy repos table (PK on name) to composite (org, name).
        if let Some(sql) = table_sql(&tx, "repos")? {
            let normalized = sql.to_ascii_lowercase().replace([' ', '\n', '\t'], "");
            if !normalized.contains("primarykey(org,name)") {
                let has_org = has_column(&tx, "repos", "org")?;
                let select = if has_org {
                    "SELECT org, name FROM repos"
                } else {
                    "SELECT 'default', name FROM repos"
                };
                tx.execute_batch(&format!(
                    "CREATE TABLE repos_new (org TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, PRIMARY KEY(org, name));
                     INSERT OR IGNORE INTO repos_new(org, name) {select};
                     DROP TABLE repos;
                     ALTER TABLE repos_new RENAME TO repos;"
                ))?;
            }
        }

        // Rebuild legacy reports tables so the uniqueness constraint is tenant scoped and every
        // row has an explicit org. This is transactional: a failure leaves the old table intact.
        if let Some(sql) = table_sql(&tx, "reports")? {
            let normalized = sql.to_ascii_lowercase().replace([' ', '\n', '\t'], "");
            let has_org = has_column(&tx, "reports", "org")?;
            let unique_scoped = normalized.contains("unique(org,repo,commit_sha)");
            if !has_org || !unique_scoped {
                let select_org = if has_org { "org" } else { "'default'" };
                tx.execute_batch(&format!(
                    "CREATE TABLE reports_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        org TEXT NOT NULL DEFAULT 'default',
                        repo TEXT NOT NULL,
                        commit_sha TEXT NOT NULL,
                        branch TEXT,
                        scanned_at TEXT NOT NULL,
                        report_json TEXT NOT NULL,
                        UNIQUE(org, repo, commit_sha)
                     );
                     INSERT OR IGNORE INTO reports_new(org, repo, commit_sha, branch, scanned_at, report_json)
                        SELECT {select_org}, repo, commit_sha, branch, scanned_at, report_json FROM reports;
                     DROP TABLE reports;
                     ALTER TABLE reports_new RENAME TO reports;"
                ))?;
            }
        }

        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS orgs (name TEXT PRIMARY KEY, created_at TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS repos (org TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, PRIMARY KEY(org, name));
             CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org TEXT NOT NULL DEFAULT 'default',
                repo TEXT NOT NULL,
                commit_sha TEXT NOT NULL,
                branch TEXT,
                scanned_at TEXT NOT NULL,
                report_json TEXT NOT NULL,
                UNIQUE(org, repo, commit_sha)
             );
             CREATE TABLE IF NOT EXISTS saml_configs (
                org TEXT PRIMARY KEY,
                idp_entity_id TEXT NOT NULL,
                idp_sso_url TEXT NOT NULL,
                sp_entity_id TEXT NOT NULL,
                certificate TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS tenant_tokens (
                token TEXT PRIMARY KEY,
                org TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'admin',
                created_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sso_configs (
                org TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                issuer TEXT NOT NULL,
                client_id TEXT NOT NULL,
                client_secret TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                scopes TEXT NOT NULL
             );",
        )?;
        if !has_column(&tx, "orgs", "tier")? {
            tx.execute(
                "ALTER TABLE orgs ADD COLUMN tier TEXT NOT NULL DEFAULT 'community'",
                [],
            )?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO orgs(name, created_at) VALUES ('default', ?1)",
            params![chrono::Utc::now().to_rfc3339()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn insert_report(
        &self,
        org: &str,
        repo: &str,
        commit: &str,
        branch: Option<&str>,
        report: &ScanReport,
    ) -> Result<i64, StorageError> {
        let json = serde_json::to_string(report)?;
        let now = chrono::Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO orgs(name, created_at) VALUES (?1, ?2)",
            params![org, now],
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO repos(org, name) VALUES (?1, ?2)",
            params![org, repo],
        )?;
        conn.execute(
            "INSERT INTO reports(org, repo, commit_sha, branch, scanned_at, report_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(org, repo, commit_sha) DO UPDATE SET
                branch = excluded.branch,
                scanned_at = excluded.scanned_at,
                report_json = excluded.report_json",
            params![org, repo, commit, branch, now, json],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// List repositories for exactly one organization. The nested report lookups are scoped by
    /// the repository's org so same-named repositories in other tenants cannot leak metadata.
    pub fn list_repos(&self, org: &str) -> Result<Vec<RepoSummary>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT r.name, r.org,
                    (SELECT commit_sha FROM reports WHERE repo = r.name AND org = r.org ORDER BY id DESC LIMIT 1),
                    (SELECT scanned_at FROM reports WHERE repo = r.name AND org = r.org ORDER BY id DESC LIMIT 1),
                    (SELECT report_json FROM reports WHERE repo = r.name AND org = r.org ORDER BY id DESC LIMIT 1),
                    (SELECT COUNT(*) FROM reports WHERE repo = r.name AND org = r.org)
             FROM repos r WHERE r.org = ?1 ORDER BY r.name",
        )?;
        let rows: Vec<RepoRow> = stmt
            .query_map(params![org], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::new();
        for r in rows {
            let (name, org, latest_commit, last_scanned_at, report_json, count) = r;
            let (total, critical, moderate) = match report_json {
                Some(j) => serde_json::from_str::<ScanReport>(&j)
                    .map(|rep| (rep.counts.total, rep.counts.critical, rep.counts.moderate))
                    .unwrap_or((0, 0, 0)),
                None => (0, 0, 0),
            };
            out.push(RepoSummary {
                org,
                name,
                latest_commit,
                last_scanned_at,
                total,
                critical,
                moderate,
                report_count: count as usize,
            });
        }
        Ok(out)
    }

    /// Aggregate view across every repository in one organization.
    pub fn org_overview(&self, org: &str) -> Result<OrgOverview, StorageError> {
        let repos = self.list_repos(org)?;
        let mut total_findings = 0;
        let mut critical = 0;
        let mut moderate = 0;
        for r in &repos {
            total_findings += r.total;
            critical += r.critical;
            moderate += r.moderate;
        }
        Ok(OrgOverview {
            org: org.to_string(),
            repo_count: repos.len(),
            total_findings,
            critical,
            moderate,
            repos,
        })
    }

    /// Aggregate all reports across every repo in an org (org-wide CBOM aggregation).
    pub fn org_aggregate(&self, org: &str) -> Result<Vec<ReportRow>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, repo, commit_sha, branch, scanned_at, report_json FROM reports WHERE org = ?1 ORDER BY repo, scanned_at",
        )?;
        let rows = stmt.query_map(params![org], |row| {
            let json: String = row.get(5)?;
            let report: ScanReport = serde_json::from_str(&json).map_err(|_| {
                rusqlite::Error::InvalidColumnType(
                    5,
                    "report_json".into(),
                    rusqlite::types::Type::Text,
                )
            })?;
            Ok(ReportRow {
                id: row.get(0)?,
                repo: row.get(1)?,
                commit: row.get(2)?,
                branch: row.get(3)?,
                scanned_at: row.get(4)?,
                report,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_repo(&self, org: &str, repo: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM reports WHERE org = ?1 AND repo = ?2",
            params![org, repo],
        )?;
        conn.execute(
            "DELETE FROM repos WHERE org = ?1 AND name = ?2",
            params![org, repo],
        )?;
        Ok(())
    }

    pub fn stats(&self) -> Result<(usize, usize, usize), StorageError> {
        let conn = self.conn.lock().unwrap();
        let orgs: usize = conn.query_row("SELECT COUNT(*) FROM orgs", [], |r| r.get(0))?;
        let repos: usize = conn.query_row("SELECT COUNT(*) FROM repos", [], |r| r.get(0))?;
        let reports: usize = conn.query_row("SELECT COUNT(*) FROM reports", [], |r| r.get(0))?;
        Ok((orgs, repos, reports))
    }

    pub fn list_orgs(&self) -> Result<Vec<OrgInfo>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT name, tier, created_at FROM orgs ORDER BY name")?;
        let rows = stmt.query_map([], |r| {
            Ok(OrgInfo {
                name: r.get(0)?,
                tier: r.get(1)?,
                created_at: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn save_saml_config(&self, cfg: &SamlConfig) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO saml_configs(org, idp_entity_id, idp_sso_url, sp_entity_id, certificate) VALUES (?1,?2,?3,?4,?5)",
            params![cfg.org, cfg.idp_entity_id, cfg.idp_sso_url, cfg.sp_entity_id, cfg.certificate],
        )?;
        Ok(())
    }

    pub fn get_saml_config(&self, org: &str) -> Result<SamlConfig, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT org, idp_entity_id, idp_sso_url, sp_entity_id, certificate FROM saml_configs WHERE org = ?1")?;
        let cfg = stmt.query_row(params![org], |r| {
            Ok(SamlConfig {
                org: r.get(0)?,
                idp_entity_id: r.get(1)?,
                idp_sso_url: r.get(2)?,
                sp_entity_id: r.get(3)?,
                certificate: r.get(4)?,
            })
        })?;
        Ok(cfg)
    }

    pub fn issue_tenant_token(&self, org: &str, role: &str) -> Result<String, StorageError> {
        let token = uuid::Uuid::new_v4().to_string();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO orgs(name, created_at) VALUES (?1, ?2)",
            params![org, chrono::Utc::now().to_rfc3339()],
        )?;
        conn.execute(
            "INSERT INTO tenant_tokens(token, org, role, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![token, org, role, chrono::Utc::now().to_rfc3339()],
        )?;
        Ok(token)
    }

    pub fn validate_tenant_token(&self, token: &str) -> Option<(String, String)> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT org, role FROM tenant_tokens WHERE token = ?1")
            .ok()?;
        stmt.query_row(params![token], |r| Ok((r.get(0)?, r.get(1)?)))
            .ok()
    }

    pub fn delete_org(&self, org: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM reports WHERE org = ?1", params![org])?;
        conn.execute("DELETE FROM repos WHERE org = ?1", params![org])?;
        conn.execute("DELETE FROM tenant_tokens WHERE org = ?1", params![org])?;
        conn.execute("DELETE FROM orgs WHERE name = ?1", params![org])?;
        Ok(())
    }

    pub fn set_org_tier(&self, org: &str, tier: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO orgs(name, created_at) VALUES (?1, ?2)",
            params![org, chrono::Utc::now().to_rfc3339()],
        )?;
        conn.execute(
            "UPDATE orgs SET tier = ?1 WHERE name = ?2",
            params![tier, org],
        )?;
        Ok(())
    }

    pub fn get_org_tier(&self, org: &str) -> Result<String, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT tier FROM orgs WHERE name = ?1")?;
        let tier: String = stmt.query_row(params![org], |r| r.get(0))?;
        Ok(tier)
    }

    pub fn save_sso_config(
        &self,
        cfg: &crate::dashboard::sso::SsoConfig,
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO sso_configs(org, provider, issuer, client_id, client_secret, redirect_uri, scopes) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![cfg.org, cfg.provider, cfg.issuer, cfg.client_id, cfg.client_secret, cfg.redirect_uri, cfg.scopes],
        )?;
        Ok(())
    }

    pub fn get_sso_config(
        &self,
        org: &str,
    ) -> Result<crate::dashboard::sso::SsoConfig, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT org, provider, issuer, client_id, client_secret, redirect_uri, scopes FROM sso_configs WHERE org = ?1")?;
        let cfg = stmt.query_row(params![org], |r| {
            Ok(crate::dashboard::sso::SsoConfig {
                org: r.get(0)?,
                provider: r.get(1)?,
                issuer: r.get(2)?,
                client_id: r.get(3)?,
                client_secret: r.get(4)?,
                redirect_uri: r.get(5)?,
                scopes: r.get(6)?,
            })
        })?;
        Ok(cfg)
    }

    pub fn list_reports(&self, org: &str, repo: &str) -> Result<Vec<ReportRow>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, repo, commit_sha, branch, scanned_at, report_json FROM reports WHERE org = ?1 AND repo = ?2 ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(rusqlite::params![org, repo], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (id, repo, commit, branch, scanned_at, report_json) = r?;
            let report: ScanReport = serde_json::from_str(&report_json)?;
            out.push(ReportRow {
                id,
                repo,
                commit,
                branch,
                scanned_at,
                report,
            });
        }
        Ok(out)
    }

    pub fn drift(
        &self,
        org: &str,
        repo: &str,
        from: Option<i64>,
        to: Option<i64>,
    ) -> Result<DriftResult, StorageError> {
        let reports = self.list_reports(org, repo)?;
        if reports.len() < 2 {
            return Err(StorageError::NotFound("need at least two reports".into()));
        }
        let to_report = match to {
            Some(id) => reports
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| StorageError::NotFound("to report not found".into()))?,
            None => reports[0].clone(),
        };
        let from_report = match from {
            Some(id) => reports
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| StorageError::NotFound("from report not found".into()))?,
            None => reports[1].clone(),
        };
        let comparison: Comparison = baseline::compare(&to_report.report, &from_report.report);
        let new_findings = comparison
            .new
            .iter()
            .map(|f| {
                format!(
                    "{}:{} {} {}",
                    f.file_path,
                    f.line_start,
                    f.risk.as_str(),
                    f.primitive
                )
            })
            .collect();
        Ok(DriftResult {
            from_commit: from_report.commit,
            to_commit: to_report.commit,
            resolved: comparison.resolved.len(),
            remaining: comparison.remaining.len(),
            new: comparison.new.len(),
            new_findings,
        })
    }

    pub fn search_findings(&self, org: &str, query: &str) -> Result<Vec<FindingHit>, StorageError> {
        let q = query.to_lowercase();
        let repos = self.list_repos(org)?;
        let mut hits = Vec::new();
        for r in repos {
            let reports = self.list_reports(org, &r.name)?;
            if let Some(latest) = reports.first() {
                for f in &latest.report.findings {
                    let haystack = format!(
                        "{} {} {} {}",
                        f.file_path, f.primitive, f.code_snippet, f.nist_replacement
                    )
                    .to_lowercase();
                    if q.is_empty() || haystack.contains(&q) {
                        hits.push(FindingHit {
                            repo: r.name.clone(),
                            file_path: f.file_path.clone(),
                            line_start: f.line_start,
                            primitive: f.primitive.clone(),
                            risk: f.risk.as_str().to_string(),
                            nist_replacement: f.nist_replacement.clone(),
                        });
                    }
                }
            }
        }
        Ok(hits)
    }

    pub fn remediation_plan(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Vec<RemediationItem>, StorageError> {
        let reports = self.list_reports(org, repo)?;
        let latest = reports
            .first()
            .ok_or_else(|| StorageError::NotFound("no reports".into()))?;
        Ok(latest
            .report
            .findings
            .iter()
            .map(|f| RemediationItem {
                file_path: f.file_path.clone(),
                line_start: f.line_start,
                primitive: f.primitive.clone(),
                risk: f.risk.as_str().to_string(),
                nist_replacement: f.nist_replacement.clone(),
                recommended_crate_or_pkg: f.recommended_crate_or_pkg.clone(),
            })
            .collect())
    }

    pub fn pr_template(&self, org: &str, repo: &str) -> Result<PrTemplate, StorageError> {
        let items = self.remediation_plan(org, repo)?;
        let mut body = String::from("## Post-quantum remediation\n\n");
        body.push_str("| File | Line | Primitive | NIST replacement |\n");
        body.push_str("|---|---|---|---|\n");
        for it in &items {
            body.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                it.file_path, it.line_start, it.primitive, it.nist_replacement
            ));
        }
        body.push_str("\nGenerated by pqc-guard.\n");
        Ok(PrTemplate {
            repo: repo.to_string(),
            title: format!("PQC remediation: {} findings in {}", items.len(), repo),
            body,
        })
    }

    pub fn workflow_template(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<WorkflowTemplate, StorageError> {
        let items = self.remediation_plan(org, repo).unwrap_or_default();
        let count = items.len();
        let yaml = format!(
            r#"name: pqc-guard remediation
on:
  schedule:
    - cron: '0 0 * * 1'
  workflow_dispatch:
jobs:
  remediate:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      pull-requests: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - name: Run pqc-guard
        uses: bigwalkdoe/pqc-guard@main
        with:
          path: .
          fail-on: never
          output: pqc-report.json
      - name: Open remediation PR ({count} findings)
        env:
          GH_TOKEN: ${{{{ secrets.GITHUB_TOKEN }}}}
        run: |
          gh pr create --title "PQC remediation: {count} findings in {repo}" --body-file <(cat <<'EOF'
          ## Post-quantum remediation

          Automated by pqc-guard. Findings: {count}.
          EOF
          ) || true
"#,
            count = count,
            repo = repo
        );
        let _ = (org,);
        Ok(WorkflowTemplate {
            repo: repo.to_string(),
            workflow: yaml,
        })
    }

    pub fn primitive_counts(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Vec<PrimitiveCount>, StorageError> {
        let reports = self.list_reports(org, repo)?;
        let latest = reports
            .first()
            .ok_or_else(|| StorageError::NotFound("no reports".into()))?;
        let mut map: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        for f in &latest.report.findings {
            *map.entry(f.primitive.clone()).or_insert(0) += 1;
        }
        Ok(map
            .into_iter()
            .map(|(k, v)| PrimitiveCount {
                primitive: k,
                count: v,
            })
            .collect())
    }

    pub fn top_findings(&self, org: &str, limit: usize) -> Result<Vec<TopFinding>, StorageError> {
        let repos = self.list_repos(org)?;
        let mut all = Vec::new();
        for r in repos {
            let reports = self.list_reports(org, &r.name)?;
            if let Some(latest) = reports.first() {
                for f in &latest.report.findings {
                    all.push(TopFinding {
                        repo: r.name.clone(),
                        file_path: f.file_path.clone(),
                        line_start: f.line_start,
                        primitive: f.primitive.clone(),
                        risk: f.risk.as_str().to_string(),
                        nist_replacement: f.nist_replacement.clone(),
                    });
                }
            }
        }
        // critical first
        all.sort_by(|a, b| b.risk.cmp(&a.risk));
        all.truncate(limit);
        Ok(all)
    }

    pub fn scan_history(
        &self,
        org: &str,
        limit: usize,
    ) -> Result<Vec<ScanHistoryEntry>, StorageError> {
        let repos = self.list_repos(org)?;
        let mut entries = Vec::new();
        for r in repos {
            let reports = self.list_reports(org, &r.name)?;
            for rep in reports {
                entries.push(ScanHistoryEntry {
                    repo: r.name.clone(),
                    commit: rep.commit,
                    scanned_at: rep.scanned_at,
                    total: rep.report.counts.total,
                    critical: rep.report.counts.critical,
                });
            }
        }
        entries.sort_by(|a, b| b.scanned_at.cmp(&a.scanned_at));
        entries.truncate(limit);
        Ok(entries)
    }

    pub fn timeline(&self, org: &str, repo: &str) -> Result<Vec<TimelinePoint>, StorageError> {
        let reports = self.list_reports(org, repo)?;
        // list_reports returns newest first; reverse to chronological.
        let mut pts: Vec<TimelinePoint> = reports
            .into_iter()
            .rev()
            .map(|r| TimelinePoint {
                commit: r.commit,
                scanned_at: r.scanned_at,
                total: r.report.counts.total,
                critical: r.report.counts.critical,
                moderate: r.report.counts.moderate,
            })
            .collect();
        let _ = &mut pts;
        Ok(pts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report(total: usize) -> ScanReport {
        serde_json::from_value(serde_json::json!({
            "root": ".",
            "files_scanned": 1,
            "files_skipped": 0,
            "findings": [],
            "warnings": [],
            "counts": {"total": total, "critical": 0, "moderate": 0, "by_language": {}}
        }))
        .unwrap()
    }

    fn temp_db() -> String {
        let path = std::env::temp_dir().join(format!(
            "pqc-guard-storage-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        path.display().to_string()
    }

    #[test]
    fn same_named_repositories_are_isolated_in_summaries_and_reports() {
        let storage = Storage::open_in_memory().unwrap();
        storage
            .insert_report("tenant-a", "shared", "a1", None, &sample_report(1))
            .unwrap();
        storage
            .insert_report("tenant-b", "shared", "b1", None, &sample_report(7))
            .unwrap();

        let a = storage.list_repos("tenant-a").unwrap();
        let b = storage.list_repos("tenant-b").unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert_eq!(a[0].name, "shared");
        assert_eq!(a[0].org, "tenant-a");
        assert_eq!(a[0].report_count, 1);
        assert_eq!(a[0].latest_commit.as_deref(), Some("a1"));
        assert_eq!(a[0].total, 1);
        assert_eq!(b[0].org, "tenant-b");
        assert_eq!(b[0].latest_commit.as_deref(), Some("b1"));
        assert_eq!(b[0].total, 7);

        assert_eq!(storage.list_reports("tenant-a", "shared").unwrap().len(), 1);
        assert_eq!(storage.list_reports("tenant-b", "shared").unwrap().len(), 1);
    }

    #[test]
    fn same_repo_and_commit_can_exist_in_two_tenants() {
        let storage = Storage::open_in_memory().unwrap();
        storage
            .insert_report("tenant-a", "shared", "same", None, &sample_report(1))
            .unwrap();
        storage
            .insert_report("tenant-b", "shared", "same", None, &sample_report(2))
            .unwrap();
        assert_eq!(storage.list_reports("tenant-a", "shared").unwrap().len(), 1);
        assert_eq!(storage.list_reports("tenant-b", "shared").unwrap().len(), 1);
    }

    #[test]
    fn legacy_database_migrates_to_tenant_scoped_constraints() {
        let path = temp_db();
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            let legacy_report = serde_json::to_string(&sample_report(0)).unwrap();
            conn.execute_batch(&format!(
                "CREATE TABLE orgs (name TEXT PRIMARY KEY, created_at TEXT NOT NULL);
                 CREATE TABLE repos (name TEXT PRIMARY KEY);
                 CREATE TABLE reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repo TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    branch TEXT,
                    scanned_at TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    UNIQUE(repo, commit_sha)
                 );
                 INSERT INTO orgs(name, created_at) VALUES ('default', 'then');
                 INSERT INTO repos(name) VALUES ('legacy');
                 INSERT INTO reports(repo, commit_sha, branch, scanned_at, report_json)
                    VALUES ('legacy', 'c1', 'main', 'then', '{legacy_report}');"
            ))
            .unwrap();
        }

        {
            let storage = Storage::open(&path).unwrap();
            let reports = storage.list_reports("default", "legacy").unwrap();
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].commit, "c1");
            storage
                .insert_report("tenant-b", "legacy", "c1", None, &sample_report(1))
                .unwrap();
            assert_eq!(storage.list_reports("tenant-b", "legacy").unwrap().len(), 1);
            assert_eq!(storage.list_repos("default").unwrap().len(), 1);
            assert_eq!(storage.list_repos("tenant-b").unwrap().len(), 1);
        }

        let conn = rusqlite::Connection::open(&path).unwrap();
        let sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='reports'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let normalized = sql.to_ascii_lowercase().replace([' ', '\n', '\t'], "");
        assert!(normalized.contains("unique(org,repo,commit_sha)"), "{sql}");
        let _ = std::fs::remove_file(&path);
    }
}
