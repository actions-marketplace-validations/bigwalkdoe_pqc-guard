//! GitHub REST client used by the automated PR remediation bot.
//!
//! All calls go through `reqwest` (async, tokio) against a configurable base URL,
//! so the same client targets `api.github.com` in production and a local fake
//! server in tests.

use std::fmt;

use base64::Engine;
use reqwest::Client;
use serde::{Deserialize, Serialize};

/// Errors returned by the GitHub client.
#[derive(Debug)]
pub struct GitHubError(pub String);

impl fmt::Display for GitHubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GitHub error: {}", self.0)
    }
}

impl std::error::Error for GitHubError {}

impl From<reqwest::Error> for GitHubError {
    fn from(e: reqwest::Error) -> Self {
        GitHubError(e.to_string())
    }
}

/// `POST /repos/{owner}/{repo}/git/refs` request body.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateRef {
    pub r#ref: String,
    pub sha: String,
}

/// Git commit author/committer.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Committer {
    pub name: String,
    pub email: String,
}

/// `PUT /repos/{owner}/{repo}/contents/{path}` request body.
///
/// `content` is base64-encoded file bytes, as required by the GitHub Contents API.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CommitFile {
    pub path: String,
    pub message: String,
    pub content: String,
    pub branch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub committer: Option<Committer>,
}

/// `POST /repos/{owner}/{repo}/pulls` request body.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreatePullRequest {
    pub title: String,
    pub body: String,
    pub head: String,
    pub base: String,
}

/// `POST /repos/{owner}/{repo}/pulls` response body.
#[derive(Clone, Debug, Deserialize)]
pub struct PullRequestResponse {
    pub html_url: String,
    pub number: u64,
}

/// A minimal GitHub REST client.
///
/// `base_url` is the GitHub API root (e.g. `https://api.github.com`). In tests it
/// points at a local fake server.
pub struct GitHubClient {
    client: Client,
    base_url: String,
    token: String,
    org: String,
    repo: String,
}

impl GitHubClient {
    pub fn new(base_url: &str, token: &str, org: &str, repo: &str) -> Result<Self, GitHubError> {
        let client = Client::builder()
            .user_agent("pqc-guard-remediation-bot")
            .build()?;
        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            token: token.to_string(),
            org: org.to_string(),
            repo: repo.to_string(),
        })
    }

    fn api_url(&self, path: &str) -> String {
        format!(
            "{}/repos/{}/{}/{}",
            self.base_url, self.org, self.repo, path
        )
    }

    async fn request_json<T>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<T, GitHubError>
    where
        T: serde::de::DeserializeOwned,
    {
        let mut req = self.client.request(method.clone(), self.api_url(path));
        req = req
            .bearer_auth(&self.token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(body) = body {
            req = req.json(body);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(GitHubError(format!(
                "{} {} failed: {} {}",
                method, path, status, text
            )));
        }
        serde_json::from_str(&text).map_err(|e| GitHubError(e.to_string()))
    }

    /// Resolve the SHA of the default branch (`main`).
    pub async fn get_default_branch_sha(&self) -> Result<String, GitHubError> {
        #[derive(Deserialize)]
        struct RefResponse {
            object: RefObject,
        }
        #[derive(Deserialize)]
        struct RefObject {
            sha: String,
        }
        let resp: RefResponse = self
            .request_json(reqwest::Method::GET, "git/ref/heads/main", None)
            .await?;
        Ok(resp.object.sha)
    }

    /// Resolve the SHA of an arbitrary ref (e.g. a branch).
    async fn get_ref_sha(&self, branch: &str) -> Option<String> {
        #[derive(Deserialize)]
        struct RefResponse {
            object: RefObject,
        }
        #[derive(Deserialize)]
        struct RefObject {
            sha: String,
        }
        self.request_json::<RefResponse>(
            reqwest::Method::GET,
            &format!("git/ref/heads/{branch}"),
            None,
        )
        .await
        .ok()
        .map(|r| r.object.sha)
    }

    /// Create a branch from `from` (e.g. `main`) by first resolving `from`'s SHA.
    pub async fn create_branch(&self, branch: &str, from: &str) -> Result<(), GitHubError> {
        let from_sha = self
            .get_ref_sha(from)
            .await
            .ok_or_else(|| GitHubError(format!("unknown source branch {from}")))?;
        let payload = CreateRef {
            r#ref: format!("refs/heads/{branch}"),
            sha: from_sha,
        };
        let value = serde_json::to_value(&payload).map_err(|e| GitHubError(e.to_string()))?;
        let _: serde_json::Value = self
            .request_json(reqwest::Method::POST, "git/refs", Some(&value))
            .await?;
        Ok(())
    }

    /// Get the base64-decoded content and SHA of a file at a given ref.
    pub async fn get_file(&self, path: &str, ref_: &str) -> Result<(String, String), GitHubError> {
        #[derive(Deserialize)]
        struct ContentResponse {
            content: String,
            encoding: String,
            sha: String,
        }
        let resp: ContentResponse = self
            .request_json(
                reqwest::Method::GET,
                &format!("contents/{path}?ref={ref_}"),
                None,
            )
            .await?;
        let decoded = match resp.encoding.as_str() {
            "base64" => base64::engine::general_purpose::STANDARD
                .decode(&resp.content)
                .ok(),
            _ => None,
        }
        .ok_or_else(|| GitHubError(format!("failed to decode content of {path}")))?;
        let content = String::from_utf8(decoded).map_err(|e| GitHubError(e.to_string()))?;
        Ok((content, resp.sha))
    }

    /// Create or update a file on `branch`. `content` is the raw (UTF-8) file
    /// content; it is base64-encoded before sending.
    pub async fn commit_file(
        &self,
        path: &str,
        content: &str,
        branch: &str,
        sha: Option<&str>,
    ) -> Result<(), GitHubError> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(content);
        let payload = CommitFile {
            path: path.to_string(),
            message: format!("pqc-guard: remediate {path}"),
            content: encoded,
            branch: branch.to_string(),
            sha: sha.map(String::from),
            committer: Some(Committer {
                name: "pqc-guard bot".to_string(),
                email: "pqc-guard@example.invalid".to_string(),
            }),
        };
        let value = serde_json::to_value(&payload).map_err(|e| GitHubError(e.to_string()))?;
        let _: serde_json::Value = self
            .request_json(
                reqwest::Method::PUT,
                &format!("contents/{path}"),
                Some(&value),
            )
            .await?;
        Ok(())
    }

    /// Open a pull request. Returns the created PR.
    pub async fn create_pull_request(
        &self,
        title: &str,
        body: &str,
        head: &str,
        base: &str,
    ) -> Result<PullRequestResponse, GitHubError> {
        let payload = CreatePullRequest {
            title: title.to_string(),
            body: body.to_string(),
            head: head.to_string(),
            base: base.to_string(),
        };
        let value = serde_json::to_value(&payload).map_err(|e| GitHubError(e.to_string()))?;
        self.request_json(reqwest::Method::POST, "pulls", Some(&value))
            .await
    }
}
