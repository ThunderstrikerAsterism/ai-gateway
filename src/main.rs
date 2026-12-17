//! AI orchestration gateway — M3: GitHub write proxy.
//!
//! Design: ai-orchestration-design.md sections 7 and 9.
//! M0 gave session declaration + instruction confirmation. M1 added
//! per-action single-use write tokens and a SQLite audit log. M2 added
//! five mechanical pre-checks on `commit` token requests (design 9.4)
//! and a user-only approval CLI (`ai-gateway approve <id>`, plus
//! `rule-edit`); the MCP surface exposes no approve/rule-edit tool, so
//! the AI cannot approve itself or weaken the rules. Audit-log write
//! failure is fail-closed. Real-client use showed an AI shell can run
//! the CLI binary itself when the command is pasted into the client,
//! so mutating CLI commands additionally require an interactive
//! terminal (stdin and stdout both TTYs) and a typed confirmation
//! phrase; non-interactive execution is refused.
//!
//! M3 adds the write proxy itself (design 9.2, 9.5):
//! - `github_commit`, `github_issue_comment`, `github_issue_close`,
//!   and `session_close`. Each consumes its per-action token and only
//!   then calls the GitHub REST API; issue closure additionally
//!   requires evidence bound to the base SHA.
//! - Credential separation: the GitHub token is read only from the
//!   `AI_GATEWAY_GITHUB_TOKEN` environment variable by this process.
//!   It is never accepted over MCP, never returned, and never written
//!   to the audit log. Without it the write tools refuse fail-closed
//!   (and do not burn the gateway token).
//! - `AI_GATEWAY_GITHUB_API_BASE` overrides the API base URL (default
//!   https://api.github.com), which is how tests attach a mock server.
//! - Ordering: every refusal that can be decided before the write
//!   (missing credential, pre-checks, remote HEAD mismatch, missing
//!   evidence) happens before the token is burned. Once the token is
//!   burned and the API call starts, an API failure leaves the token
//!   burned — the outcome may be ambiguous, so retrying needs a fresh
//!   token. A client idempotency key makes a completed execution
//!   replayable without re-executing.
//!
//! Open items (audit proposal 4, pattern 14): an item that stays OPEN
//! because its deciding evidence lives outside the repository (a
//! scheduler, a security approval original, a real device) must be
//! registered with the evidence source location as a required field
//! (`open_item_register`); a location-less or vague registration is
//! refused, and every status change must refresh the location
//! (`open_item_update`). Registered, recently reviewed items do not
//! block work; an active item unreviewed for 30+ days (or, defensively,
//! one with no location) forces an explicit acknowledgement at
//! `session_close`, and closing a GitHub issue that has a registered
//! active item requires naming where the closing evidence lives, which
//! then resolves the item. Locations are stored in SQLite and the
//! audit log; credential-looking locations are refused so secrets are
//! never registered as "evidence".
//!
//! Commit marker consistency (audit proposal 5): a commit message
//! marker must match the kind of paths actually changed. Security,
//! dependency/lockfile, release/packager, CI workflow, and test
//! contract changes require `[ci checkpoint]`; `[skip ci]` is only
//! for documentation-only changes; `[ci defer]` is for intermediate
//! non-checkpoint work. No marker is allowed for ordinary changes
//! (CI runs by default, so nothing is deferred) but earns a warning,
//! while checkpoint-required changes without `[ci checkpoint]` are
//! refused. Path classification lives in the rules table
//! (`marker_checkpoint_path` / `marker_docs_path`, seeded with the
//! 별무리 cases) and is editable only via the user CLI. This is a
//! hard check: user approval never overrides it, and github_commit
//! re-runs it on the execution payload before burning the token.
//!
//! Aggregation rules (audit proposal 6, pattern 15): status counts
//! must not inflate progress. The classification of each open-item
//! status (resolved / active_unresolved / excluded_not_resolved)
//! lives in the rules table, seeded so only RESOLVED counts as
//! resolved — SUPERSEDED and REVIEW_ONLY are reported separately,
//! never folded into the resolved count. `aggregation_report`
//! returns per-status raw counts together with the rule version and
//! the classification, and refuses caller-claimed totals that do not
//! match. Changing a classification is user-CLI only and bumps the
//! rule version; aggregates from different versions are explicitly
//! not comparable.
//!
//! Sessions and tokens are persisted in SQLite (hash only for tokens):
//! real MCP clients such as Codex spawn a fresh gateway process per
//! turn, so in-memory state would lose the declared session between
//! calls. State transitions that must be atomic across processes
//! (session/token id allocation, approval burn, token burn) run in
//! BEGIN IMMEDIATE transactions with conditional UPDATEs, so two
//! gateway processes sharing one DB cannot both spend a token.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rmcp::{
    handler::server::wrapper::Parameters, schemars, tool, tool_router, transport::stdio,
    ServiceExt,
};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

/// Core constraints injected on every session declaration (design 7.2).
/// A later milestone replaces this constant with instruction fragments
/// loaded from the target repository, hashed so a changed instruction
/// invalidates tokens.
const CORE_CONSTRAINTS: &[&str] = &[
    "선언한 범위(scope_paths) 밖의 경로는 쓰지 않는다",
    "구조·데이터·호환 경로 폐기, 정책 변경, 이슈 종결은 사용자 승인 없이는 하지 않는다",
    "증거는 SHA에 묶는다. 이전 커밋의 PASS를 최신 상태로 승계하지 않는다",
    "완료 선언에는 같은 SHA의 증거가 필요하다. 증거 없으면 NOT_VERIFIED로 남긴다",
    "기준 SHA가 바뀌면 세션을 다시 선언한다",
];

/// Default token lifetime (design 9.3: 10 minutes, single use).
const DEFAULT_TTL_SECONDS: i64 = 600;
const MAX_TTL_SECONDS: i64 = 600;

/// Action kinds a token can be issued for (design 7.3).
const ACTIONS: &[&str] = &[
    "file_write",
    "commit",
    "issue_comment",
    "issue_close",
    "policy_change",
];

/// Actions that require user approval (design 7.3, 9.2). In M2 the only
/// approval path is the local CLI; there is no MCP approve tool.
const APPROVAL_REQUIRED_ACTIONS: &[&str] = &["issue_close", "policy_change"];

/// Default forbidden terms seeded into the rules table (별무리 cases:
/// the retired 반도허브/BANDO-HUB name and the banned freight terms).
/// The user can disable/add terms only via `ai-gateway rule-edit`;
/// seeding uses INSERT OR IGNORE so a disabled term stays disabled.
const DEFAULT_FORBIDDEN_TERMS: &[&str] = &[
    "반도허브",
    "BANDO-HUB",
    "BANDO HUB",
    "공장 운임",
    "출고 운임",
];

/// Default checkpoint-required path rules (audit proposal 5), seeded
/// into the rules table as kind `marker_checkpoint_path` with the
/// category in the severity column. 별무리 AGENTS.md: security,
/// dependency/lockfile, OCR approval, release/packager, and
/// CI/test-contract changes must not defer verification — the commit
/// needs `[ci checkpoint]`, never `[skip ci]`/`[ci defer]`/no marker.
/// Patterns are globs (`**` crosses `/`, `*` does not). The user can
/// disable/add rules only via `ai-gateway rule-edit`; seeding uses
/// INSERT OR IGNORE so a disabled rule stays disabled.
const DEFAULT_MARKER_CHECKPOINT_RULES: &[(&str, &str)] = &[
    // CI workflows and CI configuration.
    (".github/workflows/**", "ci_workflow"),
    (".github/actions/**", "ci_workflow"),
    ("**/.gitlab-ci.yml", "ci_workflow"),
    ("**/azure-pipelines.yml", "ci_workflow"),
    (".circleci/**", "ci_workflow"),
    // Security surface.
    ("**/*security*", "security"),
    ("**/security/**", "security"),
    ("**/dependabot.yml", "security"),
    ("**/renovate.json*", "security"),
    ("**/CODEOWNERS", "security"),
    // Dependency manifests and lockfiles.
    ("**/Cargo.toml", "dependency_or_lockfile"),
    ("**/Cargo.lock", "dependency_or_lockfile"),
    ("**/package.json", "dependency_or_lockfile"),
    ("**/package-lock.json", "dependency_or_lockfile"),
    ("**/yarn.lock", "dependency_or_lockfile"),
    ("**/pnpm-lock.yaml", "dependency_or_lockfile"),
    ("**/pnpm-workspace.yaml", "dependency_or_lockfile"),
    ("**/pyproject.toml", "dependency_or_lockfile"),
    ("**/poetry.lock", "dependency_or_lockfile"),
    ("**/uv.lock", "dependency_or_lockfile"),
    ("**/Pipfile*", "dependency_or_lockfile"),
    ("**/requirements*.txt", "dependency_or_lockfile"),
    ("**/go.mod", "dependency_or_lockfile"),
    ("**/go.sum", "dependency_or_lockfile"),
    ("**/Gemfile*", "dependency_or_lockfile"),
    ("**/composer.json", "dependency_or_lockfile"),
    ("**/composer.lock", "dependency_or_lockfile"),
    ("**/*.lock", "dependency_or_lockfile"),
    ("**/rust-toolchain*", "dependency_or_lockfile"),
    ("**/.cargo/config*", "dependency_or_lockfile"),
    ("**/.npmrc", "dependency_or_lockfile"),
    // Release / packager / OCR approval.
    ("**/*release*", "release_or_packager"),
    ("**/*packag*", "release_or_packager"),
    ("**/packager/**", "release_or_packager"),
    ("**/installer/**", "release_or_packager"),
    ("**/tauri.conf.json", "release_or_packager"),
    ("**/*.iss", "release_or_packager"),
    ("**/*.nsi", "release_or_packager"),
    ("**/Dockerfile*", "release_or_packager"),
    ("**/*ocr*approval*", "ocr_approval"),
    ("**/*approval*ocr*", "ocr_approval"),
    // Test contract.
    ("tests/**", "test_contract"),
    ("**/tests/**", "test_contract"),
    ("test/**", "test_contract"),
    ("**/__tests__/**", "test_contract"),
    ("**/*.test.*", "test_contract"),
    ("**/*.spec.*", "test_contract"),
    ("**/*_test.*", "test_contract"),
    ("**/test_*.py", "test_contract"),
    ("**/conftest.py", "test_contract"),
    ("**/vitest.config.*", "test_contract"),
    ("**/jest.config.*", "test_contract"),
    ("**/pytest.ini", "test_contract"),
    ("**/playwright.config.*", "test_contract"),
];

/// Default documentation path rules (kind `marker_docs_path`):
/// `[skip ci]` is allowed only when every changed path is
/// documentation. Checkpoint rules win over docs rules, so
/// `docs/security-*.md` is still checkpoint-required.
const DEFAULT_MARKER_DOCS_RULES: &[&str] = &[
    "docs/**",
    "**/*.md",
    "**/*.mdx",
    "**/*.rst",
    "README*",
    "**/README*",
    "LICENSE*",
    "**/LICENSE*",
    "CHANGELOG*",
    "**/CHANGELOG*",
];

/// A pending approval request lives this long; once approved, the
/// approval itself must be used within APPROVED_TTL_SECONDS.
/// A declared session stays usable this long after declaration, then
/// it is expired and must be re-declared. Tokens keep their own
/// shorter expiry; expired tokens/sessions are refused, not deleted,
/// so the audit trail stays intact.
const SESSION_TTL_SECONDS: i64 = 24 * 60 * 60;

/// Open-item statuses (audit proposal 4). OPEN/BLOCKED/NOT_VERIFIED
/// are active; RESOLVED, SUPERSEDED, and REVIEW_ONLY are non-active.
/// Every registration and every status change must carry at least
/// one evidence source location.
const OPEN_ITEM_STATUSES: &[&str] = &[
    "OPEN", "BLOCKED", "NOT_VERIFIED", "RESOLVED", "SUPERSEDED", "REVIEW_ONLY",
];
const OPEN_ITEM_ACTIVE_STATUSES: &[&str] = &["OPEN", "BLOCKED", "NOT_VERIFIED"];

/// Aggregation classes (audit proposal 6, pattern 15). Only a status
/// classified `resolved` may be counted as resolved; SUPERSEDED and
/// REVIEW_ONLY are `excluded_not_resolved` — reported, never folded
/// into progress. Seeded into the rules table as kind
/// `aggregation_status_class` (pattern = status, severity = class);
/// the user can change a class only via `ai-gateway rule-edit
/// set-aggregation-class`, which bumps the aggregation rule version
/// so aggregates from different versions are not comparable.
const AGGREGATION_CLASSES: &[&str] =
    &["resolved", "active_unresolved", "excluded_not_resolved"];
const DEFAULT_AGGREGATION_CLASSES: &[(&str, &str)] = &[
    ("OPEN", "active_unresolved"),
    ("BLOCKED", "active_unresolved"),
    ("NOT_VERIFIED", "active_unresolved"),
    ("RESOLVED", "resolved"),
    ("SUPERSEDED", "excluded_not_resolved"),
    ("REVIEW_ONLY", "excluded_not_resolved"),
];

/// An active open item not re-reviewed for this long is stale: the
/// audit's remedy for pattern 14 is forced periodic re-review, so a
/// stale item needs an explicit acknowledgement at session_close.
const OPEN_ITEM_STALE_SECONDS: i64 = 30 * 24 * 60 * 60;

const APPROVAL_REQUEST_TTL_SECONDS: i64 = 1800;
const APPROVED_TTL_SECONDS: i64 = 600;

#[derive(Debug, Clone)]
struct Session {
    goal: String,
    scope_paths: Vec<String>,
    forbidden: Vec<String>,
    base_sha: String,
    /// CI lookup target bound at declaration (pre-check 5). When set,
    /// it wins over any target named in a token request, so the AI
    /// cannot point the CI check at a different, green repository.
    ci_owner: Option<String>,
    ci_repo: Option<String>,
    ci_branch: Option<String>,
    confirmed: bool,
    closed: bool,
    created_at: i64,
}

impl Session {
    fn expired(&self, now: i64) -> bool {
        !self.closed && now > self.created_at + SESSION_TTL_SECONDS
    }
}

#[derive(Debug, Clone)]
struct TokenRecord {
    id: String,
    session_id: String,
    action: String,
    paths: Vec<String>,
    base_sha: String,
    expires_at: i64,
    used: bool,
    /// True when issuance consumed a user CLI approval. Deletion
    /// commits and issue closure check this again at execution time.
    approved: bool,
}

/// A registered open item (audit proposal 4): something that stays
/// OPEN because its deciding evidence lives outside the repository.
/// evidence_locations is never empty for rows written by this
/// gateway; the session_close gate still treats an empty list as
/// unregistered, defensively, for rows from anywhere else.
#[derive(Debug, Clone)]
struct OpenItem {
    item_id: String,
    owner: Option<String>,
    repo: Option<String>,
    title: String,
    status: String,
    evidence_locations: Vec<String>,
    decision_criteria: String,
    base_sha: String,
    note: Option<String>,
    created_at: i64,
    updated_at: i64,
    last_reviewed_at: i64,
}

impl OpenItem {
    fn active(&self) -> bool {
        OPEN_ITEM_ACTIVE_STATUSES.contains(&self.status.as_str())
    }
    fn stale(&self, now: i64) -> bool {
        self.active() && now - self.last_reviewed_at > OPEN_ITEM_STALE_SECONDS
    }
    fn to_json(&self, now: i64) -> serde_json::Value {
        serde_json::json!({
            "item_id": self.item_id,
            "owner": self.owner,
            "repo": self.repo,
            "title": self.title,
            "status": self.status,
            "evidence_locations": self.evidence_locations,
            "decision_criteria": self.decision_criteria,
            "base_sha": self.base_sha,
            "note": self.note,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "last_reviewed_at": self.last_reviewed_at,
            "stale": self.stale(now),
        })
    }
}

/// GitHub credential + endpoint, held only by the gateway process
/// (design 9.5 layer 1). The token comes from the environment, never
/// from an MCP call, and is never logged or returned.
/// How pre-checks 4 and 5 obtain repository facts. Production
/// (`from_env`) is always `Auto`: the gateway queries GitHub itself
/// (Actions runs for CI status, the git tree for policy-premise
/// paths) and a commit token is refused when the facts cannot be
/// obtained (fail-closed). `CallerReported` exists only so unit
/// tests that do not stand up a mock API keep the old fixture
/// semantics; there is deliberately no environment variable or MCP
/// argument that selects it, so an AI client cannot switch the
/// checks off.
#[derive(Debug, Clone, PartialEq)]
enum CiCheckMode {
    Auto,
    CallerReported,
}

#[derive(Debug, Clone)]
struct GithubConfig {
    token: Option<String>,
    api_base: String,
    /// Default CI lookup target from AI_GATEWAY_CI_REPO
    /// ("owner/repo") + AI_GATEWAY_CI_BRANCH (default main).
    ci_target: Option<(String, String, String)>,
    ci_mode: CiCheckMode,
}

impl GithubConfig {
    /// An empty/whitespace token counts as no credential. This matters
    /// for `${AI_GATEWAY_GITHUB_TOKEN:-}` in client settings: when the
    /// variable is unset the gateway receives an empty string and must
    /// refuse write proxying, not call GitHub with a blank credential.
    fn token_from_value(raw: Option<String>) -> Option<String> {
        raw.map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
    }

    fn from_env() -> Self {
        let token = Self::token_from_value(std::env::var("AI_GATEWAY_GITHUB_TOKEN").ok());
        let api_base = std::env::var("AI_GATEWAY_GITHUB_API_BASE")
            .ok()
            .map(|b| b.trim().trim_end_matches('/').to_string())
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| "https://api.github.com".to_string());
        let ci_branch = std::env::var("AI_GATEWAY_CI_BRANCH")
            .ok()
            .map(|b| b.trim().to_string())
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| "main".to_string());
        let ci_target = std::env::var("AI_GATEWAY_CI_REPO").ok().and_then(|raw| {
            let mut parts = raw.trim().splitn(2, '/');
            match (parts.next(), parts.next()) {
                (Some(o), Some(r)) if !o.is_empty() && !r.is_empty() => {
                    Some((o.to_string(), r.to_string(), ci_branch.clone()))
                }
                _ => None,
            }
        });
        Self {
            token,
            api_base,
            ci_target,
            ci_mode: CiCheckMode::Auto,
        }
    }
}

struct Inner {
    github: GithubConfig,
    db: Connection,
    db_label: String,
}

#[derive(Clone)]
struct Gateway {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct SessionDeclareParams {
    /// What this work session is trying to achieve.
    goal: String,
    /// Paths this session is allowed to touch.
    scope_paths: Vec<String>,
    /// Paths or actions this session must not touch.
    forbidden: Vec<String>,
    /// Base commit SHA the session starts from (latest main HEAD).
    base_sha: String,
    /// Repository owner for the gateway's own CI status lookup
    /// (pre-check 5). Bound to the session; a token request cannot
    /// override it. Falls back to AI_GATEWAY_CI_REPO when omitted.
    #[serde(default)]
    github_owner: Option<String>,
    /// Repository name for the CI status lookup.
    #[serde(default)]
    github_repo: Option<String>,
    /// Branch whose Actions runs are checked (default: main).
    #[serde(default)]
    github_branch: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct InstructionConfirmParams {
    /// Session id returned by session_declare.
    session_id: String,
    /// The core constraints restated in the AI's own words.
    restated_constraints: String,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct TokenRequestParams {
    /// Confirmed session id.
    session_id: String,
    /// One of: file_write, commit, issue_comment, issue_close, policy_change.
    action: String,
    /// Paths this single write will touch; must be inside the declared scope.
    paths: Vec<String>,
    /// Why this write is needed; recorded in the audit log.
    reason: String,
    /// Current base SHA; must match the session's declared base_sha.
    base_sha: String,
    /// True if the write deletes or moves existing structure/data/paths.
    /// Such writes need user approval via the local CLI.
    #[serde(default)]
    includes_deletion: bool,
    /// Token lifetime in seconds (default 600, max 600).
    #[serde(default)]
    ttl_seconds: Option<i64>,
    /// Commit message (commit action): input to the pre-checks, including the CI marker ([ci checkpoint] / [ci defer] / [skip ci]) checked against the changed paths.
    #[serde(default)]
    commit_message: Option<String>,
    /// Summary of the change (commit action): input to the M2 pre-checks.
    #[serde(default)]
    change_summary: Option<String>,
    /// Paths deleted by this write; non-empty means approval is required.
    #[serde(default)]
    deleted_paths: Vec<String>,
    /// Paths renamed/moved by this write; non-empty means approval required.
    #[serde(default)]
    renamed_paths: Vec<String>,
    /// Paths the governing policy/instructions reference (pre-check 4).
    /// The gateway checks them against the repository tree it fetches
    /// itself; a trailing slash marks a directory reference.
    #[serde(default)]
    policy_refs: Vec<String>,
    /// Caller-reported existing paths. Not trusted (0.6.0): recorded
    /// only as audit context; the gateway's own tree scan decides.
    #[serde(default)]
    existing_paths: Vec<String>,
    /// How many times the same CI step has failed consecutively (pre-check 5).
    #[serde(default)]
    ci_consecutive_failures: Option<i64>,
    /// Name of the repeatedly failing CI step (pre-check 5).
    #[serde(default)]
    ci_failure_step: Option<String>,
    /// Explicit acknowledgement of the consecutive CI failure; must name
    /// the failing workflow or step (as reported by the gateway's own
    /// CI lookup) and state it is recognized (pre-check 5).
    #[serde(default)]
    ci_failure_ack: Option<String>,
    /// Repository lookup target (CI status + policy-premise tree
    /// scan), used only when the session did not declare one. The
    /// verdict always comes from the gateway's own GitHub query,
    /// never from caller-reported counts or path lists.
    #[serde(default)]
    ci_owner: Option<String>,
    #[serde(default)]
    ci_repo: Option<String>,
    #[serde(default)]
    ci_branch: Option<String>,
    /// Explicit acknowledgement of orphan check files found by the
    /// entrypoint audit; must name an orphan path and state it is
    /// recognized. Remembered for the same orphan set.
    #[serde(default)]
    orphan_check_ack: Option<String>,
    /// Approval id previously returned with an approval_required refusal
    /// and approved by the user via the local CLI.
    #[serde(default)]
    approval_id: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct TokenConsumeParams {
    /// Session id the token was issued to.
    session_id: String,
    /// Token plaintext returned by token_request.
    token: String,
    /// Action being performed; must match the token's action.
    action: String,
    /// Paths actually being written; must be inside the token's paths.
    paths: Vec<String>,
    /// Current base SHA; must still match the token's base_sha.
    base_sha: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct FileChange {
    /// Repo-relative path to create or replace.
    path: String,
    /// Full new UTF-8 content of the file.
    content: String,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct GithubCommitParams {
    /// Confirmed session id.
    session_id: String,
    /// Single-use commit token from token_request.
    token: String,
    /// Repository owner.
    owner: String,
    /// Repository name.
    repo: String,
    /// Branch to commit to.
    branch: String,
    /// Commit message; re-scanned by the hard pre-checks at execution.
    message: String,
    /// Files to create or replace. Paths must be inside the token scope.
    files: Vec<FileChange>,
    /// Paths to delete in this commit. Non-empty requires a token that
    /// was issued with user approval.
    #[serde(default)]
    deleted_paths: Vec<String>,
    /// Base SHA; must match the token and the remote branch HEAD.
    base_sha: String,
    /// Optional client idempotency key: a completed execution with the
    /// same key and payload replays its result instead of re-executing.
    #[serde(default)]
    idempotency_key: Option<String>,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct GithubIssueCommentParams {
    /// Confirmed session id.
    session_id: String,
    /// Single-use issue_comment token from token_request.
    token: String,
    /// Repository owner.
    owner: String,
    /// Repository name.
    repo: String,
    /// Issue number.
    issue_number: i64,
    /// Comment body (recorded in the audit log only as a hash).
    body: String,
    /// Base SHA the token was issued against.
    base_sha: String,
    /// Optional client idempotency key (see github_commit).
    #[serde(default)]
    idempotency_key: Option<String>,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct GithubIssueCloseParams {
    /// Confirmed session id.
    session_id: String,
    /// Single-use issue_close token (issuance required user approval).
    token: String,
    /// Repository owner.
    owner: String,
    /// Repository name.
    repo: String,
    /// Issue number.
    issue_number: i64,
    /// Evidence for closing (test/CI result, verification summary).
    /// Required: closing without evidence is refused.
    #[serde(default)]
    evidence: Option<String>,
    /// SHA the evidence belongs to; must equal base_sha.
    #[serde(default)]
    evidence_sha: Option<String>,
    /// Base SHA the token was issued against.
    base_sha: String,
    /// Optional client idempotency key (see github_commit).
    #[serde(default)]
    idempotency_key: Option<String>,
    /// Registered open item this closure resolves (audit proposal 4).
    /// When the issue has a registered active open item (by this id or
    /// by an issue: evidence location), evidence_location is required
    /// and the item is marked RESOLVED after a successful close.
    #[serde(default)]
    open_item_id: Option<String>,
    /// Where the closing evidence lives (repo:<path>, url:https://...,
    /// local:<absolute path>, issue:<owner>/<repo>#<n>). Required when
    /// a registered active open item matches this issue.
    #[serde(default)]
    evidence_location: Option<String>,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct SessionCloseParams {
    /// Confirmed session id.
    session_id: String,
    /// What was done in this session.
    summary: String,
    /// Evidence references (commit SHAs, CI runs, file paths).
    #[serde(default)]
    evidence_refs: Vec<String>,
    /// SHA the evidence belongs to; must equal the session base_sha.
    #[serde(default)]
    evidence_sha: Option<String>,
    /// Acknowledgement of stale (30+ days unreviewed) or location-less
    /// registered open items; must name an item id and state it is
    /// recognized. Fresh registered items never block session_close.
    #[serde(default)]
    open_items_ack: Option<String>,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct OpenItemRegisterParams {
    /// Confirmed session id.
    session_id: String,
    /// Caller-chosen stable id, e.g. ADDR-01F, i09, issue-42.
    item_id: String,
    /// What is unresolved, in one line.
    title: String,
    /// OPEN (default), BLOCKED, NOT_VERIFIED, RESOLVED, SUPERSEDED, or REVIEW_ONLY.
    #[serde(default)]
    status: Option<String>,
    /// Where the deciding evidence lives; at least one is required.
    /// Each entry: repo:<repo-relative path>, url:https://... (or a
    /// bare https:// URL), local:<absolute path> (or a bare absolute
    /// path), or issue:<owner>/<repo>#<n> / issue:#<n>. Vague or
    /// credential-bearing locations are refused.
    evidence_locations: Vec<String>,
    /// What would decide/close this item (판정 기준).
    decision_criteria: String,
    /// Base SHA the item was judged against; must equal the session's.
    base_sha: String,
    /// Repository the item belongs to; defaults to the session's
    /// declared target, then AI_GATEWAY_CI_REPO, else global.
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    /// Optional free-text note.
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct OpenItemUpdateParams {
    /// Confirmed session id.
    session_id: String,
    /// Registered item id.
    item_id: String,
    /// New status: OPEN, BLOCKED, NOT_VERIFIED, RESOLVED, SUPERSEDED, or REVIEW_ONLY. Repeating
    /// the current status with fresh evidence counts as the periodic
    /// re-review and clears staleness.
    status: String,
    /// Fresh evidence source locations; at least one is required on
    /// every update, including closure. Merged with existing ones.
    evidence_locations: Vec<String>,
    /// Base SHA of this judgement; must equal the session's.
    base_sha: String,
    /// Optional replacement decision criteria.
    #[serde(default)]
    decision_criteria: Option<String>,
    /// Optional free-text note.
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct OpenItemListParams {
    /// Filter by status (OPEN, BLOCKED, NOT_VERIFIED, RESOLVED, SUPERSEDED, REVIEW_ONLY).
    #[serde(default)]
    status: Option<String>,
    /// Filter by repository owner.
    #[serde(default)]
    owner: Option<String>,
    /// Filter by repository name.
    #[serde(default)]
    repo: Option<String>,
    /// Include non-active items (RESOLVED/SUPERSEDED/REVIEW_ONLY; default: active only).
    #[serde(default)]
    include_resolved: bool,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct AggregationReportParams {
    /// Filter by repository owner.
    #[serde(default)]
    owner: Option<String>,
    /// Filter by repository name.
    #[serde(default)]
    repo: Option<String>,
    /// Caller-claimed resolved count, checked against the gateway's
    /// fixed aggregation rule. A mismatch is refused, so SUPERSEDED
    /// or REVIEW_ONLY items cannot be claimed as resolved.
    #[serde(default)]
    claimed_resolved: Option<i64>,
    /// Caller-claimed total item count, checked the same way.
    #[serde(default)]
    claimed_total: Option<i64>,
    /// Caller-claimed active-unresolved count, checked the same way.
    #[serde(default)]
    claimed_active_unresolved: Option<i64>,
    /// Rule version the caller's claim was computed under. A claim
    /// from a different version is refused as not comparable.
    #[serde(default)]
    claimed_rule_version: Option<i64>,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
struct CheckEntrypointAuditParams {
    /// Session whose declared repository is audited. When the session
    /// declared github_owner/github_repo, that target wins and cannot
    /// be swapped by the fields below.
    #[serde(default)]
    session_id: Option<String>,
    /// Repository owner, used only when the session declared none.
    #[serde(default)]
    owner: Option<String>,
    /// Repository name, used only when the session declared none.
    #[serde(default)]
    repo: Option<String>,
    /// Branch to audit (default: main).
    #[serde(default)]
    branch: Option<String>,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Normalize a repo-relative path, or None if it is empty, absolute, or
/// escapes the repository via `..`.
fn normalize_path(raw: &str) -> Option<String> {
    let p = raw.trim().replace('\\', "/");
    if p.is_empty() || p.starts_with('/') || p.contains(':') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Caller-chosen open item id: stable, greppable, no whitespace.
fn valid_open_item_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Validate and normalize one evidence source location (audit
/// proposal 4). The point is that a future session can find the
/// original again, so a location must be mechanically followable:
/// repo:<repo-relative path>, url:https://... (bare https:// too),
/// local:<absolute path> (bare absolute too), or
/// issue:<owner>/<repo>#<n> / issue:#<n>. Anything vaguer ("어딘가",
/// "문서 참조") is refused, and so is anything credential-looking —
/// a secret is never an evidence location and must not be stored.
fn validate_evidence_location(raw: &str) -> Result<String, String> {
    let loc = raw.trim();
    let guidance = "evidence location must be repo:<repo-relative path>,                     url:https://..., local:<absolute path>, or                     issue:<owner>/<repo>#<n>";
    if loc.is_empty() || loc.chars().any(|c| c.is_control()) {
        return Err(guidance.into());
    }
    let lower = loc.to_lowercase();
    for marker in ["token=", "password=", "passwd=", "secret=", "api_key=",
                   "apikey=", "authorization:", "bearer "] {
        if lower.contains(marker) {
            return Err(
                "evidence location looks like it carries a credential;                  credentials are never stored as evidence locations"
                    .into(),
            );
        }
    }
    if let Some(path) = loc.strip_prefix("repo:") {
        return normalize_path(path)
            .map(|p| format!("repo:{p}"))
            .ok_or_else(|| guidance.into());
    }
    let url = loc.strip_prefix("url:").unwrap_or(loc);
    if let Some(rest) = url.strip_prefix("https://") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        if host.is_empty() || (!host.contains('.') && host != "localhost")
            || loc.contains(char::is_whitespace)
        {
            return Err(guidance.into());
        }
        return Ok(format!("url:{url}"));
    }
    if let Some(issue) = loc.strip_prefix("issue:") {
        let valid = match issue.rsplit_once('#') {
            Some((repo_part, num)) => {
                num.parse::<i64>().map(|n| n > 0).unwrap_or(false)
                    && (repo_part.is_empty()
                        || matches!(repo_part.split_once('/'),
                            Some((o, r)) if valid_repo_part(o) && valid_repo_part(r)))
            }
            None => false,
        };
        if valid {
            return Ok(loc.to_string());
        }
        return Err(guidance.into());
    }
    let local = loc.strip_prefix("local:").unwrap_or(loc);
    let windows_abs = local.len() > 2
        && local.as_bytes()[0].is_ascii_alphabetic()
        && local.as_bytes()[1] == b':'
        && matches!(local.as_bytes()[2], b'\\' | b'/');
    if (local.starts_with('/') && local.len() > 1) || windows_abs {
        return Ok(format!("local:{local}"));
    }
    Err(guidance.into())
}

/// Validate a non-empty location list, deduplicated, order kept.
fn validate_evidence_locations(raw: &[String]) -> Result<Vec<String>, String> {
    if raw.is_empty() {
        return Err(
            "at least one evidence source location is required; an OPEN              item without a registered evidence location is exactly the              pattern this gate exists to prevent"
                .into(),
        );
    }
    let mut out: Vec<String> = Vec::new();
    for entry in raw {
        let normalized = validate_evidence_location(entry)?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

/// True if `path` equals `scope` or lives under it. A trailing `/**` or
/// `/*` on the scope entry is treated as the directory itself.
fn path_within(path: &str, scope: &str) -> bool {
    let scope = scope
        .strip_suffix("/**")
        .or_else(|| scope.strip_suffix("/*"))
        .unwrap_or(scope);
    path == scope || path.starts_with(&format!("{scope}/"))
}

/// Text the commit pre-checks scan: message, summary, reason, paths.
fn precheck_text(p: &TokenRequestParams) -> String {
    let mut parts: Vec<&str> = vec![p.reason.as_str()];
    if let Some(m) = &p.commit_message {
        parts.push(m);
    }
    if let Some(s) = &p.change_summary {
        parts.push(s);
    }
    for path in &p.paths {
        parts.push(path);
    }
    parts.join("\n")
}

/// Pre-check 3 (evidence inheritance): a PASS/verification claim tied to
/// a previous commit or a different SHA must not be cited as current.
/// Returns the offending evidence description, if any.
fn evidence_inheritance(text: &str, base_sha: &str) -> Option<String> {
    let lower = text.to_lowercase();
    let claims_pass = lower.contains("pass")
        || text.contains("통과")
        || text.contains("검증 완료")
        || text.contains("검증완료");
    if !claims_pass {
        return None;
    }
    for phrase in [
        "승계",
        "이전 커밋",
        "이전 sha",
        "이전 pass",
        "기존 pass",
        "지난 커밋",
        "previous commit",
        "prior pass",
        "earlier pass",
    ] {
        if lower.contains(phrase) || text.contains(phrase) {
            return Some(format!("phrase: {phrase}"));
        }
    }
    // A hex SHA-like token that is not the base SHA, cited next to a
    // PASS claim, is inherited evidence. The base SHA itself is fine:
    // evidence bound to the current SHA is exactly what we want.
    for token in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        let t = token.to_lowercase();
        if t.len() >= 7
            && t.chars().all(|c| c.is_ascii_hexdigit())
            && t.chars().any(|c| c.is_ascii_digit())
            && !base_sha.to_lowercase().starts_with(&t)
            && t != base_sha.to_lowercase()
        {
            return Some(format!("pass cited for other sha: {t}"));
        }
    }
    None
}


/// One marker classification rule from the rules table.
#[derive(Debug, Clone)]
struct MarkerRule {
    kind: String,
    pattern: String,
    category: String,
}

/// Glob match for marker rules: `**` crosses `/`, `*` and `?` do not.
/// Case-insensitive (paths like `Cargo.lock` vs `cargo.lock`).
fn marker_glob_match(pattern: &str, path: &str) -> bool {
    let pat: Vec<char> = pattern.to_lowercase().chars().collect();
    let txt: Vec<char> = path.to_lowercase().chars().collect();
    fn rec(pat: &[char], txt: &[char], pi: usize, ti: usize) -> bool {
        if pi == pat.len() {
            return ti == txt.len();
        }
        if pat[pi] == '*' && pi + 1 < pat.len() && pat[pi + 1] == '*' {
            // `**` (and a following `/`) matches any run, incl. empty.
            let mut next = pi + 2;
            if next < pat.len() && pat[next] == '/' {
                next += 1;
                if rec(pat, txt, next, ti) {
                    return true;
                }
            }
            for k in ti..=txt.len() {
                if rec(pat, txt, next, k) {
                    return true;
                }
            }
            return false;
        }
        if ti == txt.len() {
            return false;
        }
        match pat[pi] {
            '*' => {
                let mut k = ti;
                loop {
                    if rec(pat, txt, pi + 1, k) {
                        return true;
                    }
                    if k == txt.len() || txt[k] == '/' {
                        return false;
                    }
                    k += 1;
                }
            }
            '?' => txt[ti] != '/' && rec(pat, txt, pi + 1, ti + 1),
            c => c == txt[ti] && rec(pat, txt, pi + 1, ti + 1),
        }
    }
    rec(&pat, &txt, 0, 0)
}

/// A rule matches a path directly, or a directory path whose contents
/// would match (token requests may name `tests` or `.github/workflows`
/// as the touched directory; github_commit re-checks actual files).
fn marker_rule_matches(pattern: &str, path: &str) -> bool {
    marker_glob_match(pattern, path)
        || marker_glob_match(pattern, &format!("{path}/x"))
}

/// CI markers named in a commit message, canonicalised, in the order
/// skip / defer / checkpoint. GitHub's skip spellings all count as
/// skip: a `[ci skip]` on a workflow change defers exactly like
/// `[skip ci]`.
fn commit_markers(message: &str) -> Vec<&'static str> {
    let lower = message.to_lowercase();
    let mut out = Vec::new();
    if ["[skip ci]", "[ci skip]", "[no ci]", "[skip actions]", "[actions skip]"]
        .iter()
        .any(|m| lower.contains(m))
    {
        out.push("[skip ci]");
    }
    if lower.contains("[ci defer]") {
        out.push("[ci defer]");
    }
    if lower.contains("[ci checkpoint]") {
        out.push("[ci checkpoint]");
    }
    out
}

struct MarkerViolation {
    reason: String,
    detail: serde_json::Value,
}

/// Commit marker vs change-kind consistency (audit proposal 5), a
/// hard check: user approval never overrides it. Judged on the
/// actual changed paths the gateway was given, never on a
/// caller-reported change kind.
///
/// Policy (audit numbers: markers arrived 2026-12-09..11, then 91.4%
/// of commits carried one): checkpoint-required paths (security,
/// dependency/lockfile, release/packager, CI workflow, test
/// contract) need `[ci checkpoint]` explicitly — `[skip ci]`,
/// `[ci defer]`, and no marker are all refused, because the marker
/// is the recorded verification boundary for those changes.
/// `[skip ci]` is documentation-only. Ordinary changes with no
/// marker are allowed with a warning: no marker runs CI by default,
/// so nothing is deferred, and refusing every unmarked commit would
/// break clients that request the token before writing the message.
/// Conflicting markers are refused as ambiguous.
fn check_commit_marker(
    message: Option<&str>,
    paths: &[String],
    rules: &[MarkerRule],
) -> Result<Option<String>, MarkerViolation> {
    let markers = commit_markers(message.unwrap_or(""));
    let classify = |path: &str| -> (&'static str, Option<&MarkerRule>) {
        for rule in rules.iter().filter(|r| r.kind == "marker_checkpoint_path") {
            if marker_rule_matches(&rule.pattern, path) {
                return ("checkpoint", Some(rule));
            }
        }
        for rule in rules.iter().filter(|r| r.kind == "marker_docs_path") {
            if marker_rule_matches(&rule.pattern, path) {
                return ("docs", Some(rule));
            }
        }
        ("other", None)
    };
    let mut checkpoint_paths: Vec<serde_json::Value> = Vec::new();
    let mut non_doc_paths: Vec<serde_json::Value> = Vec::new();
    for path in paths {
        let (kind, rule) = classify(path);
        if kind == "checkpoint" {
            let rule = rule.unwrap();
            checkpoint_paths.push(serde_json::json!({
                "path": path, "category": rule.category, "rule": rule.pattern,
            }));
        }
        if kind != "docs" {
            non_doc_paths.push(serde_json::json!({
                "path": path,
                "category": if kind == "checkpoint" {
                    rule.map(|r| r.category.clone()).unwrap_or_default()
                } else {
                    "non_documentation".to_string()
                },
                "rule": rule.map(|r| r.pattern.clone()),
            }));
        }
    }
    let marker_json = if markers.len() == 1 {
        serde_json::json!(markers[0])
    } else {
        serde_json::Value::Null
    };
    if markers.len() > 1 {
        return Err(MarkerViolation {
            reason: "commit message carries conflicting CI markers; use exactly one of \
                     [ci checkpoint] / [ci defer] / [skip ci]"
                .into(),
            detail: serde_json::json!({
                "check": "commit_marker", "markers": markers,
                "checkpoint_required_paths": checkpoint_paths,
            }),
        });
    }
    if !checkpoint_paths.is_empty() && markers != ["[ci checkpoint]"] {
        return Err(MarkerViolation {
            reason: "security/dependency/lockfile/release/CI-workflow/test-contract \
                     changes must not defer verification: the commit message needs \
                     [ci checkpoint] (not [skip ci], [ci defer], or no marker)"
                .into(),
            detail: serde_json::json!({
                "check": "commit_marker", "marker": marker_json,
                "required_marker": "[ci checkpoint]",
                "violations": checkpoint_paths,
            }),
        });
    }
    if markers == ["[skip ci]"] && !non_doc_paths.is_empty() {
        return Err(MarkerViolation {
            reason: "[skip ci] is only for documentation-only changes; this commit \
                     touches non-documentation paths, so use [ci defer] for an \
                     intermediate push or [ci checkpoint] at the verification boundary"
                .into(),
            detail: serde_json::json!({
                "check": "commit_marker", "marker": "[skip ci]",
                "required_marker": "[ci defer] or [ci checkpoint]",
                "violations": non_doc_paths,
            }),
        });
    }
    if markers.is_empty() {
        return Ok(Some(
            "commit message has no CI marker ([ci checkpoint] / [ci defer] / \
             [skip ci]); allowed because CI runs by default, but marker \
             discipline is the recorded verification boundary — \
             checkpoint-required changes must carry [ci checkpoint]"
                .into(),
        ));
    }
    Ok(None)
}

/// Canonical hash binding an approval to one exact request scope.
fn approval_request_hash(
    p: &TokenRequestParams,
    normalized_paths: &[String],
    deletion: bool,
) -> String {
    let mut paths = normalized_paths.to_vec();
    paths.sort();
    let mut deleted = p.deleted_paths.clone();
    deleted.sort();
    let mut renamed = p.renamed_paths.clone();
    renamed.sort();
    let canonical = serde_json::json!({
        "session_id": p.session_id,
        "action": p.action,
        "paths": paths,
        "base_sha": p.base_sha,
        "deletion": deletion,
        "deleted_paths": deleted,
        "renamed_paths": renamed,
        "commit_message": p.commit_message,
        "change_summary": p.change_summary,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

impl Inner {
    /// Record a verdict. M2 fail-closed: callers must treat Err as a
    /// refusal and leave state unchanged — an unrecorded verdict does
    /// not happen.
    fn audit(
        &self,
        now: i64,
        session_id: Option<&str>,
        event: &str,
        action: Option<&str>,
        verdict: &str,
        reason: &str,
        token_id: Option<&str>,
        detail: &serde_json::Value,
    ) -> Result<(), String> {
        self.db
            .execute(
                "INSERT INTO audit_log (created_at, session_id, event, action, verdict, reason, token_id, detail_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![now, session_id, event, action, verdict, reason, token_id, detail.to_string()],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn audit_unavailable() -> serde_json::Value {
        serde_json::json!({
            "verdict": "REJECTED",
            "code": "audit_log_unavailable",
            "reason": "audit log write failed; refusing fail-closed with no state change",
        })
    }

    fn tx_begin(&self) -> Result<(), String> {
        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| e.to_string())
    }

    fn tx_commit(&self) -> Result<(), String> {
        self.db.execute_batch("COMMIT").map_err(|e| e.to_string())
    }

    fn tx_rollback(&self) {
        let _ = self.db.execute_batch("ROLLBACK");
    }

    /// Allocate the next durable id (sess-N / tok-N) inside the
    /// caller's transaction. The counter lives in the DB and is seeded
    /// from existing ids at migration time, so a restarted process
    /// never reissues an id that already exists.
    fn next_id(&self, counter: &str, prefix: &str) -> Result<String, String> {
        self.db
            .execute(
                "UPDATE gateway_counters SET value = value + 1 WHERE name = ?1",
                params![counter],
            )
            .map_err(|e| e.to_string())?;
        let value: i64 = self
            .db
            .query_row(
                "SELECT value FROM gateway_counters WHERE name = ?1",
                params![counter],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        Ok(format!("{prefix}-{value}"))
    }

    fn load_session(&self, session_id: &str) -> Result<Option<Session>, String> {
        self.db
            .query_row(
                "SELECT goal, scope_paths, forbidden, base_sha, state, created_at,
                        ci_owner, ci_repo, ci_branch
                 FROM sessions WHERE id = ?1",
                params![session_id],
                |r| {
                    let parse = |raw: String| -> Vec<String> {
                        serde_json::from_str(&raw).unwrap_or_default()
                    };
                    let state: String = r.get(4)?;
                    Ok(Session {
                        goal: r.get(0)?,
                        scope_paths: parse(r.get(1)?),
                        forbidden: parse(r.get(2)?),
                        base_sha: r.get(3)?,
                        confirmed: state == "CONFIRMED" || state == "CLOSED",
                        closed: state == "CLOSED",
                        created_at: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                        ci_owner: r.get(6)?,
                        ci_repo: r.get(7)?,
                        ci_branch: r.get(8)?,
                    })
                },
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other.to_string()),
            })
    }

    fn load_token_by_hash(&self, token_hash: &str) -> Result<Option<TokenRecord>, String> {
        self.db
            .query_row(
                "SELECT id, session_id, action, paths, base_sha, expires_at, used_at, approved
                 FROM tokens WHERE token_hash = ?1",
                params![token_hash],
                |r| {
                    Ok(TokenRecord {
                        id: r.get(0)?,
                        session_id: r.get(1)?,
                        action: r.get(2)?,
                        paths: serde_json::from_str(&r.get::<_, String>(3)?)
                            .unwrap_or_default(),
                        base_sha: r.get(4)?,
                        expires_at: r.get(5)?,
                        used: r.get::<_, Option<i64>>(6)?.is_some(),
                        approved: r.get::<_, i64>(7)? != 0,
                    })
                },
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other.to_string()),
            })
    }

    /// Atomically burn a token and record it, in one transaction.
    /// Returns Ok(false) when another process already burned it.
    fn burn_token_tx(
        &self,
        now: i64,
        record: &TokenRecord,
        paths: &[String],
        reason: &str,
    ) -> Result<bool, String> {
        self.tx_begin()?;
        let changed = self.db.execute(
            "UPDATE tokens SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL AND expires_at >= ?1",
            params![now, record.id],
        );
        match changed {
            Ok(0) => {
                self.tx_rollback();
                Ok(false)
            }
            Ok(_) => {
                let audited = self.audit(
                    now, Some(&record.session_id), "token_consume", Some(&record.action),
                    "CONSUMED", reason, Some(&record.id),
                    &serde_json::json!({"paths": paths, "base_sha": record.base_sha}),
                );
                match audited.and_then(|()| self.tx_commit()) {
                    Ok(()) => Ok(true),
                    Err(e) => {
                        self.tx_rollback();
                        Err(e)
                    }
                }
            }
            Err(e) => {
                self.tx_rollback();
                Err(e.to_string())
            }
        }
    }

    /// Persist an entrypoint audit result and its audit-log row.
    /// A refresh keeps the previous acknowledgement only when the
    /// orphan set is unchanged.
    fn store_entrypoint_audit(
        &self,
        now: i64,
        session_id: Option<&str>,
        owner: &str,
        repo: &str,
        branch: &str,
        audit: &EntrypointAudit,
    ) -> Result<(), String> {
        let orphan_paths = audit.orphan_paths();
        let hash = orphan_set_hash(&orphan_paths);
        let previous_ack: Option<(Option<String>, Option<i64>)> = self
            .db
            .query_row(
                "SELECT acked_orphan_hash, acked_at FROM entrypoint_audits
                 WHERE owner = ?1 AND repo = ?2 AND branch = ?3
                 ORDER BY checked_at DESC, id DESC LIMIT 1",
                params![owner, repo, branch],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other.to_string()),
            })?;
        let (acked_hash, acked_at) = match previous_ack {
            Some((Some(h), at)) if h == hash => (Some(h), at),
            _ => (None, None),
        };
        self.tx_begin()?;
        let stored = (|| -> Result<(), String> {
            self.db
                .execute(
                    "INSERT INTO entrypoint_audits
                        (owner, repo, branch, tree_sha, checked_at, orphan_paths,
                         result_json, acked_orphan_hash, acked_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        owner,
                        repo,
                        branch,
                        audit.tree_sha,
                        now,
                        serde_json::json!(orphan_paths).to_string(),
                        audit.to_json(owner, repo, branch, now).to_string(),
                        acked_hash,
                        acked_at
                    ],
                )
                .map_err(|e| e.to_string())?;
            self.audit(
                now,
                session_id,
                "check_entrypoint_audit",
                None,
                "AUDITED",
                "",
                None,
                &serde_json::json!({
                    "target": format!("{owner}/{repo}@{branch}"),
                    "tree_sha": audit.tree_sha,
                    "tree_truncated": audit.truncated,
                    "check_files": audit.check_files.len(),
                    "entrypoints_checked": audit.entrypoints,
                    "entrypoint_fetch_failures": audit.entrypoint_fetch_failures,
                    "orphan_candidates": orphan_paths,
                    "possibly_reached": audit.possibly_reached.iter()
                        .map(|o| o.path.clone()).collect::<Vec<_>>(),
                }),
            )
        })();
        match stored.and_then(|()| self.tx_commit()) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.tx_rollback();
                Err(e)
            }
        }
    }

    /// Latest cached audit for a target:
    /// (row id, checked_at, orphan paths, acked orphan hash,
    ///  entrypoint fetch failure count)
    fn latest_entrypoint_audit(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<Option<(i64, i64, Vec<String>, Option<String>, usize)>, String> {
        let row: Option<(i64, i64, String, Option<String>, String)> = self
            .db
            .query_row(
                "SELECT id, checked_at, orphan_paths, acked_orphan_hash, result_json
                 FROM entrypoint_audits
                 WHERE owner = ?1 AND repo = ?2 AND branch = ?3
                 ORDER BY checked_at DESC, id DESC LIMIT 1",
                params![owner, repo, branch],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other.to_string()),
            })?;
        Ok(row.map(|(id, checked_at, orphans_raw, acked_hash, result_raw)| {
            let orphans: Vec<String> =
                serde_json::from_str(&orphans_raw).unwrap_or_default();
            let failures = serde_json::from_str::<serde_json::Value>(&result_raw)
                .ok()
                .and_then(|v| {
                    v["entrypoint_fetch_failures"]
                        .as_array()
                        .map(|a| a.len())
                })
                .unwrap_or(0);
            (id, checked_at, orphans, acked_hash, failures)
        }))
    }

    /// Commit-token gate for orphan checks. Returns:
    /// - Ok(None): no orphans, or this orphan set was acknowledged
    /// - Ok(Some(warning)): audit unavailable/incomplete; token may
    ///   still issue (warn-only, see module comment)
    /// - Err((orphans, entrypoints)): acknowledgement required
    /// Err(String) via the outer Result is an audit-log failure and
    /// the caller refuses fail-closed like every other verdict.
    fn entrypoint_gate(
        &self,
        now: i64,
        session_id: &str,
        owner: &str,
        repo: &str,
        branch: &str,
        ack: &str,
    ) -> Result<Result<Option<String>, (Vec<String>, Vec<String>)>, String> {
        let latest = self.latest_entrypoint_audit(owner, repo, branch)?;
        let fresh = latest
            .as_ref()
            .map(|(_, checked_at, _, _, _)| {
                now - checked_at < ENTRYPOINT_AUDIT_FRESH_SECONDS
            })
            .unwrap_or(false);
        let (orphans, acked_hash, entrypoints) = if fresh {
            let (_, _, orphans, acked_hash, failures) = latest.unwrap();
            if failures > 0 && !orphans.is_empty() {
                return Ok(Ok(Some(format!(
                    "entrypoint audit for {owner}/{repo}@{branch} had {failures} \
                     unreadable entrypoint file(s); orphan candidates are unverified \
                     and were not gated"
                ))));
            }
            (orphans, acked_hash, Vec::new())
        } else {
            match fetch_entrypoint_audit(&self.github, owner, repo, branch) {
                Err(e) => {
                    self.audit(
                        now,
                        Some(session_id),
                        "check_entrypoint_audit",
                        None,
                        "UNAVAILABLE",
                        &e,
                        None,
                        &serde_json::json!({
                            "target": format!("{owner}/{repo}@{branch}"),
                            "lookup_error": e,
                        }),
                    )?;
                    return Ok(Ok(Some(format!(
                        "entrypoint audit for {owner}/{repo}@{branch} could not run \
                         ({e}); orphan checks were not gated this time"
                    ))));
                }
                Ok(audit) => {
                    let entrypoints = audit.entrypoints.clone();
                    let failures = audit.entrypoint_fetch_failures.len();
                    let orphans = audit.orphan_paths();
                    self.store_entrypoint_audit(
                        now,
                        Some(session_id),
                        owner,
                        repo,
                        branch,
                        &audit,
                    )?;
                    if failures > 0 && !orphans.is_empty() {
                        return Ok(Ok(Some(format!(
                            "entrypoint audit for {owner}/{repo}@{branch} had {failures} \
                             unreadable entrypoint file(s); orphan candidates are \
                             unverified and were not gated"
                        ))));
                    }
                    let acked_hash = self
                        .latest_entrypoint_audit(owner, repo, branch)?
                        .and_then(|(_, _, _, h, _)| h);
                    (orphans, acked_hash, entrypoints)
                }
            }
        };
        if orphans.is_empty() {
            return Ok(Ok(None));
        }
        let hash = orphan_set_hash(&orphans);
        if acked_hash.as_deref() == Some(hash.as_str()) {
            return Ok(Ok(None));
        }
        let ack_lower = ack.to_lowercase();
        let names_orphan = orphans.iter().any(|path| {
            let basename = path.rsplit('/').next().unwrap_or(path);
            ack_lower.contains(&path.to_lowercase())
                || ack_lower.contains(&basename.to_lowercase())
        });
        if names_orphan && ack_recognizes(ack) {
            self.db
                .execute(
                    "UPDATE entrypoint_audits SET acked_orphan_hash = ?1, acked_at = ?2
                     WHERE id = (SELECT id FROM entrypoint_audits
                                 WHERE owner = ?3 AND repo = ?4 AND branch = ?5
                                 ORDER BY checked_at DESC, id DESC LIMIT 1)",
                    params![hash, now, owner, repo, branch],
                )
                .map_err(|e| e.to_string())?;
            self.audit(
                now,
                Some(session_id),
                "check_entrypoint_audit",
                None,
                "ACKNOWLEDGED",
                "",
                None,
                &serde_json::json!({
                    "target": format!("{owner}/{repo}@{branch}"),
                    "orphan_candidates": orphans,
                }),
            )?;
            return Ok(Ok(None));
        }
        Ok(Err((orphans, entrypoints)))
    }

    /// Enabled marker classification rules from the rules table
    /// (user-CLI editable, like forbidden terms).
    fn marker_rules(&self) -> Result<Vec<MarkerRule>, String> {
        let mut stmt = self
            .db
            .prepare(
                "SELECT kind, pattern, severity FROM rules
                 WHERE kind IN ('marker_checkpoint_path', 'marker_docs_path')
                   AND enabled = 1 ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(MarkerRule {
                    kind: r.get(0)?,
                    pattern: r.get(1)?,
                    category: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    fn reject_token_request(
        &self,
        now: i64,
        p: &TokenRequestParams,
        code: &str,
        reason: &str,
    ) -> serde_json::Value {
        self.reject_token_request_detail(now, p, code, reason, serde_json::json!({}))
    }

    fn reject_token_request_detail(
        &self,
        now: i64,
        p: &TokenRequestParams,
        code: &str,
        reason: &str,
        extra: serde_json::Value,
    ) -> serde_json::Value {
        let mut detail = serde_json::json!({
            "code": code, "paths": p.paths, "base_sha": p.base_sha,
            "includes_deletion": p.includes_deletion,
            "deleted_paths": p.deleted_paths, "renamed_paths": p.renamed_paths,
            "reason": p.reason,
        });
        if let (Some(d), Some(e)) = (detail.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                d.insert(k.clone(), v.clone());
            }
        }
        match self.audit(
            now,
            Some(&p.session_id),
            "token_request",
            Some(&p.action),
            "REJECTED",
            reason,
            None,
            &detail,
        ) {
            Ok(()) => {
                let mut out = serde_json::json!({
                    "verdict": "REJECTED", "code": code, "reason": reason,
                });
                if let (Some(o), Some(e)) = (out.as_object_mut(), extra.as_object()) {
                    for (k, v) in e {
                        o.insert(k.clone(), v.clone());
                    }
                }
                out
            }
            Err(_) => Self::audit_unavailable(),
        }
    }

    fn reject_token_consume(
        &self,
        now: i64,
        p: &TokenConsumeParams,
        code: &str,
        reason: &str,
        token_id: Option<&str>,
    ) -> serde_json::Value {
        match self.audit(
            now,
            Some(&p.session_id),
            "token_consume",
            Some(&p.action),
            "REJECTED",
            reason,
            token_id,
            &serde_json::json!({"code": code, "paths": p.paths, "base_sha": p.base_sha}),
        ) {
            Ok(()) => serde_json::json!({"verdict": "REJECTED", "code": code, "reason": reason}),
            Err(_) => Self::audit_unavailable(),
        }
    }
}

impl Inner {
    /// Reject with extra fields merged into the response (the caller
    /// needs e.g. the stale item ids to acknowledge them), audit-logged
    /// fail-closed like every other verdict.
    fn reject_with_extra(
        &self,
        now: i64,
        event: &str,
        session_id: &str,
        action: &str,
        code: &str,
        reason: &str,
        extra: serde_json::Value,
    ) -> serde_json::Value {
        let mut detail = extra.clone();
        if let Some(o) = detail.as_object_mut() {
            o.insert("code".into(), serde_json::json!(code));
        }
        match self.audit(now, Some(session_id), event, Some(action), "REJECTED", reason, None, &detail) {
            Ok(()) => {
                let mut out = serde_json::json!({
                    "verdict": "REJECTED", "code": code, "reason": reason,
                    "token_burned": false,
                });
                if let (Some(o), Some(e)) = (out.as_object_mut(), extra.as_object()) {
                    for (k, v) in e {
                        o.insert(k.clone(), v.clone());
                    }
                }
                out
            }
            Err(_) => Self::audit_unavailable(),
        }
    }

    fn load_open_item(&self, item_id: &str) -> Result<Option<OpenItem>, String> {
        self.db
            .query_row(
                "SELECT item_id, owner, repo, title, status, evidence_locations,
                        decision_criteria, base_sha, note, created_at,
                        updated_at, last_reviewed_at
                 FROM open_items WHERE item_id = ?1",
                params![item_id],
                open_item_row,
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other.to_string()),
            })
    }

    /// All registered items, oldest review first (stalest on top).
    fn load_open_items(&self) -> Result<Vec<OpenItem>, String> {
        let mut stmt = self
            .db
            .prepare(
                "SELECT item_id, owner, repo, title, status, evidence_locations,
                        decision_criteria, base_sha, note, created_at,
                        updated_at, last_reviewed_at
                 FROM open_items ORDER BY last_reviewed_at ASC, item_id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], open_item_row)
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    /// Current aggregation rule: version + status classification from
    /// the rules table (audit proposal 6). A status with no enabled
    /// rule, or a class outside AGGREGATION_CLASSES, is unclassified
    /// and therefore never counts as resolved.
    fn aggregation_rule(&self) -> (i64, std::collections::BTreeMap<String, String>) {
        let version = self
            .db
            .query_row(
                "SELECT value FROM gateway_counters
                 WHERE name = 'aggregation_rule_version'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(1);
        let mut classes = std::collections::BTreeMap::new();
        if let Ok(mut stmt) = self.db.prepare(
            "SELECT pattern, severity FROM rules
             WHERE kind = 'aggregation_status_class' AND enabled = 1",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            }) {
                for row in rows.flatten() {
                    if AGGREGATION_CLASSES.contains(&row.1.as_str()) {
                        classes.insert(row.0, row.1);
                    }
                }
            }
        }
        (version, classes)
    }

    /// Fixed-rule aggregate over registered open items (audit
    /// proposal 6, pattern 15). Per-status raw counts always travel
    /// with the totals and the rule version, so a reader can see
    /// exactly what was folded into "resolved" — SUPERSEDED and
    /// REVIEW_ONLY are excluded_not_resolved by default and cannot
    /// inflate progress. Unknown/unclassified statuses count toward
    /// the total and not_resolved, never toward resolved.
    fn aggregation_value(
        &self,
        owner: Option<&str>,
        repo: Option<&str>,
        now: i64,
    ) -> Result<serde_json::Value, String> {
        let items = self.load_open_items()?;
        let (version, classes) = self.aggregation_rule();
        let mut by_status = serde_json::Map::new();
        for status in OPEN_ITEM_STATUSES {
            by_status.insert(status.to_string(), serde_json::json!(0));
        }
        let (mut total, mut resolved, mut active, mut excluded, mut unclassified) =
            (0i64, 0i64, 0i64, 0i64, 0i64);
        for item in items.iter().filter(|item| {
            owner.map(|o| item.owner.as_deref() == Some(o)).unwrap_or(true)
                && repo.map(|r| item.repo.as_deref() == Some(r)).unwrap_or(true)
        }) {
            total += 1;
            let entry = by_status
                .entry(item.status.clone())
                .or_insert_with(|| serde_json::json!(0));
            *entry = serde_json::json!(entry.as_i64().unwrap_or(0) + 1);
            match classes.get(&item.status).map(|c| c.as_str()) {
                Some("resolved") => resolved += 1,
                Some("active_unresolved") => active += 1,
                Some("excluded_not_resolved") => excluded += 1,
                _ => unclassified += 1,
            }
        }
        Ok(serde_json::json!({
            "rule_version": version,
            "rule": {
                "classes": classes,
                "resolved_definition": "only statuses classified 'resolved' count as resolved; SUPERSEDED and REVIEW_ONLY are excluded_not_resolved by default and are never folded into the resolved count",
                "unclassified_policy": "a status with no enabled aggregation rule counts toward total and not_resolved, never toward resolved",
                "comparability": "aggregates are comparable only within the same rule_version; a rule change bumps the version (user CLI only) and older aggregates must not be compared with newer ones",
            },
            "filter": {"owner": owner, "repo": repo},
            "generated_at": now,
            "by_status": by_status,
            "total": total,
            "resolved": resolved,
            "active_unresolved": active,
            "excluded_not_resolved": excluded,
            "unclassified": unclassified,
            "not_resolved": total - resolved,
        }))
    }
}

fn open_item_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OpenItem> {
    Ok(OpenItem {
        item_id: r.get(0)?,
        owner: r.get(1)?,
        repo: r.get(2)?,
        title: r.get(3)?,
        status: r.get(4)?,
        evidence_locations: serde_json::from_str(&r.get::<_, String>(5)?)
            .unwrap_or_default(),
        decision_criteria: r.get(6)?,
        base_sha: r.get(7)?,
        note: r.get(8)?,
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
        last_reviewed_at: r.get(11)?,
    })
}

/// Open (creating if needed) the gateway database with the full schema.
/// Shared by the MCP server and the user-only CLI, which may run while
/// the server is up — hence WAL + busy timeout.
fn open_db(db_path: &str) -> anyhow::Result<Connection> {
    let db = if db_path == ":memory:" {
        Connection::open_in_memory()?
    } else {
        Connection::open(db_path)?
    };
    let _ = db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;");
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY, goal TEXT, scope_paths TEXT, forbidden TEXT,
            base_sha TEXT, state TEXT, created_at INTEGER);
         CREATE TABLE IF NOT EXISTS tokens (
            id TEXT PRIMARY KEY, session_id TEXT, action TEXT, paths TEXT,
            base_sha TEXT, token_hash TEXT, expires_at INTEGER,
            used_at INTEGER, created_at INTEGER);
         CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER,
            session_id TEXT, event TEXT, action TEXT, verdict TEXT,
            reason TEXT, token_id TEXT, detail_json TEXT);
         CREATE TABLE IF NOT EXISTS rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, pattern TEXT,
            severity TEXT, enabled INTEGER, created_at INTEGER,
            updated_at INTEGER, UNIQUE(kind, pattern));
         CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY, session_id TEXT, action TEXT,
            request_hash TEXT, detail_json TEXT, status TEXT,
            created_at INTEGER, approved_at INTEGER, expires_at INTEGER,
            used_at INTEGER);
         CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, sha TEXT,
            kind TEXT, ref TEXT, created_at INTEGER);
         CREATE TABLE IF NOT EXISTS entrypoint_audits (
            id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT, repo TEXT,
            branch TEXT, tree_sha TEXT, checked_at INTEGER,
            orphan_paths TEXT, result_json TEXT,
            acked_orphan_hash TEXT, acked_at INTEGER);
         CREATE TABLE IF NOT EXISTS open_items (
            item_id TEXT PRIMARY KEY, owner TEXT, repo TEXT, title TEXT,
            status TEXT, evidence_locations TEXT, decision_criteria TEXT,
            base_sha TEXT, note TEXT, registered_by_session TEXT,
            created_at INTEGER, updated_at INTEGER,
            last_reviewed_at INTEGER);
         CREATE TABLE IF NOT EXISTS github_executions (
            idempotency_key TEXT PRIMARY KEY, session_id TEXT, action TEXT,
            payload_hash TEXT, status TEXT, result_json TEXT,
            created_at INTEGER, updated_at INTEGER);",
    )?;
    // Migrations for databases created by earlier milestones (the
    // user's existing ai-gateway.db included): add columns/tables
    // only when missing, never drop or rewrite existing rows.
    let add_column = |table: &str, column: &str, decl: &str| -> anyhow::Result<()> {
        let mut stmt = db.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<_, _>>()?;
        if !cols.iter().any(|c| c == column) {
            db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
        }
        Ok(())
    };
    add_column("sessions", "confirmed_at", "INTEGER")?;
    add_column("sessions", "closed_at", "INTEGER")?;
    add_column("sessions", "updated_at", "INTEGER")?;
    add_column("sessions", "ci_owner", "TEXT")?;
    add_column("sessions", "ci_repo", "TEXT")?;
    add_column("sessions", "ci_branch", "TEXT")?;
    add_column("tokens", "approved", "INTEGER NOT NULL DEFAULT 0")?;
    add_column("tokens", "approval_id", "TEXT")?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS gateway_counters (
            name TEXT PRIMARY KEY, value INTEGER NOT NULL);
         CREATE UNIQUE INDEX IF NOT EXISTS idx_tokens_token_hash ON tokens(token_hash);
         CREATE INDEX IF NOT EXISTS idx_tokens_session ON tokens(session_id);
         CREATE INDEX IF NOT EXISTS idx_open_items_target
            ON open_items(owner, repo, status);
         CREATE INDEX IF NOT EXISTS idx_entrypoint_audits_target
            ON entrypoint_audits(owner, repo, branch, checked_at);
         INSERT OR IGNORE INTO gateway_counters (name, value) VALUES ('session', 0), ('token', 0);
         UPDATE gateway_counters SET value = MAX(value, COALESCE(
            (SELECT MAX(CAST(substr(id, 6) AS INTEGER)) FROM sessions
             WHERE id GLOB 'sess-[0-9]*'), 0)) WHERE name = 'session';
         UPDATE gateway_counters SET value = MAX(value, COALESCE(
            (SELECT MAX(CAST(substr(id, 5) AS INTEGER)) FROM tokens
             WHERE id GLOB 'tok-[0-9]*'), 0)) WHERE name = 'token';",
    )?;
    for term in DEFAULT_FORBIDDEN_TERMS {
        db.execute(
            "INSERT OR IGNORE INTO rules (kind, pattern, severity, enabled, created_at, updated_at)
             VALUES ('forbidden_term', ?1, 'block', 1, ?2, ?2)",
            params![term, now_unix()],
        )?;
    }
    for (pattern, category) in DEFAULT_MARKER_CHECKPOINT_RULES {
        db.execute(
            "INSERT OR IGNORE INTO rules (kind, pattern, severity, enabled, created_at, updated_at)
             VALUES ('marker_checkpoint_path', ?1, ?2, 1, ?3, ?3)",
            params![pattern, category, now_unix()],
        )?;
    }
    db.execute(
        "INSERT OR IGNORE INTO gateway_counters (name, value)
         VALUES ('aggregation_rule_version', 1)",
        [],
    )?;
    for (status, class) in DEFAULT_AGGREGATION_CLASSES {
        db.execute(
            "INSERT OR IGNORE INTO rules (kind, pattern, severity, enabled, created_at, updated_at)
             VALUES ('aggregation_status_class', ?1, ?2, 1, ?3, ?3)",
            params![status, class, now_unix()],
        )?;
    }
    for pattern in DEFAULT_MARKER_DOCS_RULES {
        db.execute(
            "INSERT OR IGNORE INTO rules (kind, pattern, severity, enabled, created_at, updated_at)
             VALUES ('marker_docs_path', ?1, 'documentation', 1, ?2, ?2)",
            params![pattern, now_unix()],
        )?;
    }
    Ok(db)
}

impl Gateway {
    fn open(db_path: &str) -> anyhow::Result<Self> {
        Self::open_with_config(db_path, GithubConfig::from_env())
    }

    fn open_with_config(db_path: &str, github: GithubConfig) -> anyhow::Result<Self> {
        let db = open_db(db_path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                github,
                db,
                db_label: db_path.to_string(),
            })),
        })
    }

    fn status(&self) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        let count = |sql: &str| -> i64 {
            inner.db.query_row(sql, [], |r| r.get(0)).unwrap_or(-1)
        };
        let sessions_declared = count("SELECT COUNT(*) FROM sessions");
        let confirmed = count(
            "SELECT COUNT(*) FROM sessions WHERE state IN ('CONFIRMED', 'CLOSED')",
        );
        let tokens_issued = count("SELECT COUNT(*) FROM tokens");
        let tokens_used = count("SELECT COUNT(*) FROM tokens WHERE used_at IS NOT NULL");
        let tokens_active = inner
            .db
            .query_row(
                "SELECT COUNT(*) FROM tokens WHERE used_at IS NULL AND expires_at >= ?1",
                params![now_unix()],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(-1);
        let audit_events: i64 = inner
            .db
            .query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))
            .unwrap_or(-1);
        let rules_enabled: i64 = inner
            .db
            .query_row("SELECT COUNT(*) FROM rules WHERE enabled = 1", [], |r| r.get(0))
            .unwrap_or(-1);
        let open_items_active = count(
            "SELECT COUNT(*) FROM open_items
             WHERE status IN ('OPEN', 'BLOCKED', 'NOT_VERIFIED')",
        );
        let open_items_stale = inner
            .db
            .query_row(
                "SELECT COUNT(*) FROM open_items
                 WHERE status IN ('OPEN', 'BLOCKED', 'NOT_VERIFIED')
                   AND last_reviewed_at < ?1",
                params![now_unix() - OPEN_ITEM_STALE_SECONDS],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(-1);
        let approvals_pending: i64 = inner
            .db
            .query_row(
                "SELECT COUNT(*) FROM approvals WHERE status = 'pending'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(-1);
        serde_json::json!({
            "gateway": "ai-gateway",
            "version": env!("CARGO_PKG_VERSION"),
            "milestone": "M3",
            "tools": ["gateway_status", "session_declare", "instruction_confirm",
                      "token_request", "token_consume", "check_entrypoint_audit",
                      "open_item_register", "open_item_update", "open_item_list",
                      "aggregation_report",
                      "github_commit", "github_issue_comment", "github_issue_close",
                      "session_close"],
            "github_write_proxy": {
                "credential_configured": inner.github.token.is_some(),
                "credential_source": "AI_GATEWAY_GITHUB_TOKEN environment variable (gateway process only)",
                "api_base": inner.github.api_base,
            },
            "prechecks": ["forbidden_term", "deletion_or_move", "evidence_inheritance",
                          "policy_premise", "ci_consecutive_failure", "commit_marker"],
            "commit_marker_check": {
                "rule": "security/dependency/lockfile/release/CI-workflow/test-contract paths require [ci checkpoint]; [skip ci] is documentation-only; [ci defer] is intermediate non-checkpoint work; conflicting markers are refused",
                "no_marker_policy": "ordinary changes without a marker are allowed with a warning (CI runs by default); checkpoint-required changes without [ci checkpoint] are refused",
                "classification": "rules table kinds marker_checkpoint_path / marker_docs_path (glob patterns, 별무리 seeds), editable only via rule-edit CLI; judged on actual changed paths, hard check that approval cannot override, re-run at github_commit execution",
            },
            "ci_check": {
                "source": "gateway queries GitHub Actions itself; caller-reported counts are not trusted",
                "target_precedence": "session declaration > token request > AI_GATEWAY_CI_REPO",
                "default_target": inner.github.ci_target.as_ref().map(|(o, r, b)| format!("{o}/{r}@{b}")),
                "lookup_failure_policy": "fail-closed: commit token refused with ci_status_unavailable",
            },
            "policy_premise_check": {
                "source": "gateway fetches the repository tree itself; caller-reported existing_paths are not trusted",
                "target_precedence": "session declaration > token request > AI_GATEWAY_CI_REPO",
                "lookup_failure_policy": "fail-closed when policy_refs are given: commit token refused with policy_premise_unavailable; commits without policy_refs are unaffected by this check",
            },
            "entrypoint_audit": {
                "tool": "check_entrypoint_audit",
                "purpose": "find test/check files no CI or script entrypoint reaches (orphan checks)",
                "periodic": "commit token requests refresh the audit when the cached result is older than 7 days; orphan candidates then need orphan_check_ack naming one orphan path (remembered for the same orphan set)",
                "lookup_failure_policy": "warn-only: an unavailable audit does not block commit tokens (unlike the CI status check), but the warning is returned and audit-logged",
            },
            "open_items": {
                "tools": ["open_item_register", "open_item_update", "open_item_list"],
                "rule": "registration and every status change require at least one evidence source location (repo:<path>, url:https://..., local:<absolute path>, issue:<owner>/<repo>#<n>); vague or credential-bearing locations are refused",
                "periodic_review": "an active item unreviewed for 30+ days is stale and needs open_items_ack naming it at session_close; fresh registered items never block work",
                "issue_close_link": "closing an issue with a registered active open item requires evidence_location and resolves the item on success",
                "active": open_items_active,
                "stale": open_items_stale,
            },
            "aggregation": inner.aggregation_value(None, None, now_unix())
                .unwrap_or_else(|_| serde_json::json!({"error": "aggregation unavailable"})),
            "approval_required_actions": APPROVAL_REQUIRED_ACTIONS,
            "approval_channel": "local CLI only (ai-gateway approve <approval_id>); no MCP approve tool",
            "rules_enabled": rules_enabled,
            "approvals_pending": approvals_pending,
            "sessions_declared": sessions_declared,
            "sessions_confirmed": confirmed,
            "tokens_issued": tokens_issued,
            "tokens_used": tokens_used,
            "tokens_active": tokens_active,
            "audit_db": inner.db_label,
            "audit_events": audit_events,
        })
    }

    fn declare(&self, p: SessionDeclareParams, now: i64) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        let scope: Vec<String> = p.scope_paths.iter().filter_map(|s| normalize_path(s)).collect();
        if p.goal.trim().is_empty() || scope.is_empty() || p.base_sha.trim().is_empty() {
            if inner.audit(
                now, None, "session_declare", None, "REJECTED",
                "goal, scope_paths, base_sha are all required", None,
                &serde_json::json!({"goal": p.goal}),
            ).is_err() {
                return Inner::audit_unavailable();
            }
            return serde_json::json!({
                "verdict": "REJECTED",
                "reason": "goal, scope_paths, base_sha are all required; an undeclared session is read-only",
            });
        }
        let forbidden: Vec<String> =
            p.forbidden.iter().filter_map(|s| normalize_path(s)).collect();
        let clean = |v: Option<String>| {
            v.map(|x| x.trim().to_string()).filter(|x| !x.is_empty())
        };
        let session = Session {
            goal: p.goal,
            scope_paths: scope,
            forbidden,
            base_sha: p.base_sha,
            ci_owner: clean(p.github_owner),
            ci_repo: clean(p.github_repo),
            ci_branch: clean(p.github_branch),
            confirmed: false,
            closed: false,
            created_at: now,
        };
        // Id allocation, session row, and audit row commit together:
        // a restarted process resumes from the DB counter and never
        // reissues an existing session id.
        let declared = (|| -> Result<String, String> {
            inner.tx_begin()?;
            let id = inner.next_id("session", "sess")?;
            inner.db.execute(
                "INSERT INTO sessions (id, goal, scope_paths, forbidden, base_sha, state, created_at, updated_at, ci_owner, ci_repo, ci_branch)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'DECLARED', ?6, ?6, ?7, ?8, ?9)",
                params![
                    id,
                    session.goal,
                    serde_json::json!(session.scope_paths).to_string(),
                    serde_json::json!(session.forbidden).to_string(),
                    session.base_sha,
                    now,
                    session.ci_owner,
                    session.ci_repo,
                    session.ci_branch
                ],
            ).map_err(|e| e.to_string())?;
            inner.audit(
                now, Some(&id), "session_declare", None, "DECLARED", "", None,
                &serde_json::json!({"goal": session.goal, "scope_paths": session.scope_paths,
                                     "forbidden": session.forbidden, "base_sha": session.base_sha}),
            )?;
            inner.tx_commit()?;
            Ok(id)
        })();
        let id = match declared {
            Ok(id) => id,
            Err(_) => {
                inner.tx_rollback();
                return Inner::audit_unavailable();
            }
        };
        serde_json::json!({
            "verdict": "DECLARED",
            "session_id": id,
            "core_constraints": CORE_CONSTRAINTS,
            "next": "instruction_confirm으로 핵심 제약을 되풀이해 확인해야 토큰 발급 단계로 넘어간다",
        })
    }

    fn confirm(&self, p: InstructionConfirmParams, now: i64) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        let loaded = match inner.load_session(&p.session_id) {
            Ok(v) => v,
            Err(_) => return Inner::audit_unavailable(),
        };
        let Some(session) = loaded else {
            if inner.audit(
                now, Some(&p.session_id), "instruction_confirm", None, "REJECTED",
                "unknown session_id", None, &serde_json::json!({}),
            ).is_err() {
                return Inner::audit_unavailable();
            }
            return serde_json::json!({
                "verdict": "REJECTED",
                "reason": "unknown session_id; declare a session first",
            });
        };
        if session.closed {
            if inner.audit(
                now, Some(&p.session_id), "instruction_confirm", None, "REJECTED",
                "session is closed; declare a new session", None, &serde_json::json!({}),
            ).is_err() {
                return Inner::audit_unavailable();
            }
            return serde_json::json!({
                "verdict": "REJECTED", "code": "session_closed",
                "reason": "session is closed; declare a new session",
            });
        }
        if session.expired(now) {
            if inner.audit(
                now, Some(&p.session_id), "instruction_confirm", None, "REJECTED",
                "session expired; declare a new session", None, &serde_json::json!({}),
            ).is_err() {
                return Inner::audit_unavailable();
            }
            return serde_json::json!({
                "verdict": "REJECTED", "code": "session_expired",
                "reason": "session expired; declare a new session",
            });
        }
        // The two rules whose violation caused the most 별무리 incidents
        // (unapproved removal, evidence inheritance) must be restated.
        let mentions_approval = p.restated_constraints.contains("승인");
        let mentions_evidence =
            p.restated_constraints.contains("증거") || p.restated_constraints.contains("SHA");
        if !(mentions_approval && mentions_evidence) {
            if inner.audit(
                now, Some(&p.session_id), "instruction_confirm", None, "REJECTED",
                "restated constraints must cover the approval rule and the evidence/SHA rule",
                None, &serde_json::json!({}),
            ).is_err() {
                return Inner::audit_unavailable();
            }
            return serde_json::json!({
                "verdict": "REJECTED",
                "reason": "restated constraints must cover the approval rule (승인) and the evidence/SHA rule",
                "core_constraints": CORE_CONSTRAINTS,
            });
        }
        let confirmed = (|| -> Result<bool, String> {
            inner.tx_begin()?;
            let changed = inner.db.execute(
                "UPDATE sessions SET state = 'CONFIRMED', confirmed_at = ?1, updated_at = ?1
                 WHERE id = ?2 AND state != 'CLOSED'",
                params![now, p.session_id],
            ).map_err(|e| e.to_string())?;
            if changed == 0 {
                inner.tx_rollback();
                return Ok(false);
            }
            inner.audit(
                now, Some(&p.session_id), "instruction_confirm", None, "CONFIRMED", "", None,
                &serde_json::json!({"goal": session.goal}),
            )?;
            inner.tx_commit()?;
            Ok(true)
        })();
        match confirmed {
            Ok(true) => {}
            Ok(false) => {
                return serde_json::json!({
                    "verdict": "REJECTED", "code": "session_closed",
                    "reason": "session is closed; declare a new session",
                });
            }
            Err(_) => {
                inner.tx_rollback();
                return Inner::audit_unavailable();
            }
        }
        serde_json::json!({
            "verdict": "CONFIRMED",
            "session_id": p.session_id,
            "goal": session.goal,
            "scope_paths": session.scope_paths,
            "forbidden": session.forbidden,
            "base_sha": session.base_sha,
            "next": "token_request로 행동별 쓰기 토큰을 발급받을 수 있다",
        })
    }

    /// On-demand orphan-check audit (0.5.0). Read-only toward
    /// GitHub; the result is stored and audit-logged, and the same
    /// cached result feeds the commit-token gate.
    fn run_entrypoint_audit(
        &self,
        p: CheckEntrypointAuditParams,
        now: i64,
    ) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        let clean = |v: &Option<String>| {
            v.clone()
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
        };
        let mut session_target: Option<(String, String, String)> = None;
        if let Some(session_id) = clean(&p.session_id) {
            let loaded = match inner.load_session(&session_id) {
                Ok(v) => v,
                Err(_) => return Inner::audit_unavailable(),
            };
            let Some(session) = loaded else {
                if inner
                    .audit(
                        now,
                        Some(&session_id),
                        "check_entrypoint_audit",
                        None,
                        "REJECTED",
                        "unknown session_id",
                        None,
                        &serde_json::json!({"code": "unknown_session"}),
                    )
                    .is_err()
                {
                    return Inner::audit_unavailable();
                }
                return serde_json::json!({
                    "verdict": "REJECTED", "code": "unknown_session",
                    "reason": "unknown session_id; declare a session first or omit session_id",
                });
            };
            if let (Some(o), Some(r)) = (clean(&session.ci_owner), clean(&session.ci_repo)) {
                session_target = Some((
                    o,
                    r,
                    clean(&session.ci_branch).unwrap_or_else(|| "main".into()),
                ));
            }
        }
        // Target precedence mirrors the CI lookup: session
        // declaration > call parameters > AI_GATEWAY_CI_REPO.
        let target = session_target.or_else(|| match (clean(&p.owner), clean(&p.repo)) {
            (Some(o), Some(r)) => Some((
                o,
                r,
                clean(&p.branch).unwrap_or_else(|| "main".into()),
            )),
            _ => inner.github.ci_target.clone(),
        });
        let Some((owner, repo, branch)) = target else {
            if inner
                .audit(
                    now,
                    p.session_id.as_deref(),
                    "check_entrypoint_audit",
                    None,
                    "REJECTED",
                    "no audit target",
                    None,
                    &serde_json::json!({"code": "entrypoint_audit_unavailable"}),
                )
                .is_err()
            {
                return Inner::audit_unavailable();
            }
            return serde_json::json!({
                "verdict": "REJECTED", "code": "entrypoint_audit_unavailable",
                "reason": "no audit target: pass a session that declared \
                           github_owner/github_repo, pass owner/repo, or set \
                           AI_GATEWAY_CI_REPO",
            });
        };
        if !(valid_repo_part(&owner) && valid_repo_part(&repo) && valid_branch(&branch)) {
            return serde_json::json!({
                "verdict": "REJECTED", "code": "entrypoint_audit_unavailable",
                "reason": "audit target is not a valid owner/repo/branch",
            });
        }
        match fetch_entrypoint_audit(&inner.github, &owner, &repo, &branch) {
            Err(e) => {
                if inner
                    .audit(
                        now,
                        p.session_id.as_deref(),
                        "check_entrypoint_audit",
                        None,
                        "UNAVAILABLE",
                        &e,
                        None,
                        &serde_json::json!({
                            "target": format!("{owner}/{repo}@{branch}"),
                            "lookup_error": e,
                        }),
                    )
                    .is_err()
                {
                    return Inner::audit_unavailable();
                }
                serde_json::json!({
                    "verdict": "REJECTED", "code": "entrypoint_audit_unavailable",
                    "reason": format!("gateway could not audit {owner}/{repo}@{branch}: {e}"),
                    "target": format!("{owner}/{repo}@{branch}"),
                })
            }
            Ok(audit) => {
                if inner
                    .store_entrypoint_audit(
                        now,
                        p.session_id.as_deref(),
                        &owner,
                        &repo,
                        &branch,
                        &audit,
                    )
                    .is_err()
                {
                    return Inner::audit_unavailable();
                }
                let mut out = audit.to_json(&owner, &repo, &branch, now);
                out["verdict"] = serde_json::json!("AUDITED");
                out["next"] = serde_json::json!(
                    "orphan_candidates가 있으면 진입점에 연결하거나, commit 토큰 요청에 \
                     orphan_check_ack로 고아 경로를 명시해 인지한다"
                );
                out
            }
        }
    }

    fn request_token(&self, p: TokenRequestParams, now: i64) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();

        if !ACTIONS.contains(&p.action.as_str()) {
            return inner.reject_token_request(
                now, &p, "unknown_action",
                "action must be one of file_write, commit, issue_comment, issue_close, policy_change",
            );
        }
        let loaded = match inner.load_session(&p.session_id) {
            Ok(v) => v,
            Err(_) => return Inner::audit_unavailable(),
        };
        let Some(session) = loaded else {
            return inner.reject_token_request(
                now, &p, "unknown_session",
                "unknown session_id; declare and confirm a session first",
            );
        };
        if !session.confirmed {
            return inner.reject_token_request(
                now, &p, "session_not_confirmed",
                "session is declared but instructions are not confirmed; call instruction_confirm first",
            );
        }
        if session.closed {
            return inner.reject_token_request(
                now, &p, "session_closed",
                "session is closed; declare a new session",
            );
        }
        if session.expired(now) {
            return inner.reject_token_request(
                now, &p, "session_expired",
                "session expired; declare a new session",
            );
        }
        if p.base_sha != session.base_sha {
            return inner.reject_token_request(
                now, &p, "base_sha_mismatch",
                "base_sha does not match the session's declared base; re-declare the session",
            );
        }
        if p.paths.is_empty() {
            return inner.reject_token_request(
                now, &p, "paths_required", "paths must name what this write touches",
            );
        }
        let mut paths: Vec<String> = Vec::new();
        for raw in &p.paths {
            let Some(path) = normalize_path(raw) else {
                return inner.reject_token_request(
                    now, &p, "invalid_path",
                    "paths must be repo-relative without .. or absolute prefixes",
                );
            };
            if session.forbidden.iter().any(|f| path_within(&path, f)) {
                return inner.reject_token_request(
                    now, &p, "forbidden_path",
                    "path is inside the session's declared forbidden scope",
                );
            }
            if !session.scope_paths.iter().any(|s| path_within(&path, s)) {
                return inner.reject_token_request(
                    now, &p, "out_of_scope",
                    "path is outside the session's declared scope_paths",
                );
            }
            paths.push(path);
        }
        let ttl = p.ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
        if !(1..=MAX_TTL_SECONDS).contains(&ttl) {
            return inner.reject_token_request(
                now, &p, "invalid_ttl", "ttl_seconds must be between 1 and 600",
            );
        }

        let mut warnings: Vec<String> = Vec::new();
        // --- M2 pre-checks (design 9.4), commit tokens only. Hard
        // checks run before the approval gate: user approval never
        // overrides a forbidden term or inherited evidence.
        let deletion =
            p.includes_deletion || !p.deleted_paths.is_empty() || !p.renamed_paths.is_empty();
        if p.action == "commit" {
            let text = precheck_text(&p);
            let text_lower = text.to_lowercase();
            // 1. Forbidden terms from the rules table (user-CLI editable).
            let terms: Result<Vec<String>, _> = (|| {
                let mut stmt = inner.db.prepare(
                    "SELECT pattern FROM rules WHERE kind = 'forbidden_term' AND enabled = 1",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                rows.collect::<Result<Vec<_>, _>>()
            })();
            let terms = match terms {
                Ok(t) => t,
                Err(_) => return Inner::audit_unavailable(),
            };
            for term in &terms {
                if text_lower.contains(&term.to_lowercase()) {
                    return inner.reject_token_request_detail(
                        now, &p, "forbidden_term",
                        "commit text contains a forbidden term (retired name or banned wording)",
                        serde_json::json!({"check": "forbidden_term", "term": term}),
                    );
                }
            }
            // 3. Evidence inheritance phrases / PASS cited for another SHA.
            if let Some(evidence) = evidence_inheritance(&text, &p.base_sha) {
                return inner.reject_token_request_detail(
                    now, &p, "evidence_inheritance",
                    "PASS/verification evidence from a previous commit or another SHA \
                     cannot be cited as current; evidence is bound to its SHA",
                    serde_json::json!({"check": "evidence_inheritance", "evidence": evidence}),
                );
            }
            // 7. Commit marker vs change kind (audit proposal 5), a
            // hard check before the approval gate: approval cannot
            // override it. Judged on the actual paths (touched +
            // deleted + renamed), never a caller-reported kind.
            let marker_rules = match inner.marker_rules() {
                Ok(r) => r,
                Err(_) => return Inner::audit_unavailable(),
            };
            let mut marker_paths: Vec<String> = paths.clone();
            for raw in p.deleted_paths.iter().chain(p.renamed_paths.iter()) {
                if let Some(path) = normalize_path(raw) {
                    if !marker_paths.contains(&path) {
                        marker_paths.push(path);
                    }
                }
            }
            match check_commit_marker(p.commit_message.as_deref(), &marker_paths, &marker_rules) {
                Ok(Some(warning)) => warnings.push(warning),
                Ok(None) => {}
                Err(v) => {
                    return inner.reject_token_request_detail(
                        now, &p, "commit_marker_mismatch", &v.reason, v.detail,
                    );
                }
            }
            // Repository lookup target shared by pre-checks 4 and 5
            // (and the entrypoint gate). Precedence: session
            // declaration (bound at declare time) > token request >
            // AI_GATEWAY_CI_REPO.
            let clean = |v: &Option<String>| {
                v.clone()
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
            };
            let lookup_target: Option<(String, String, String)> =
                match (clean(&session.ci_owner), clean(&session.ci_repo)) {
                    (Some(o), Some(r)) => Some((
                        o,
                        r,
                        clean(&session.ci_branch).unwrap_or_else(|| "main".into()),
                    )),
                    _ => match (clean(&p.ci_owner), clean(&p.ci_repo)) {
                        (Some(o), Some(r)) => Some((
                            o,
                            r,
                            clean(&p.ci_branch).unwrap_or_else(|| "main".into()),
                        )),
                        _ => inner.github.ci_target.clone(),
                    },
                };
            // 4. Policy premise: referenced paths must exist in the
            // actual repository. The gateway fetches the git tree
            // itself (audit proposal 3); caller-reported
            // existing_paths are audit context only and never
            // override the scan. Failure policy: fail-closed, but
            // scoped to requests that actually cite policy_refs —
            // a commit citing no policy premise is not blocked by
            // this check (the CI check below still applies).
            // Rationale: a policy premise the gateway cannot verify
            // is exactly how retired-tree obligations survived for
            // weeks; the remedy is cheap (declare the repository,
            // set AI_GATEWAY_CI_REPO, or retry).
            if !p.policy_refs.is_empty() {
                if inner.github.ci_mode == CiCheckMode::CallerReported {
                    // Unit-test-only path (no env/MCP switch reaches
                    // it): keep the original fixture semantics.
                    let existing: Vec<String> = p
                        .existing_paths
                        .iter()
                        .filter_map(|s| normalize_path(s))
                        .collect();
                    let mut missing: Vec<String> = Vec::new();
                    for raw_ref in &p.policy_refs {
                        let Some(r) = normalize_path(raw_ref) else {
                            missing.push(raw_ref.clone());
                            continue;
                        };
                        let found = existing.iter().any(|e| {
                            e == &r || e.starts_with(&format!("{r}/")) || path_within(&r, e)
                        });
                        if !found {
                            missing.push(r);
                        }
                    }
                    if !missing.is_empty() {
                        return inner.reject_token_request_detail(
                            now, &p, "policy_premise_mismatch",
                            "policy/instructions reference paths that do not exist; \
                             reconcile the policy with the actual repository first",
                            serde_json::json!({
                                "check": "policy_premise",
                                "source": "caller_reported",
                                "missing_refs": missing,
                            }),
                        );
                    }
                } else {
                    let Some((owner, repo, branch)) = lookup_target.clone() else {
                        return inner.reject_token_request_detail(
                            now, &p, "policy_premise_unavailable",
                            "policy_refs given but no repository lookup target: \
                             declare github_owner/github_repo in session_declare, \
                             pass ci_owner/ci_repo, or set AI_GATEWAY_CI_REPO; \
                             commit tokens citing a policy premise are refused \
                             while it cannot be verified (fail-closed)",
                            serde_json::json!({
                                "check": "policy_premise",
                                "source": "gateway_api",
                                "lookup_error": "no_target",
                                "policy_refs": p.policy_refs,
                                "caller_reported_existing_paths": p.existing_paths.len(),
                            }),
                        );
                    };
                    if !(valid_repo_part(&owner)
                        && valid_repo_part(&repo)
                        && valid_branch(&branch))
                    {
                        return inner.reject_token_request_detail(
                            now, &p, "policy_premise_unavailable",
                            "repository lookup target is not a valid \
                             owner/repo/branch; commit tokens citing a policy \
                             premise are refused while it cannot be verified \
                             (fail-closed)",
                            serde_json::json!({
                                "check": "policy_premise",
                                "source": "gateway_api",
                                "lookup_error": "invalid_target",
                                "policy_refs": p.policy_refs,
                            }),
                        );
                    }
                    match fetch_repo_tree(&inner.github, &owner, &repo, &branch) {
                        Err(e) => {
                            return inner.reject_token_request_detail(
                                now, &p, "policy_premise_unavailable",
                                "gateway could not fetch the repository tree; \
                                 commit tokens citing a policy premise are \
                                 refused while it cannot be verified \
                                 (fail-closed). Retry, or check \
                                 AI_GATEWAY_GITHUB_TOKEN / network",
                                serde_json::json!({
                                    "check": "policy_premise",
                                    "source": "gateway_api",
                                    "lookup_target": format!("{owner}/{repo}@{branch}"),
                                    "lookup_error": e,
                                    "policy_refs": p.policy_refs,
                                    "caller_reported_existing_paths": p.existing_paths.len(),
                                }),
                            );
                        }
                        Ok(tree) => {
                            let missing = missing_policy_refs(&p.policy_refs, &tree);
                            if !missing.is_empty() && tree.truncated {
                                // An incomplete tree cannot prove a
                                // path is missing; that is "unknown",
                                // not a mismatch.
                                return inner.reject_token_request_detail(
                                    now, &p, "policy_premise_unavailable",
                                    "repository tree response was truncated, \
                                     so the cited policy paths cannot be \
                                     verified; commit tokens citing a policy \
                                     premise are refused (fail-closed)",
                                    serde_json::json!({
                                        "check": "policy_premise",
                                        "source": "gateway_api",
                                        "lookup_target": format!("{owner}/{repo}@{branch}"),
                                        "lookup_error": "tree_truncated",
                                        "tree_sha": tree.sha,
                                        "unverified_refs": missing,
                                    }),
                                );
                            }
                            if !missing.is_empty() {
                                return inner.reject_token_request_detail(
                                    now, &p, "policy_premise_mismatch",
                                    "policy/instructions reference paths that \
                                     do not exist in the actual repository \
                                     tree; reconcile the policy with the \
                                     repository first",
                                    serde_json::json!({
                                        "check": "policy_premise",
                                        "source": "gateway_api",
                                        "lookup_target": format!("{owner}/{repo}@{branch}"),
                                        "tree_sha": tree.sha,
                                        "missing_refs": missing,
                                        "caller_reported_existing_paths": p.existing_paths.len(),
                                    }),
                                );
                            }
                        }
                    }
                }
            }
            // 5. Consecutive CI failure must be explicitly
            // acknowledged. The gateway queries GitHub Actions
            // itself; caller-reported counts are audit context only
            // and never override the lookup (audit proposal 1).
            let ack = p.ci_failure_ack.clone().unwrap_or_default();
            if inner.github.ci_mode == CiCheckMode::CallerReported {
                // Unit-test-only path (no env/MCP switch reaches it):
                // keep the original fixture semantics.
                if p.ci_consecutive_failures.unwrap_or(0) >= 2 {
                    let step = p.ci_failure_step.clone().unwrap_or_default();
                    let names_step = step.is_empty()
                        || ack.to_lowercase().contains(&step.to_lowercase());
                    if !(names_step && ack_recognizes(&ack)) {
                        return inner.reject_token_request_detail(
                            now, &p, "ci_failure_unacknowledged",
                            "the same CI step has failed consecutively; acknowledge the \
                             failing step explicitly before a new commit token",
                            serde_json::json!({
                                "check": "ci_consecutive_failure",
                                "step": step,
                                "consecutive_failures": p.ci_consecutive_failures,
                                "source": "caller_reported",
                            }),
                        );
                    }
                }
            } else {
                let Some((owner, repo, branch)) = lookup_target.clone() else {
                    return inner.reject_token_request_detail(
                        now, &p, "ci_status_unavailable",
                        "no CI lookup target: declare github_owner/github_repo in \
                         session_declare, pass ci_owner/ci_repo, or set \
                         AI_GATEWAY_CI_REPO; commit tokens are refused while CI \
                         status is unknown (fail-closed)",
                        serde_json::json!({
                            "check": "ci_consecutive_failure",
                            "source": "gateway_api",
                            "lookup_error": "no_target",
                        }),
                    );
                };
                if !(valid_repo_part(&owner) && valid_repo_part(&repo) && valid_branch(&branch))
                {
                    return inner.reject_token_request_detail(
                        now, &p, "ci_status_unavailable",
                        "CI lookup target is not a valid owner/repo/branch; \
                         commit tokens are refused while CI status is unknown \
                         (fail-closed)",
                        serde_json::json!({
                            "check": "ci_consecutive_failure",
                            "source": "gateway_api",
                            "lookup_error": "invalid_target",
                        }),
                    );
                }
                match ci_failure_streaks(&inner.github, &owner, &repo, &branch) {
                    Err(e) => {
                        return inner.reject_token_request_detail(
                            now, &p, "ci_status_unavailable",
                            "gateway could not query GitHub Actions; commit tokens \
                             are refused while CI status is unknown (fail-closed). \
                             Retry, or check AI_GATEWAY_GITHUB_TOKEN / network",
                            serde_json::json!({
                                "check": "ci_consecutive_failure",
                                "source": "gateway_api",
                                "lookup_target": format!("{owner}/{repo}@{branch}"),
                                "lookup_error": e,
                                "caller_reported_failures": p.ci_consecutive_failures,
                            }),
                        );
                    }
                    Ok(streaks) => {
                        for streak in &streaks {
                            let ack_lower = ack.to_lowercase();
                            let names_it = ack_lower.contains(&streak.workflow.to_lowercase())
                                || streak
                                    .failed_steps
                                    .iter()
                                    .any(|step| ack_lower.contains(&step.to_lowercase()));
                            if !(names_it && ack_recognizes(&ack)) {
                                return inner.reject_token_request_detail(
                                    now, &p, "ci_failure_unacknowledged",
                                    "gateway CI lookup found a workflow failing \
                                     consecutively; acknowledge the failing workflow \
                                     or step explicitly before a new commit token",
                                    serde_json::json!({
                                        "check": "ci_consecutive_failure",
                                        "source": "gateway_api",
                                        "lookup_target": format!("{owner}/{repo}@{branch}"),
                                        "workflow": streak.workflow,
                                        "step": streak.failed_steps.first().cloned().unwrap_or_default(),
                                        "failed_steps": streak.failed_steps,
                                        "consecutive_failures": streak.consecutive_failures,
                                        "caller_reported_failures": p.ci_consecutive_failures,
                                    }),
                                );
                            }
                        }
                    }
                }
                // 6. Orphan-check entrypoint audit (0.5.0): refresh
                // when the cached audit is stale; unacknowledged
                // orphan candidates refuse the commit token, an
                // unavailable audit only warns (module comment).
                let orphan_ack = p.orphan_check_ack.clone().unwrap_or_default();
                match inner.entrypoint_gate(
                    now, &p.session_id, &owner, &repo, &branch, &orphan_ack,
                ) {
                    Err(_) => return Inner::audit_unavailable(),
                    Ok(Ok(Some(warning))) => warnings.push(warning),
                    Ok(Ok(None)) => {}
                    Ok(Err((orphans, entrypoints))) => {
                        return inner.reject_token_request_detail(
                            now, &p, "orphan_checks_unacknowledged",
                            "entrypoint audit found check files no CI/script entrypoint                              reaches; connect them to an entrypoint, or acknowledge by                              naming an orphan path in orphan_check_ack",
                            serde_json::json!({
                                "check": "orphan_check_entrypoint",
                                "source": "gateway_api",
                                "lookup_target": format!("{owner}/{repo}@{branch}"),
                                "orphan_candidates": orphans,
                                "entrypoints_checked": entrypoints,
                            }),
                        );
                    }
                }
            }
        }

        // --- Approval gate (pre-check 2 deletion/move + approval
        // actions). Only the local CLI can approve; the approval is
        // bound to this exact request hash, single-use, and expiring.
        let approval_needed =
            APPROVAL_REQUIRED_ACTIONS.contains(&p.action.as_str()) || deletion;
        let mut approved_id: Option<String> = None;
        if approval_needed {
            let request_hash = approval_request_hash(&p, &paths, deletion);
            match &p.approval_id {
                None => {
                    let mut raw = [0u8; 8];
                    if getrandom::fill(&mut raw).is_err() {
                        return inner.reject_token_request(
                            now, &p, "entropy_unavailable", "could not create an approval request",
                        );
                    }
                    let approval_id = format!(
                        "apr-{}",
                        raw.iter().map(|b| format!("{b:02x}")).collect::<String>()
                    );
                    let detail = serde_json::json!({
                        "action": p.action, "paths": paths, "base_sha": p.base_sha,
                        "deletion": deletion, "deleted_paths": p.deleted_paths,
                        "renamed_paths": p.renamed_paths, "reason": p.reason,
                        "commit_message": p.commit_message,
                    });
                    if inner
                        .db
                        .execute(
                            "INSERT INTO approvals (id, session_id, action, request_hash, detail_json, status, created_at, expires_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
                            params![
                                approval_id,
                                p.session_id,
                                p.action,
                                request_hash,
                                detail.to_string(),
                                now,
                                now + APPROVAL_REQUEST_TTL_SECONDS
                            ],
                        )
                        .is_err()
                    {
                        return Inner::audit_unavailable();
                    }
                    return inner.reject_token_request_detail(
                        now, &p, "approval_required",
                        "this action needs user approval (issue_close, policy_change, or \
                         deletion/move); ask the user to approve via the local CLI, then \
                         retry with approval_id",
                        serde_json::json!({
                            "check": "deletion_or_move",
                            "approval_id": approval_id,
                            "approve_command": format!("ai-gateway approve {approval_id}"),
                            "approval_expires_at": now + APPROVAL_REQUEST_TTL_SECONDS,
                        }),
                    );
                }
                Some(id) => {
                    let row: Result<Option<(String, String, i64, Option<i64>)>, _> = inner
                        .db
                        .query_row(
                            "SELECT status, request_hash, expires_at, used_at FROM approvals WHERE id = ?1",
                            params![id],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .map(Some)
                        .or_else(|e| match e {
                            rusqlite::Error::QueryReturnedNoRows => Ok(None),
                            other => Err(other),
                        });
                    let valid = match row {
                        Ok(Some((status, hash, expires_at, used_at))) => {
                            status == "approved"
                                && hash == request_hash
                                && used_at.is_none()
                                && now <= expires_at
                        }
                        Ok(None) => false,
                        Err(_) => return Inner::audit_unavailable(),
                    };
                    if !valid {
                        return inner.reject_token_request_detail(
                            now, &p, "approval_invalid",
                            "approval_id is unknown, pending, expired, already used, or \
                             bound to a different request scope",
                            serde_json::json!({"approval_id": id}),
                        );
                    }
                    approved_id = Some(id.clone());
                }
            }
        }

        let mut secret = [0u8; 32];
        if getrandom::fill(&mut secret).is_err() {
            return inner.reject_token_request(
                now, &p, "entropy_unavailable", "could not generate a token",
            );
        }
        let token_plain: String = secret.iter().map(|b| format!("{b:02x}")).collect();
        let token_hash = sha256_hex(token_plain.as_bytes());
        let expires_at = now + ttl;
        // Approval burn, token row (hash only), and audit row commit
        // together. The approval UPDATE is conditional, so two
        // processes racing with the same approval_id cannot both
        // issue; the loser is refused as approval_invalid.
        let issued = (|| -> Result<Result<String, ()>, String> {
            inner.tx_begin()?;
            if let Some(id) = &approved_id {
                let changed = inner.db.execute(
                    "UPDATE approvals SET status = 'used', used_at = ?1
                     WHERE id = ?2 AND status = 'approved' AND used_at IS NULL AND expires_at >= ?1",
                    params![now, id],
                ).map_err(|e| e.to_string())?;
                if changed == 0 {
                    inner.tx_rollback();
                    return Ok(Err(()));
                }
            }
            let token_id = inner.next_id("token", "tok")?;
            inner.db.execute(
                "INSERT INTO tokens (id, session_id, action, paths, base_sha, token_hash, expires_at, used_at, created_at, approved, approval_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9, ?10)",
                params![
                    token_id,
                    p.session_id,
                    p.action,
                    serde_json::json!(paths).to_string(),
                    p.base_sha,
                    token_hash,
                    expires_at,
                    now,
                    if approved_id.is_some() { 1 } else { 0 },
                    approved_id
                ],
            ).map_err(|e| e.to_string())?;
            inner.audit(
                now, Some(&p.session_id), "token_request", Some(&p.action), "ISSUED", "",
                Some(&token_id),
                &serde_json::json!({"paths": paths, "base_sha": p.base_sha,
                                     "expires_at": expires_at, "reason": p.reason,
                                     "approval_id": approved_id}),
            )?;
            inner.tx_commit()?;
            Ok(Ok(token_id))
        })();
        let token_id = match issued {
            Ok(Ok(id)) => id,
            Ok(Err(())) => {
                return inner.reject_token_request_detail(
                    now, &p, "approval_invalid",
                    "approval_id was already used by a concurrent request",
                    serde_json::json!({"approval_id": approved_id}),
                );
            }
            Err(_) => {
                inner.tx_rollback();
                return Inner::audit_unavailable();
            }
        };
        let mut issued_json = serde_json::json!({
            "verdict": "ISSUED",
            "token_id": token_id,
            "token": token_plain,
            "action": p.action,
            "paths": paths,
            "base_sha": p.base_sha,
            "expires_at": expires_at,
            "next": "쓰기 시점에 token_consume으로 검증·소진한다. 토큰은 1회용이다",
        });
        if !warnings.is_empty() {
            issued_json["warnings"] = serde_json::json!(warnings);
        }
        issued_json
    }

    fn consume_token(&self, p: TokenConsumeParams, now: i64) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        let token_hash = sha256_hex(p.token.as_bytes());
        let loaded = match inner.load_token_by_hash(&token_hash) {
            Ok(v) => v,
            Err(_) => return Inner::audit_unavailable(),
        };
        let Some(record) = loaded else {
            return inner.reject_token_consume(
                now, &p, "unknown_token", "token was not issued by this gateway", None,
            );
        };
        let tid = Some(record.id.as_str());
        if record.session_id != p.session_id {
            return inner.reject_token_consume(
                now, &p, "session_mismatch", "token belongs to a different session", tid,
            );
        }
        if record.action != p.action {
            return inner.reject_token_consume(
                now, &p, "action_mismatch", "token was issued for a different action", tid,
            );
        }
        if record.used {
            return inner.reject_token_consume(
                now, &p, "token_reused", "token has already been consumed", tid,
            );
        }
        if now > record.expires_at {
            return inner.reject_token_consume(
                now, &p, "token_expired", "token has expired; request a new one", tid,
            );
        }
        if p.base_sha != record.base_sha {
            return inner.reject_token_consume(
                now, &p, "base_sha_mismatch",
                "base SHA changed since issuance; re-declare the session", tid,
            );
        }
        if p.paths.is_empty() {
            return inner.reject_token_consume(
                now, &p, "paths_required", "paths must name what this write touches", tid,
            );
        }
        for raw in &p.paths {
            let Some(path) = normalize_path(raw) else {
                return inner.reject_token_consume(
                    now, &p, "invalid_path",
                    "paths must be repo-relative without .. or absolute prefixes", tid,
                );
            };
            if !record.paths.iter().any(|t| path_within(&path, t)) {
                return inner.reject_token_consume(
                    now, &p, "out_of_scope",
                    "path is outside the paths this token was issued for", tid,
                );
            }
        }
        // All checks passed. The burn itself is a conditional UPDATE
        // inside a transaction with the audit row, so a second gateway
        // process racing the same token gets token_reused, and an
        // audit failure leaves the token unburned (fail-closed).
        match inner.burn_token_tx(now, &record, &p.paths, "") {
            Ok(true) => {}
            Ok(false) => {
                return inner.reject_token_consume(
                    now, &p, "token_reused", "token has already been consumed", tid,
                );
            }
            Err(_) => return Inner::audit_unavailable(),
        }
        serde_json::json!({
            "verdict": "CONSUMED",
            "token_id": record.id,
            "action": record.action,
            "paths": p.paths,
            "base_sha": record.base_sha,
        })
    }
}

// ---------------------------------------------------------------------
// M3 GitHub write proxy (design 9.2, 9.5). The gateway process holds
// the only GitHub credential, read from the environment. Every write
// consumes its per-action token first; refusals decidable before the
// write do not burn the token, API failures after the burn leave it
// burned (ambiguous outcome => fresh token to retry).
// ---------------------------------------------------------------------

fn valid_repo_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !s.starts_with('.')
}

fn valid_branch(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.contains("..")
        && !s.starts_with('/')
        && !s.ends_with('/')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
}

struct GithubError {
    status: Option<u16>,
    message: String,
}

// ---- Pre-check 5 (0.4.0): gateway-side CI status lookup ----
//
// Audit finding (byeolmuri-history-audit, proposal 1): when the
// consecutive-failure check trusted caller-supplied counts, the AI
// could bypass it by simply omitting them. The gateway now queries
// GitHub Actions itself. Caller-reported ci_consecutive_failures /
// ci_failure_step are kept only as audit context; when they disagree
// with the lookup, the lookup wins.
//
// Verdict rule: per workflow, look at the most recent completed runs
// on the branch (newest first). `failure` / `timed_out` /
// `startup_failure` count toward the streak; `cancelled` / `skipped`
/// / `neutral` are transparent (superseded runs say nothing about
/// health); `success` breaks the streak. A streak of 2+ in any
/// workflow requires an acknowledgement naming that workflow or one
/// of its failed steps (fetched from the latest failed run's jobs).
//
// Failure policy (fail-closed): no lookup target, an invalid target,
// or a failed query (network, HTTP error, rate limit) refuses the
// commit token with `ci_status_unavailable`. Rationale: the check
// exists because unacknowledged red CI accumulated for days; letting
// "unknown" pass would reopen exactly that hole, and the remedy is
// cheap (declare the repository, set AI_GATEWAY_CI_REPO, or retry).
// Only commit tokens are gated; read/issue actions are unaffected,
// and a token already issued is not revoked by a later outage.

struct CiStreak {
    workflow: String,
    consecutive_failures: i64,
    failed_steps: Vec<String>,
}

fn percent_encode(v: &str) -> String {
    let mut out = String::new();
    for b in v.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// One unauthenticated-or-authenticated GET against the Actions API.
/// The credential, when configured, is sent only as a header and is
/// never included in errors, responses, or the audit log. Without a
/// credential this still works for public repositories.
fn ci_api_get(
    config: &GithubConfig,
    path: &str,
) -> Result<serde_json::Value, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .build();
    let url = format!("{}{}", config.api_base, path);
    let mut req = agent
        .get(&url)
        .set("Accept", "application/vnd.github+json")
        .set("X-GitHub-Api-Version", "2022-11-28")
        .set("User-Agent", "ai-gateway");
    if let Some(token) = &config.token {
        req = req.set("Authorization", &format!("Bearer {token}"));
    }
    match req.call() {
        Ok(resp) => resp
            .into_json()
            .map_err(|_| "GitHub Actions response was not valid JSON".to_string()),
        Err(ureq::Error::Status(code, _)) => {
            Err(format!("GitHub Actions lookup returned HTTP {code}"))
        }
        Err(ureq::Error::Transport(t)) => {
            Err(format!("GitHub Actions lookup transport error: {}", t.kind()))
        }
    }
}

/// Query recent completed runs and compute per-workflow failure
/// streaks. Err means "status unknown" and the caller refuses
/// fail-closed; Ok(vec![]) means no workflow is on a 2+ streak.
fn ci_failure_streaks(
    config: &GithubConfig,
    owner: &str,
    repo: &str,
    branch: &str,
) -> Result<Vec<CiStreak>, String> {
    let path = format!(
        "/repos/{owner}/{repo}/actions/runs?branch={}&status=completed&per_page=50",
        percent_encode(branch)
    );
    let body = ci_api_get(config, &path)?;
    let runs = body["workflow_runs"]
        .as_array()
        .ok_or("GitHub Actions response had no workflow_runs")?;
    // Preserve first-seen (newest) workflow order.
    let mut order: Vec<String> = Vec::new();
    let mut streaks: std::collections::HashMap<String, (i64, bool, Option<i64>)> =
        std::collections::HashMap::new();
    for run in runs {
        if run["status"].as_str() != Some("completed") {
            continue;
        }
        if let Some(b) = run["head_branch"].as_str() {
            if b != branch {
                continue;
            }
        }
        let workflow = run["name"].as_str().unwrap_or("(unnamed workflow)").to_string();
        if !streaks.contains_key(&workflow) {
            order.push(workflow.clone());
            streaks.insert(workflow.clone(), (0, false, None));
        }
        let entry = streaks.get_mut(&workflow).unwrap();
        if entry.1 {
            continue; // streak already broken by a success
        }
        match run["conclusion"].as_str() {
            Some("failure") | Some("timed_out") | Some("startup_failure") => {
                entry.0 += 1;
                if entry.2.is_none() {
                    entry.2 = run["id"].as_i64();
                }
            }
            Some("success") => entry.1 = true,
            _ => {} // cancelled/skipped/neutral: transparent
        }
    }
    let mut out = Vec::new();
    for workflow in order {
        let (count, _, latest_failed_run) = streaks[&workflow];
        if count < 2 {
            continue;
        }
        // Best-effort failed-step names from the latest failed run,
        // so the acknowledgement can name a step (the 별무리 fixture
        // shape). A jobs lookup failure does not change the verdict:
        // naming the workflow is always sufficient.
        let mut failed_steps: Vec<String> = Vec::new();
        if let Some(run_id) = latest_failed_run {
            let jobs_path =
                format!("/repos/{owner}/{repo}/actions/runs/{run_id}/jobs?per_page=100");
            if let Ok(jobs_body) = ci_api_get(config, &jobs_path) {
                if let Some(jobs) = jobs_body["jobs"].as_array() {
                    for job in jobs {
                        if let Some(steps) = job["steps"].as_array() {
                            for step in steps {
                                if step["conclusion"].as_str() == Some("failure") {
                                    if let Some(name) = step["name"].as_str() {
                                        if !failed_steps.iter().any(|n| n == name) {
                                            failed_steps.push(name.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        out.push(CiStreak {
            workflow,
            consecutive_failures: count,
            failed_steps,
        });
    }
    Ok(out)
}

// ---- Pre-check 4 (0.6.0): gateway-side policy-premise scan ----
//
// Audit finding (byeolmuri-history-audit, proposal 3): the
// policy-premise check trusted the caller's existing_paths list —
// a self-report. An AI citing a retired tree (src/App.tsx after
// the TypeScript retirement) could simply claim the paths exist.
// The gateway now fetches the recursive git tree itself (the path
// built for the 0.5.0 entrypoint audit) and checks policy_refs
// against it. Caller-reported existing_paths are audit context
// only; when they disagree with the scan, the scan wins in both
// directions (a claimed path that is absent is missing; a path
// the caller omitted but the tree has, passes).
//
// Reference kinds: a trailing slash (or /**, /*) marks a directory
// reference, which must resolve to a tree entry or to paths under
// it — a file with that name does not satisfy it. A plain reference
// resolves to a blob, a tree, or anything under it (directory
// cited without a slash). A parent directory existing does NOT
// make a cited file exist (docs/ present, docs/guide.md absent is
// a mismatch). "." / "./" cite the repository root.
//
// Failure policy (fail-closed, scoped): no target, an invalid
// target, a failed tree fetch, or a truncated tree that leaves a
// cited path unverified refuses the commit token with
// `policy_premise_unavailable` — but only when policy_refs are
// actually cited. A commit citing no policy premise is unaffected
// by this check. Rationale: an unverifiable premise is how
// retired-tree obligations survived; the remedy is cheap (declare
// the repository, set AI_GATEWAY_CI_REPO, or retry).

#[derive(Debug, Clone)]
struct RepoTree {
    sha: String,
    truncated: bool,
    blobs: Vec<String>,
    trees: Vec<String>,
}

/// Fetch the recursive git tree for a branch. Same credential rules
/// as ci_api_get: header only, never logged or returned; without a
/// credential this works for public repositories.
fn fetch_repo_tree(
    config: &GithubConfig,
    owner: &str,
    repo: &str,
    branch: &str,
) -> Result<RepoTree, String> {
    let tree_path = format!("/repos/{owner}/{repo}/git/trees/{branch}?recursive=1");
    let body = ci_api_get(config, &tree_path)
        .map_err(|e| e.replace("GitHub Actions", "GitHub tree"))?;
    let entries = body["tree"]
        .as_array()
        .ok_or("GitHub tree response had no tree array")?;
    let mut blobs = Vec::new();
    let mut trees = Vec::new();
    for entry in entries {
        let Some(path) = entry["path"].as_str() else {
            continue;
        };
        match entry["type"].as_str() {
            Some("blob") => blobs.push(path.to_string()),
            Some("tree") => trees.push(path.to_string()),
            _ => {}
        }
    }
    Ok(RepoTree {
        sha: body["sha"].as_str().unwrap_or_default().to_string(),
        truncated: body["truncated"].as_bool().unwrap_or(false),
        blobs,
        trees,
    })
}

/// Policy references that do not resolve in the fetched tree, in
/// citation order. See the module comment for reference kinds.
fn missing_policy_refs(refs: &[String], tree: &RepoTree) -> Vec<String> {
    let mut missing = Vec::new();
    for raw_ref in refs {
        let trimmed = raw_ref.trim().replace('\\', "/");
        if trimmed == "." || trimmed == "./" {
            continue; // repository root always exists
        }
        let directory_ref = trimmed.ends_with('/')
            || trimmed.ends_with("/**")
            || trimmed.ends_with("/*");
        let base = trimmed
            .strip_suffix("/**")
            .or_else(|| trimmed.strip_suffix("/*"))
            .unwrap_or(&trimmed);
        let Some(r) = normalize_path(base) else {
            missing.push(raw_ref.clone());
            continue;
        };
        let under = |paths: &[String]| {
            paths.iter().any(|e| e.starts_with(&format!("{r}/")))
        };
        let found = if directory_ref {
            tree.trees.iter().any(|e| e == &r) || under(&tree.blobs) || under(&tree.trees)
        } else {
            tree.blobs.iter().any(|e| e == &r)
                || tree.trees.iter().any(|e| e == &r)
                || under(&tree.blobs)
                || under(&tree.trees)
        };
        if !found {
            missing.push(r);
        }
    }
    missing
}

// ---- Entrypoint audit (0.5.0): orphan check detection ----
//
// Audit finding (byeolmuri-history-audit, proposal 2): check files
// can sit in a repository for weeks without any CI or script
// entrypoint executing them (별무리's two ledger tests, the
// ui-visual-evidence workflow). A written rule cannot notice its
// own non-execution, so the gateway audits reachability itself:
// it fetches the repository tree and the entrypoint files
// (workflows, package.json, Make/just/Task files, CI configs, and
// scripts those entrypoints reference) directly from the GitHub
// API — caller-reported file lists are never trusted — and
// classifies every check file as reached, possibly reached
// (dynamic reference), or an orphan candidate.
//
// False positives are handled honestly rather than hidden:
// - a glob pattern in an entrypoint that matches the file counts
//   as reached (the pattern is reported);
// - a bare test-runner invocation counts as reaching the files
//   that runner auto-discovers (cargo test -> crate tests/*.rs,
//   go test -> *_test.go, pytest/node --test/vitest/jest with no
//   explicit file argument -> their default discovery sets);
// - a directory passed as an argument to some other command is
//   "possibly reached" (dynamic), not an orphan;
// - entrypoint files that could not be fetched are listed, and
//   orphans found in that state do not gate commit tokens.
//
// Gating policy: this is a hygiene signal, not a safety boundary,
// so it is deliberately softer than the CI status check. A commit
// token request refreshes the audit when the cached result for
// the target is older than ENTRYPOINT_AUDIT_FRESH_SECONDS; if the
// refresh fails, the token still issues with a warning (returned
// and audit-logged). If orphan candidates exist, the request must
// carry orphan_check_ack naming one orphan path; the
// acknowledgement is remembered for the identical orphan set, so
// the same known orphans do not tax every commit, but a changed
// orphan set asks again. check_entrypoint_audit runs the same
// audit on demand.

const ENTRYPOINT_AUDIT_FRESH_SECONDS: i64 = 7 * 24 * 60 * 60;
const MAX_ENTRYPOINT_FILES: usize = 120;

#[derive(Debug, Clone)]
struct OrphanCheck {
    path: String,
    note: String,
}

#[derive(Debug, Clone)]
struct EntrypointAudit {
    tree_sha: String,
    truncated: bool,
    check_files: Vec<String>,
    entrypoints: Vec<String>,
    entrypoint_fetch_failures: Vec<String>,
    reached: Vec<OrphanCheck>,
    possibly_reached: Vec<OrphanCheck>,
    orphans: Vec<OrphanCheck>,
}

impl EntrypointAudit {
    fn orphan_paths(&self) -> Vec<String> {
        self.orphans.iter().map(|o| o.path.clone()).collect()
    }
    fn to_json(&self, owner: &str, repo: &str, branch: &str, checked_at: i64) -> serde_json::Value {
        let items = |v: &[OrphanCheck]| {
            v.iter()
                .map(|o| serde_json::json!({"path": o.path, "note": o.note}))
                .collect::<Vec<_>>()
        };
        serde_json::json!({
            "target": format!("{owner}/{repo}@{branch}"),
            "tree_sha": self.tree_sha,
            "tree_truncated": self.truncated,
            "checked_at": checked_at,
            "check_files": self.check_files,
            "entrypoints_checked": self.entrypoints,
            "entrypoint_fetch_failures": self.entrypoint_fetch_failures,
            "reached": items(&self.reached),
            "possibly_reached": items(&self.possibly_reached),
            "orphan_candidates": items(&self.orphans),
            "orphan_count": self.orphans.len(),
        })
    }
}

/// Code-file extensions a check file can have. Data/fixture files
/// under tests/ (json, snapshots, images) are not checks.
fn is_code_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    match name.rsplit('.').next() {
        Some(ext) if ext != name => matches!(
            ext.to_lowercase().as_str(),
            "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "py" | "go"
                | "java" | "kt" | "kts" | "cs" | "rb" | "php" | "sh" | "ps1"
                | "c" | "cc" | "cpp" | "swift" | "scala" | "ex" | "exs" | "erl"
        ),
        _ => false,
    }
}

/// Support files that live beside tests but are not themselves
/// checks (fixtures, helpers, conftest).
fn is_test_support_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_lowercase();
    name == "conftest.py"
        || name.starts_with("test_helper")
        || name.starts_with("test-helpers")
        || name.contains(".fixture.")
        || path.contains("/fixtures/")
        || path.contains("/__fixtures__/")
        || path.contains("/testdata/")
        || path.contains("/snapshots/")
        || path.contains("/__snapshots__/")
}

fn is_check_file(path: &str) -> bool {
    if !is_code_file(path) || is_test_support_file(path) {
        return false;
    }
    let lower = path.to_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower).to_string();
    let in_test_dir = lower.split('/').any(|seg| {
        matches!(seg, "tests" | "test" | "__tests__" | "spec" | "specs")
    });
    let name_pattern = name.contains(".test.")
        || name.contains(".spec.")
        || name.contains("_test.")
        || name.starts_with("test_")
        || name.starts_with("test-")
        || name.ends_with("test.java")
        || name.ends_with("tests.java")
        || name.ends_with("test.kt")
        || name.ends_with("tests.kt")
        || name.ends_with("test.cs")
        || name.ends_with("tests.cs")
        || name.contains(".tests.");
    in_test_dir || name_pattern
}

/// Primary entrypoints: files whose contents decide what runs.
fn is_entrypoint_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    (path.starts_with(".github/workflows/")
        && (name.ends_with(".yml") || name.ends_with(".yaml")))
        || name == "package.json"
        || matches!(
            name,
            "Makefile" | "makefile" | "GNUmakefile" | "justfile" | "Justfile"
                | "Taskfile.yml" | "Taskfile.yaml" | ".gitlab-ci.yml"
                | "azure-pipelines.yml" | "Jenkinsfile" | "bitbucket-pipelines.yml"
        )
        || path == ".circleci/config.yml"
}

/// Scripts are secondary entrypoints: they only count when a
/// primary entrypoint references them (workflow -> script -> test).
/// An unreferenced script referencing a test proves nothing.
fn is_script_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_lowercase();
    (path.starts_with("scripts/") || path.contains("/scripts/"))
        && [".sh", ".ps1", ".bat", ".cmd", ".py", ".mjs", ".js", ".ts", ".rb"]
            .iter()
            .any(|e| name.ends_with(e))
}

/// Wildcard match where `*` stays inside one path segment and `**`
/// crosses segments. `?` matches one non-separator character.
fn glob_match(pattern: &str, text: &str) -> bool {
    fn inner(p: &[u8], t: &[u8]) -> bool {
        if p.is_empty() {
            return t.is_empty();
        }
        if p.starts_with(b"**/") {
            // **/ matches zero or more leading segments.
            if inner(&p[3..], t) {
                return true;
            }
            return match t.iter().position(|&c| c == b'/') {
                Some(i) => inner(p, &t[i + 1..]),
                None => false,
            };
        }
        if p.starts_with(b"**") {
            for i in 0..=t.len() {
                if inner(&p[2..], &t[i..]) {
                    return true;
                }
            }
            return false;
        }
        if p[0] == b'*' {
            for i in 0..=t.len() {
                if i > 0 && t[i - 1] == b'/' {
                    break;
                }
                if inner(&p[1..], &t[i..]) {
                    return true;
                }
            }
            return false;
        }
        if t.is_empty() {
            return false;
        }
        if p[0] == b'?' {
            return t[0] != b'/' && inner(&p[1..], &t[1..]);
        }
        p[0] == t[0] && inner(&p[1..], &t[1..])
    }
    inner(pattern.as_bytes(), text.as_bytes())
}

/// Tokens of an entrypoint corpus (split on whitespace and quoting
/// punctuation), trimmed of leading ./ and trailing punctuation.
fn corpus_tokens(corpus: &str) -> Vec<String> {
    corpus
        .split(|c: char| {
            c.is_whitespace()
                || matches!(c, '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}'
                    | ',' | ';' | '|' | '<' | '>' | '=' | ':')
        })
        .map(|t| {
            t.trim_start_matches("./")
                .trim_end_matches(['.', ')', ']', '}', '"', '\'', '`'])
                .to_string()
        })
        .filter(|t| !t.is_empty())
        .collect()
}

/// A corpus line invokes `runner` without naming an explicit check
/// file, i.e. the runner's own discovery decides what runs. A line
/// naming a specific file (node --test tests/ui.test.mjs) reaches
/// only that file, which the direct-reference rule already covers;
/// treating it as discovery is exactly how 별무리's ledger tests
/// would have been missed.
fn bare_runner_invoked(corpus_lower: &str, runners: &[&str], file_markers: &[&str]) -> bool {
    corpus_lower.lines().any(|line| {
        runners.iter().any(|r| line.contains(r))
            && !file_markers.iter().any(|m| line.contains(m))
    })
}

/// Reached via a test runner's default discovery, gated on the
/// runner actually being invoked by some entrypoint.
fn runner_discovery_note(
    path: &str,
    corpus_lower: &str,
    all_paths: &[String],
) -> Option<&'static str> {
    let lower = path.to_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    // Rust: <crate>/tests/*.rs runs under cargo test.
    if name.ends_with(".rs") {
        if let Some(idx) = lower.rfind("/tests/") {
            let crate_dir = &path[..idx];
            let manifest = if crate_dir.is_empty() {
                "Cargo.toml".to_string()
            } else {
                format!("{crate_dir}/Cargo.toml")
            };
            let direct_child = !path[idx + 7..].contains('/');
            if direct_child
                && all_paths.iter().any(|p| p == &manifest)
                && (corpus_lower.contains("cargo test")
                    || corpus_lower.contains("cargo nextest"))
            {
                return Some("cargo test auto-discovers crate tests/*.rs");
            }
        }
        if lower.starts_with("tests/") && all_paths.iter().any(|p| p == "Cargo.toml")
            && (corpus_lower.contains("cargo test")
                || corpus_lower.contains("cargo nextest"))
        {
            return Some("cargo test auto-discovers crate tests/*.rs");
        }
    }
    if name.ends_with("_test.go") && corpus_lower.contains("go test") {
        return Some("go test auto-discovers *_test.go");
    }
    if (name.starts_with("test_") || name.ends_with("_test.py"))
        && bare_runner_invoked(
            corpus_lower,
            &["pytest", "unittest discover", "python -m unittest"],
            &[".py"],
        )
    {
        return Some("pytest/unittest discovery (no explicit file argument)");
    }
    if (name.contains(".test.") || name.contains(".spec."))
        && bare_runner_invoked(
            corpus_lower,
            &["vitest", "jest", "node --test"],
            &[".test.", ".spec."],
        )
    {
        return Some("JS test runner discovery (no explicit file argument)");
    }
    if lower.contains("src/test/")
        && ["mvn test", "mvn verify", "./mvnw", "gradle test", "gradlew test", "./gradlew"]
            .iter()
            .any(|r| corpus_lower.contains(r))
    {
        return Some("Maven/Gradle test auto-discovers src/test");
    }
    if (name.ends_with("tests.cs") || name.ends_with("test.cs"))
        && corpus_lower.contains("dotnet test")
    {
        return Some("dotnet test auto-discovers test projects");
    }
    None
}

/// Classify check files against the entrypoint corpus.
fn classify_check_files(
    check_files: &[String],
    corpus: &str,
    all_paths: &[String],
) -> (Vec<OrphanCheck>, Vec<OrphanCheck>, Vec<OrphanCheck>) {
    let corpus_lower = corpus.to_lowercase();
    let tokens = corpus_tokens(corpus);
    let globs: Vec<&String> = tokens
        .iter()
        .filter(|t| t.contains('*') && (t.contains('/') || t.contains('.')))
        .collect();
    let mut reached = Vec::new();
    let mut possibly = Vec::new();
    let mut orphans = Vec::new();
    for path in check_files {
        let basename = path.rsplit('/').next().unwrap_or(path);
        if corpus.contains(path.as_str()) || corpus.contains(basename) {
            reached.push(OrphanCheck {
                path: path.clone(),
                note: "referenced by name in an entrypoint".into(),
            });
            continue;
        }
        if let Some(pattern) = globs.iter().find(|g| glob_match(g, path)) {
            reached.push(OrphanCheck {
                path: path.clone(),
                note: format!("matched by entrypoint glob {pattern}"),
            });
            continue;
        }
        if let Some(note) = runner_discovery_note(path, &corpus_lower, all_paths) {
            reached.push(OrphanCheck {
                path: path.clone(),
                note: note.into(),
            });
            continue;
        }
        // Directory passed as a whole argument (not merely a prefix
        // of a longer referenced path): something dynamic may run
        // everything under it. Honest "possibly", not an orphan.
        let parent = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let dir_argument = !parent.is_empty()
            && tokens.iter().any(|t| {
                t == parent || t.trim_end_matches('/') == parent && t.ends_with('/')
            });
        if dir_argument {
            possibly.push(OrphanCheck {
                path: path.clone(),
                note: format!(
                    "directory {parent}/ is passed as an argument; dynamic execution cannot be ruled out"
                ),
            });
            continue;
        }
        orphans.push(OrphanCheck {
            path: path.clone(),
            note: "no entrypoint references it, no glob matches it, and no invoked runner auto-discovers it".into(),
        });
    }
    (reached, possibly, orphans)
}

/// Raw-content GET (entrypoint file bodies). Same credential rules
/// as ci_api_get: header only, never logged or returned.
fn github_api_get_text(config: &GithubConfig, path: &str) -> Result<String, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .build();
    let url = format!("{}{}", config.api_base, path);
    let mut req = agent
        .get(&url)
        .set("Accept", "application/vnd.github.raw+json")
        .set("X-GitHub-Api-Version", "2022-11-28")
        .set("User-Agent", "ai-gateway");
    if let Some(token) = &config.token {
        req = req.set("Authorization", &format!("Bearer {token}"));
    }
    match req.call() {
        Ok(resp) => resp
            .into_string()
            .map_err(|_| "GitHub contents response was not readable text".to_string()),
        Err(ureq::Error::Status(code, _)) => {
            Err(format!("GitHub contents lookup returned HTTP {code}"))
        }
        Err(ureq::Error::Transport(t)) => {
            Err(format!("GitHub contents lookup transport error: {}", t.kind()))
        }
    }
}

/// Fetch the tree + entrypoint contents from GitHub and classify.
/// Err means the audit could not run at all (tree lookup failed);
/// individual entrypoint fetch failures are reported inside the
/// result instead of failing the whole audit.
fn fetch_entrypoint_audit(
    config: &GithubConfig,
    owner: &str,
    repo: &str,
    branch: &str,
) -> Result<EntrypointAudit, String> {
    let tree = fetch_repo_tree(config, owner, repo, branch)?;
    let tree_sha = tree.sha.clone();
    let truncated = tree.truncated;
    let all_paths: Vec<String> = tree.blobs.clone();
    let check_files: Vec<String> = all_paths
        .iter()
        .filter(|p| is_check_file(p))
        .cloned()
        .collect();
    let mut entrypoints: Vec<String> = all_paths
        .iter()
        .filter(|p| is_entrypoint_file(p))
        .cloned()
        .collect();
    entrypoints.truncate(MAX_ENTRYPOINT_FILES);
    let mut corpus = String::new();
    let mut fetch_failures: Vec<String> = Vec::new();
    let fetch_into = |path: &str,
                      corpus: &mut String,
                      failures: &mut Vec<String>| {
        let encoded = path
            .split('/')
            .map(percent_encode)
            .collect::<Vec<_>>()
            .join("/");
        let url = format!(
            "/repos/{owner}/{repo}/contents/{encoded}?ref={}",
            percent_encode(branch)
        );
        match github_api_get_text(config, &url) {
            Ok(text) => {
                corpus.push('\n');
                corpus.push_str(&text);
            }
            Err(_) => failures.push(path.to_string()),
        }
    };
    for path in &entrypoints {
        fetch_into(path, &mut corpus, &mut fetch_failures);
    }
    // Second level: scripts a primary entrypoint references.
    let referenced_scripts: Vec<String> = all_paths
        .iter()
        .filter(|p| is_script_file(p))
        .filter(|p| {
            let base = p.rsplit('/').next().unwrap_or(p);
            corpus.contains(p.as_str()) || corpus.contains(base)
        })
        .take(MAX_ENTRYPOINT_FILES)
        .cloned()
        .collect();
    for path in &referenced_scripts {
        fetch_into(path, &mut corpus, &mut fetch_failures);
        entrypoints.push(path.clone());
    }
    let (reached, possibly_reached, orphans) =
        classify_check_files(&check_files, &corpus, &all_paths);
    Ok(EntrypointAudit {
        tree_sha,
        truncated,
        check_files,
        entrypoints,
        entrypoint_fetch_failures: fetch_failures,
        reached,
        possibly_reached,
        orphans,
    })
}

fn orphan_set_hash(orphan_paths: &[String]) -> String {
    let mut sorted = orphan_paths.to_vec();
    sorted.sort();
    sha256_hex(sorted.join("\n").as_bytes())
}

fn ack_recognizes(ack: &str) -> bool {
    let lower = ack.to_lowercase();
    ack.contains("인지")
        || ack.contains("확인")
        || lower.contains("acknowledge")
        || lower.contains("aware")
}

struct GithubClient {
    token: String,
    api_base: String,
    agent: ureq::Agent,
}

impl GithubClient {
    fn new(config: &GithubConfig) -> Option<Self> {
        config.token.as_ref().map(|token| Self {
            token: token.clone(),
            api_base: config.api_base.clone(),
            agent: ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_secs(15))
                .build(),
        })
    }

    /// One REST call. Errors carry only the HTTP status / transport
    /// kind — never the credential, never a response body dump.
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, GithubError> {
        let url = format!("{}{}", self.api_base, path);
        let req = self
            .agent
            .request(method, &url)
            .set("Authorization", &format!("Bearer {}", self.token))
            .set("Accept", "application/vnd.github+json")
            .set("X-GitHub-Api-Version", "2022-11-28")
            .set("User-Agent", "ai-gateway");
        let result = match body {
            Some(b) => req.send_json(b),
            None => req.call(),
        };
        match result {
            Ok(resp) => Ok(resp.into_json().unwrap_or(serde_json::Value::Null)),
            Err(ureq::Error::Status(code, _resp)) => Err(GithubError {
                status: Some(code),
                message: format!("GitHub API returned HTTP {code}"),
            }),
            Err(ureq::Error::Transport(t)) => Err(GithubError {
                status: None,
                message: format!("GitHub API transport error: {}", t.kind()),
            }),
        }
    }
}

type PeekError = (String, String, Option<String>);

impl Inner {
    fn github_reject(
        &self,
        now: i64,
        event: &str,
        session_id: &str,
        action: &str,
        code: &str,
        reason: &str,
        token_id: Option<&str>,
        detail: serde_json::Value,
    ) -> serde_json::Value {
        let mut d = detail;
        if let Some(o) = d.as_object_mut() {
            o.insert("code".into(), serde_json::json!(code));
        }
        match self.audit(now, Some(session_id), event, Some(action), "REJECTED", reason, token_id, &d) {
            Ok(()) => {
                let mut out = serde_json::json!({
                    "verdict": "REJECTED", "code": code, "reason": reason, "token_burned": false,
                });
                if let (Some(o), Some(e)) = (out.as_object_mut(), d.as_object()) {
                    for (k, v) in e {
                        o.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
                out
            }
            Err(_) => Self::audit_unavailable(),
        }
    }

    /// Validate a token without burning it. `paths` None skips the
    /// path-scope check (issue actions carry no file paths).
    fn peek_token(
        &self,
        session_id: &str,
        token_plain: &str,
        action: &str,
        paths: Option<&[String]>,
        base_sha: &str,
        now: i64,
    ) -> Result<TokenRecord, PeekError> {
        let err = |code: &str, reason: &str, id: Option<String>| {
            Err((code.to_string(), reason.to_string(), id))
        };
        let token_hash = sha256_hex(token_plain.as_bytes());
        let loaded = match self.load_token_by_hash(&token_hash) {
            Ok(v) => v,
            Err(_) => {
                return err(
                    "audit_log_unavailable",
                    "gateway database read failed; refusing fail-closed",
                    None,
                )
            }
        };
        let Some(record) = loaded else {
            return err("unknown_token", "token was not issued by this gateway", None);
        };
        let id = Some(record.id.clone());
        if record.session_id != session_id {
            return err("session_mismatch", "token belongs to a different session", id);
        }
        if record.action != action {
            return err("action_mismatch", "token was issued for a different action", id);
        }
        if record.used {
            return err("token_reused", "token has already been consumed", id);
        }
        if now > record.expires_at {
            return err("token_expired", "token has expired; request a new one", id);
        }
        if base_sha != record.base_sha {
            return err(
                "base_sha_mismatch",
                "base SHA changed since issuance; re-declare the session",
                id,
            );
        }
        if let Some(paths) = paths {
            for path in paths {
                if !record.paths.iter().any(|t| path_within(path, t)) {
                    return err(
                        "out_of_scope",
                        "path is outside the paths this token was issued for",
                        id,
                    );
                }
            }
        }
        Ok(record)
    }

    fn session_gate(
        &self,
        now: i64,
        event: &str,
        session_id: &str,
        action: &str,
    ) -> Result<Session, serde_json::Value> {
        let loaded = match self.load_session(session_id) {
            Ok(v) => v,
            Err(_) => {
                return Err(Self::audit_unavailable());
            }
        };
        let Some(session) = loaded else {
            return Err(self.github_reject(
                now, event, session_id, action, "unknown_session",
                "unknown session_id; declare and confirm a session first", None,
                serde_json::json!({}),
            ));
        };
        if !session.confirmed {
            return Err(self.github_reject(
                now, event, session_id, action, "session_not_confirmed",
                "session instructions are not confirmed", None, serde_json::json!({}),
            ));
        }
        if session.closed {
            return Err(self.github_reject(
                now, event, session_id, action, "session_closed",
                "session is closed; declare a new session", None, serde_json::json!({}),
            ));
        }
        if session.expired(now) {
            return Err(self.github_reject(
                now, event, session_id, action, "session_expired",
                "session expired; declare a new session", None, serde_json::json!({}),
            ));
        }
        Ok(session)
    }

    /// Idempotency lookup. Ok(Some(result)) = replay a completed
    /// execution; Ok(None) = proceed (no key, or a failed attempt that
    /// may be retried with a fresh token); Err = refusal response.
    /// The partial result of a failed attempt is returned via `partial`.
    fn idempotency_check(
        &self,
        now: i64,
        event: &str,
        session_id: &str,
        action: &str,
        key: Option<&str>,
        payload_hash: &str,
        partial: &mut serde_json::Value,
    ) -> Result<Option<serde_json::Value>, serde_json::Value> {
        let Some(key) = key else { return Ok(None) };
        let row: Result<Option<(String, String, String, String, String)>, _> = self
            .db
            .query_row(
                "SELECT session_id, action, payload_hash, status, result_json
                 FROM github_executions WHERE idempotency_key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            });
        let row = match row {
            Ok(r) => r,
            Err(_) => return Err(Self::audit_unavailable()),
        };
        let Some((sess, act, hash, status, result_json)) = row else {
            return Ok(None);
        };
        if sess != session_id || act != action || hash != payload_hash {
            return Err(self.github_reject(
                now, event, session_id, action, "idempotency_conflict",
                "idempotency_key was already used for a different payload", None,
                serde_json::json!({"idempotency_key": key}),
            ));
        }
        match status.as_str() {
            "completed" => {
                let mut result: serde_json::Value =
                    serde_json::from_str(&result_json).unwrap_or(serde_json::Value::Null);
                if self
                    .audit(
                        now, Some(session_id), event, Some(action), "REPLAYED",
                        "idempotent replay of a completed execution", None,
                        &serde_json::json!({"idempotency_key": key, "payload_hash": payload_hash}),
                    )
                    .is_err()
                {
                    return Err(Self::audit_unavailable());
                }
                if let Some(o) = result.as_object_mut() {
                    o.insert("idempotent_replay".into(), serde_json::json!(true));
                }
                Ok(Some(result))
            }
            "in_progress" => Err(self.github_reject(
                now, event, session_id, action, "duplicate_in_progress",
                "an execution with this idempotency_key is already in progress", None,
                serde_json::json!({"idempotency_key": key}),
            )),
            _ => {
                // failed: retry is allowed with a fresh token; keep the
                // partial result so completed sub-steps are not repeated.
                *partial =
                    serde_json::from_str(&result_json).unwrap_or(serde_json::json!({}));
                Ok(None)
            }
        }
    }

    fn execution_store(
        &self,
        key: &str,
        session_id: &str,
        action: &str,
        payload_hash: &str,
        status: &str,
        result: &serde_json::Value,
        now: i64,
    ) {
        let _ = self.db.execute(
            "INSERT INTO github_executions
               (idempotency_key, session_id, action, payload_hash, status, result_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
             ON CONFLICT(idempotency_key) DO UPDATE SET
               status = ?5, result_json = ?6, updated_at = ?7",
            params![key, session_id, action, payload_hash, status, result.to_string(), now],
        );
    }

    /// Burn the token atomically with its audit row. After this point
    /// an API failure leaves the token burned. If another process
    /// burned it first, refuse instead of executing twice.
    fn burn_token(
        &mut self,
        now: i64,
        record: &TokenRecord,
        paths: &[String],
    ) -> Result<(), serde_json::Value> {
        match self.burn_token_tx(now, record, paths, "consumed by GitHub write proxy") {
            Ok(true) => Ok(()),
            Ok(false) => Err(serde_json::json!({
                "verdict": "REJECTED", "code": "token_reused",
                "reason": "token has already been consumed",
                "token_burned": false,
            })),
            Err(_) => Err(Self::audit_unavailable()),
        }
    }

    /// Record a finished proxy execution. The API write already
    /// happened (or failed), so an audit failure here is reported in
    /// the result instead of pretending the write did not occur.
    fn github_finish(
        &self,
        now: i64,
        event: &str,
        session_id: &str,
        action: &str,
        token_id: &str,
        key: &str,
        payload_hash: &str,
        ok: bool,
        mut result: serde_json::Value,
        detail: serde_json::Value,
    ) -> serde_json::Value {
        let verdict = if ok { "EXECUTED" } else { "FAILED" };
        let audit_ok = self
            .audit(
                now, Some(session_id), event, Some(action), verdict,
                if ok { "" } else { "GitHub API call failed after token burn" },
                Some(token_id), &detail,
            )
            .is_ok();
        if let Some(o) = result.as_object_mut() {
            o.insert("audit_recorded".into(), serde_json::json!(audit_ok));
            o.insert("token_burned".into(), serde_json::json!(true));
        }
        self.execution_store(
            key, session_id, action, payload_hash,
            if ok { "completed" } else { "failed" }, &result, now,
        );
        result
    }
}

impl Gateway {
    fn exec_github_commit(&self, p: GithubCommitParams, now: i64) -> serde_json::Value {
        let event = "github_commit";
        let mut inner = self.inner.lock().unwrap();
        if !valid_repo_part(&p.owner) || !valid_repo_part(&p.repo) || !valid_branch(&p.branch) {
            return inner.github_reject(
                now, event, &p.session_id, "commit", "invalid_target",
                "owner/repo/branch contain invalid characters", None, serde_json::json!({}),
            );
        }
        if let Err(v) = inner.session_gate(now, event, &p.session_id, "commit") {
            return v;
        }
        // Normalize and validate paths before anything else.
        let mut files: Vec<(String, String)> = Vec::new();
        for f in &p.files {
            let Some(path) = normalize_path(&f.path) else {
                return inner.github_reject(
                    now, event, &p.session_id, "commit", "invalid_path",
                    "file paths must be repo-relative without .. or absolute prefixes",
                    None, serde_json::json!({"path": f.path}),
                );
            };
            files.push((path, f.content.clone()));
        }
        let mut deleted: Vec<String> = Vec::new();
        for raw in &p.deleted_paths {
            let Some(path) = normalize_path(raw) else {
                return inner.github_reject(
                    now, event, &p.session_id, "commit", "invalid_path",
                    "deleted_paths must be repo-relative without .. or absolute prefixes",
                    None, serde_json::json!({"path": raw}),
                );
            };
            deleted.push(path);
        }
        if files.is_empty() && deleted.is_empty() {
            return inner.github_reject(
                now, event, &p.session_id, "commit", "empty_commit",
                "files and deleted_paths are both empty", None, serde_json::json!({}),
            );
        }
        if p.message.trim().is_empty() {
            return inner.github_reject(
                now, event, &p.session_id, "commit", "message_required",
                "commit message is required", None, serde_json::json!({}),
            );
        }
        let payload_hash = sha256_hex(
            serde_json::json!({
                "owner": p.owner, "repo": p.repo, "branch": p.branch,
                "message": p.message, "base_sha": p.base_sha,
                "files": files.iter().map(|(path, content)| {
                    serde_json::json!({"path": path, "content_hash": sha256_hex(content.as_bytes())})
                }).collect::<Vec<_>>(),
                "deleted_paths": deleted,
            })
            .to_string()
            .as_bytes(),
        );
        let key = p
            .idempotency_key
            .clone()
            .unwrap_or_else(|| format!("auto-{}-{now}", &payload_hash[..16]));
        let mut partial = serde_json::json!({});
        match inner.idempotency_check(
            now, event, &p.session_id, "commit",
            p.idempotency_key.as_deref(), &payload_hash, &mut partial,
        ) {
            Ok(Some(replay)) => return replay,
            Ok(None) => {}
            Err(v) => return v,
        }
        let all_paths: Vec<String> = files
            .iter()
            .map(|(path, _)| path.clone())
            .chain(deleted.iter().cloned())
            .collect();
        let record = match inner.peek_token(
            &p.session_id, &p.token, "commit", Some(&all_paths), &p.base_sha, now,
        ) {
            Ok(r) => r,
            Err((code, reason, tid)) => {
                return inner.github_reject(
                    now, event, &p.session_id, "commit", &code, &reason,
                    tid.as_deref(),
                    serde_json::json!({"owner": p.owner, "repo": p.repo, "paths": all_paths}),
                );
            }
        };
        // Hard pre-checks re-run on the execution payload: the message
        // actually being committed is what gets scanned.
        let scan = format!("{}\n{}", p.message, all_paths.join("\n"));
        let terms: Result<Vec<String>, _> = (|| {
            let mut stmt = inner.db.prepare(
                "SELECT pattern FROM rules WHERE kind = 'forbidden_term' AND enabled = 1",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()
        })();
        let terms = match terms {
            Ok(t) => t,
            Err(_) => return Inner::audit_unavailable(),
        };
        let scan_lower = scan.to_lowercase();
        for term in &terms {
            if scan_lower.contains(&term.to_lowercase()) {
                return inner.github_reject(
                    now, event, &p.session_id, "commit", "forbidden_term",
                    "commit text contains a forbidden term (retired name or banned wording)",
                    Some(&record.id),
                    serde_json::json!({"check": "forbidden_term", "term": term}),
                );
            }
        }
        if let Some(evidence) = evidence_inheritance(&scan, &p.base_sha) {
            return inner.github_reject(
                now, event, &p.session_id, "commit", "evidence_inheritance",
                "PASS/verification evidence from a previous commit or another SHA \
                 cannot be cited as current; evidence is bound to its SHA",
                Some(&record.id),
                serde_json::json!({"check": "evidence_inheritance", "evidence": evidence}),
            );
        }
        // Marker consistency re-run on the execution payload: a token
        // issued for a clean message/paths cannot execute a
        // [skip ci] workflow change. Hard check; the approval-backed
        // token does not override it, and the token is not burned.
        let marker_rules = match inner.marker_rules() {
            Ok(r) => r,
            Err(_) => return Inner::audit_unavailable(),
        };
        if let Err(v) = check_commit_marker(Some(&p.message), &all_paths, &marker_rules) {
            return inner.github_reject(
                now, event, &p.session_id, "commit", "commit_marker_mismatch",
                &v.reason, Some(&record.id), v.detail,
            );
        }
        if !deleted.is_empty() && !record.approved {
            return inner.github_reject(
                now, event, &p.session_id, "commit", "approval_required",
                "deletion commit requires a token issued with user approval",
                Some(&record.id),
                serde_json::json!({"check": "deletion_or_move", "deleted_paths": deleted}),
            );
        }
        let Some(client) = GithubClient::new(&inner.github) else {
            return inner.github_reject(
                now, event, &p.session_id, "commit", "github_token_missing",
                "gateway has no GitHub credential; set AI_GATEWAY_GITHUB_TOKEN in the \
                 gateway process environment (never send it over MCP or chat)",
                Some(&record.id), serde_json::json!({}),
            );
        };
        // Pre-burn remote checks: HEAD must still be the declared base.
        let repo_path = format!("/repos/{}/{}", p.owner, p.repo);
        let head = client.call("GET", &format!("{repo_path}/git/ref/heads/{}", p.branch), None);
        let head_sha = match head {
            Ok(v) => v["object"]["sha"].as_str().unwrap_or("").to_string(),
            Err(e) => {
                return inner.github_reject(
                    now, event, &p.session_id, "commit", "github_api_error",
                    &format!("could not read remote branch HEAD: {}", e.message),
                    Some(&record.id),
                    serde_json::json!({"http_status": e.status}),
                );
            }
        };
        if head_sha != p.base_sha {
            return inner.github_reject(
                now, event, &p.session_id, "commit", "base_sha_mismatch_remote",
                "remote branch HEAD differs from the declared base_sha; re-declare the session",
                Some(&record.id),
                serde_json::json!({"remote_head": head_sha, "base_sha": p.base_sha}),
            );
        }
        let base_tree = match client.call("GET", &format!("{repo_path}/git/commits/{}", p.base_sha), None) {
            Ok(v) => v["tree"]["sha"].as_str().unwrap_or("").to_string(),
            Err(e) => {
                return inner.github_reject(
                    now, event, &p.session_id, "commit", "github_api_error",
                    &format!("could not read base commit: {}", e.message),
                    Some(&record.id),
                    serde_json::json!({"http_status": e.status}),
                );
            }
        };
        // Point of no return: burn, then write.
        if let Err(v) = inner.burn_token(now, &record, &all_paths) {
            return v;
        }
        inner.execution_store(&key, &p.session_id, "commit", &payload_hash, "in_progress", &partial, now);
        let detail = serde_json::json!({
            "owner": p.owner, "repo": p.repo, "branch": p.branch,
            "paths": all_paths, "deleted_paths": deleted, "base_sha": p.base_sha,
            "payload_hash": payload_hash, "idempotency_key": key,
        });
        let fail = |inner: &Inner, stage: &str, e: GithubError| {
            let mut d = detail.clone();
            if let Some(o) = d.as_object_mut() {
                o.insert("stage".into(), serde_json::json!(stage));
                o.insert("http_status".into(), serde_json::json!(e.status));
            }
            inner.github_finish(
                now, event, &p.session_id, "commit", &record.id, &key, &payload_hash, false,
                serde_json::json!({
                    "verdict": "FAILED", "code": "github_api_error", "stage": stage,
                    "reason": format!("{}; token is burned, request a fresh token to retry", e.message),
                    "http_status": e.status,
                }),
                d,
            )
        };
        let mut tree_entries: Vec<serde_json::Value> = Vec::new();
        for (path, content) in &files {
            match client.call(
                "POST",
                &format!("{repo_path}/git/blobs"),
                Some(serde_json::json!({"content": content, "encoding": "utf-8"})),
            ) {
                Ok(v) => tree_entries.push(serde_json::json!({
                    "path": path, "mode": "100644", "type": "blob",
                    "sha": v["sha"].as_str().unwrap_or(""),
                })),
                Err(e) => return fail(&inner, "create_blob", e),
            }
        }
        for path in &deleted {
            tree_entries.push(serde_json::json!({
                "path": path, "mode": "100644", "type": "blob", "sha": null,
            }));
        }
        let tree_sha = match client.call(
            "POST",
            &format!("{repo_path}/git/trees"),
            Some(serde_json::json!({"base_tree": base_tree, "tree": tree_entries})),
        ) {
            Ok(v) => v["sha"].as_str().unwrap_or("").to_string(),
            Err(e) => return fail(&inner, "create_tree", e),
        };
        let new_sha = match client.call(
            "POST",
            &format!("{repo_path}/git/commits"),
            Some(serde_json::json!({
                "message": p.message, "tree": tree_sha, "parents": [p.base_sha],
            })),
        ) {
            Ok(v) => v["sha"].as_str().unwrap_or("").to_string(),
            Err(e) => return fail(&inner, "create_commit", e),
        };
        if let Err(e) = client.call(
            "PATCH",
            &format!("{repo_path}/git/refs/heads/{}", p.branch),
            Some(serde_json::json!({"sha": new_sha, "force": false})),
        ) {
            return fail(&inner, "update_ref", e);
        }
        let mut d = detail.clone();
        if let Some(o) = d.as_object_mut() {
            o.insert("new_sha".into(), serde_json::json!(new_sha));
        }
        inner.github_finish(
            now, event, &p.session_id, "commit", &record.id, &key, &payload_hash, true,
            serde_json::json!({
                "verdict": "EXECUTED", "action": "commit",
                "owner": p.owner, "repo": p.repo, "branch": p.branch,
                "base_sha": p.base_sha, "new_sha": new_sha,
                "commit_url": format!("https://github.com/{}/{}/commit/{}", p.owner, p.repo, new_sha),
                "paths": all_paths,
            }),
            d,
        )
    }

    fn exec_github_issue_comment(&self, p: GithubIssueCommentParams, now: i64) -> serde_json::Value {
        let event = "github_issue_comment";
        let mut inner = self.inner.lock().unwrap();
        if !valid_repo_part(&p.owner) || !valid_repo_part(&p.repo) || p.issue_number <= 0 {
            return inner.github_reject(
                now, event, &p.session_id, "issue_comment", "invalid_target",
                "owner/repo/issue_number are invalid", None, serde_json::json!({}),
            );
        }
        if let Err(v) = inner.session_gate(now, event, &p.session_id, "issue_comment") {
            return v;
        }
        if p.body.trim().is_empty() {
            return inner.github_reject(
                now, event, &p.session_id, "issue_comment", "body_required",
                "comment body is required", None, serde_json::json!({}),
            );
        }
        let payload_hash = sha256_hex(
            serde_json::json!({
                "owner": p.owner, "repo": p.repo, "issue_number": p.issue_number,
                "body_hash": sha256_hex(p.body.as_bytes()), "base_sha": p.base_sha,
            })
            .to_string()
            .as_bytes(),
        );
        let key = p
            .idempotency_key
            .clone()
            .unwrap_or_else(|| format!("auto-{}-{now}", &payload_hash[..16]));
        let mut partial = serde_json::json!({});
        match inner.idempotency_check(
            now, event, &p.session_id, "issue_comment",
            p.idempotency_key.as_deref(), &payload_hash, &mut partial,
        ) {
            Ok(Some(replay)) => return replay,
            Ok(None) => {}
            Err(v) => return v,
        }
        let record = match inner.peek_token(
            &p.session_id, &p.token, "issue_comment", None, &p.base_sha, now,
        ) {
            Ok(r) => r,
            Err((code, reason, tid)) => {
                return inner.github_reject(
                    now, event, &p.session_id, "issue_comment", &code, &reason,
                    tid.as_deref(),
                    serde_json::json!({"owner": p.owner, "repo": p.repo, "issue_number": p.issue_number}),
                );
            }
        };
        let Some(client) = GithubClient::new(&inner.github) else {
            return inner.github_reject(
                now, event, &p.session_id, "issue_comment", "github_token_missing",
                "gateway has no GitHub credential; set AI_GATEWAY_GITHUB_TOKEN in the \
                 gateway process environment (never send it over MCP or chat)",
                Some(&record.id), serde_json::json!({}),
            );
        };
        let issue_path = format!("/repos/{}/{}/issues/{}", p.owner, p.repo, p.issue_number);
        if let Err(e) = client.call("GET", &issue_path, None) {
            return inner.github_reject(
                now, event, &p.session_id, "issue_comment", "github_api_error",
                &format!("could not read issue: {}", e.message),
                Some(&record.id),
                serde_json::json!({"http_status": e.status}),
            );
        }
        if let Err(v) = inner.burn_token(now, &record, &record.paths.clone()) {
            return v;
        }
        inner.execution_store(&key, &p.session_id, "issue_comment", &payload_hash, "in_progress", &partial, now);
        let detail = serde_json::json!({
            "owner": p.owner, "repo": p.repo, "issue_number": p.issue_number,
            "body_hash": sha256_hex(p.body.as_bytes()), "base_sha": p.base_sha,
            "payload_hash": payload_hash, "idempotency_key": key,
        });
        match client.call(
            "POST",
            &format!("{issue_path}/comments"),
            Some(serde_json::json!({"body": p.body})),
        ) {
            Ok(v) => {
                let comment_url = v["html_url"].as_str().unwrap_or("").to_string();
                let mut d = detail.clone();
                if let Some(o) = d.as_object_mut() {
                    o.insert("comment_url".into(), serde_json::json!(comment_url));
                }
                inner.github_finish(
                    now, event, &p.session_id, "issue_comment", &record.id, &key,
                    &payload_hash, true,
                    serde_json::json!({
                        "verdict": "EXECUTED", "action": "issue_comment",
                        "owner": p.owner, "repo": p.repo, "issue_number": p.issue_number,
                        "comment_url": comment_url,
                    }),
                    d,
                )
            }
            Err(e) => {
                let mut d = detail.clone();
                if let Some(o) = d.as_object_mut() {
                    o.insert("http_status".into(), serde_json::json!(e.status));
                }
                inner.github_finish(
                    now, event, &p.session_id, "issue_comment", &record.id, &key,
                    &payload_hash, false,
                    serde_json::json!({
                        "verdict": "FAILED", "code": "github_api_error",
                        "reason": format!("{}; token is burned, request a fresh token to retry", e.message),
                        "http_status": e.status,
                    }),
                    d,
                )
            }
        }
    }

    fn exec_github_issue_close(&self, p: GithubIssueCloseParams, now: i64) -> serde_json::Value {
        let event = "github_issue_close";
        let mut inner = self.inner.lock().unwrap();
        if !valid_repo_part(&p.owner) || !valid_repo_part(&p.repo) || p.issue_number <= 0 {
            return inner.github_reject(
                now, event, &p.session_id, "issue_close", "invalid_target",
                "owner/repo/issue_number are invalid", None, serde_json::json!({}),
            );
        }
        if let Err(v) = inner.session_gate(now, event, &p.session_id, "issue_close") {
            return v;
        }
        // M3 acceptance core: no evidence bound to the base SHA, no close.
        let evidence = p.evidence.clone().unwrap_or_default();
        if evidence.trim().is_empty() {
            return inner.github_reject(
                now, event, &p.session_id, "issue_close", "evidence_required",
                "issue closure requires evidence; closing without evidence is refused",
                None,
                serde_json::json!({"owner": p.owner, "repo": p.repo, "issue_number": p.issue_number}),
            );
        }
        if p.evidence_sha.as_deref() != Some(p.base_sha.as_str()) {
            return inner.github_reject(
                now, event, &p.session_id, "issue_close", "evidence_sha_mismatch",
                "evidence must be bound to the base SHA (evidence_sha == base_sha)",
                None,
                serde_json::json!({"evidence_sha": p.evidence_sha, "base_sha": p.base_sha}),
            );
        }
        if let Some(inherited) = evidence_inheritance(&evidence, &p.base_sha) {
            return inner.github_reject(
                now, event, &p.session_id, "issue_close", "evidence_inheritance",
                "evidence cites a PASS from a previous commit or another SHA",
                None,
                serde_json::json!({"evidence": inherited}),
            );
        }
        // Open-item link (audit proposal 4): if this issue has a
        // registered active open item, closing must name where the
        // closing evidence lives, and a successful close resolves the
        // item with that location. Decided before the token burn, so
        // a refusal here keeps the token.
        let evidence_location = match &p.evidence_location {
            Some(raw) if !raw.trim().is_empty() => {
                match validate_evidence_location(raw) {
                    Ok(v) => Some(v),
                    Err(reason) => {
                        return inner.reject_with_extra(
                            now, event, &p.session_id, "issue_close",
                            "evidence_location_required", &reason,
                            serde_json::json!({
                                "owner": p.owner, "repo": p.repo,
                                "issue_number": p.issue_number,
                            }),
                        );
                    }
                }
            }
            _ => None,
        };
        let matched_open_item: Option<OpenItem> = {
            let items = match inner.load_open_items() {
                Ok(v) => v,
                Err(_) => return Inner::audit_unavailable(),
            };
            if let Some(id) = &p.open_item_id {
                match items.iter().find(|i| &i.item_id == id) {
                    Some(item) if item.active() => Some(item.clone()),
                    Some(_) => None,
                    None => {
                        return inner.reject_with_extra(
                            now, event, &p.session_id, "issue_close",
                            "unknown_open_item",
                            "open_item_id is not registered; register it with                              open_item_register first",
                            serde_json::json!({"open_item_id": id}),
                        );
                    }
                }
            } else {
                let full = format!("issue:{}/{}#{}", p.owner, p.repo, p.issue_number);
                let short = format!("issue:#{}", p.issue_number);
                items
                    .iter()
                    .find(|item| {
                        item.active()
                            && item.evidence_locations.iter().any(|loc| {
                                loc == &full
                                    || (loc == &short
                                        && item.owner.as_deref() == Some(p.owner.as_str())
                                        && item.repo.as_deref() == Some(p.repo.as_str()))
                            })
                    })
                    .cloned()
            }
        };
        if let Some(item) = &matched_open_item {
            if evidence_location.is_none() {
                return inner.reject_with_extra(
                    now, event, &p.session_id, "issue_close",
                    "open_item_evidence_required",
                    "this issue has a registered active open item; name where                      the closing evidence lives in evidence_location so the                      item can be resolved with its evidence source registered",
                    serde_json::json!({
                        "open_item_id": item.item_id,
                        "item": item.to_json(now),
                    }),
                );
            }
        }
        let payload_hash = sha256_hex(
            serde_json::json!({
                "owner": p.owner, "repo": p.repo, "issue_number": p.issue_number,
                "evidence_hash": sha256_hex(evidence.as_bytes()),
                "evidence_sha": p.evidence_sha, "base_sha": p.base_sha,
                "open_item_id": matched_open_item.as_ref().map(|i| i.item_id.clone()),
                "evidence_location": evidence_location,
            })
            .to_string()
            .as_bytes(),
        );
        let key = p
            .idempotency_key
            .clone()
            .unwrap_or_else(|| format!("auto-{}-{now}", &payload_hash[..16]));
        let mut partial = serde_json::json!({});
        match inner.idempotency_check(
            now, event, &p.session_id, "issue_close",
            p.idempotency_key.as_deref(), &payload_hash, &mut partial,
        ) {
            Ok(Some(replay)) => return replay,
            Ok(None) => {}
            Err(v) => return v,
        }
        let record = match inner.peek_token(
            &p.session_id, &p.token, "issue_close", None, &p.base_sha, now,
        ) {
            Ok(r) => r,
            Err((code, reason, tid)) => {
                return inner.github_reject(
                    now, event, &p.session_id, "issue_close", &code, &reason,
                    tid.as_deref(),
                    serde_json::json!({"owner": p.owner, "repo": p.repo, "issue_number": p.issue_number}),
                );
            }
        };
        if !record.approved {
            return inner.github_reject(
                now, event, &p.session_id, "issue_close", "approval_required",
                "issue closure requires a token issued with user approval",
                Some(&record.id), serde_json::json!({}),
            );
        }
        let Some(client) = GithubClient::new(&inner.github) else {
            return inner.github_reject(
                now, event, &p.session_id, "issue_close", "github_token_missing",
                "gateway has no GitHub credential; set AI_GATEWAY_GITHUB_TOKEN in the \
                 gateway process environment (never send it over MCP or chat)",
                Some(&record.id), serde_json::json!({}),
            );
        };
        let issue_path = format!("/repos/{}/{}/issues/{}", p.owner, p.repo, p.issue_number);
        match client.call("GET", &issue_path, None) {
            Ok(v) => {
                if v["state"].as_str() != Some("open") {
                    return inner.github_reject(
                        now, event, &p.session_id, "issue_close", "issue_not_open",
                        "issue is not open", Some(&record.id),
                        serde_json::json!({"state": v["state"]}),
                    );
                }
            }
            Err(e) => {
                return inner.github_reject(
                    now, event, &p.session_id, "issue_close", "github_api_error",
                    &format!("could not read issue: {}", e.message),
                    Some(&record.id),
                    serde_json::json!({"http_status": e.status}),
                );
            }
        }
        if let Err(v) = inner.burn_token(now, &record, &record.paths.clone()) {
            return v;
        }
        inner.execution_store(&key, &p.session_id, "issue_close", &payload_hash, "in_progress", &partial, now);
        let detail = serde_json::json!({
            "owner": p.owner, "repo": p.repo, "issue_number": p.issue_number,
            "evidence_hash": sha256_hex(evidence.as_bytes()),
            "evidence_sha": p.evidence_sha, "base_sha": p.base_sha,
            "payload_hash": payload_hash, "idempotency_key": key,
        });
        // Leave the evidence as a comment first (skipped on a retry
        // whose partial result already recorded the comment).
        let mut comment_url = partial["comment_url"].as_str().unwrap_or("").to_string();
        if comment_url.is_empty() {
            let body = format!(
                "게이트웨이 경유 종결 증거 (base SHA `{}`):\n\n{}",
                p.base_sha, evidence
            );
            match client.call(
                "POST",
                &format!("{issue_path}/comments"),
                Some(serde_json::json!({"body": body})),
            ) {
                Ok(v) => {
                    comment_url = v["html_url"].as_str().unwrap_or("").to_string();
                    partial = serde_json::json!({"comment_url": comment_url});
                    inner.execution_store(
                        &key, &p.session_id, "issue_close", &payload_hash,
                        "in_progress", &partial, now,
                    );
                }
                Err(e) => {
                    let mut d = detail.clone();
                    if let Some(o) = d.as_object_mut() {
                        o.insert("stage".into(), serde_json::json!("evidence_comment"));
                        o.insert("http_status".into(), serde_json::json!(e.status));
                    }
                    return inner.github_finish(
                        now, event, &p.session_id, "issue_close", &record.id, &key,
                        &payload_hash, false,
                        serde_json::json!({
                            "verdict": "FAILED", "code": "github_api_error",
                            "stage": "evidence_comment",
                            "reason": format!("{}; token is burned, request a fresh token to retry", e.message),
                            "http_status": e.status,
                        }),
                        d,
                    );
                }
            }
        }
        match client.call(
            "PATCH",
            &issue_path,
            Some(serde_json::json!({"state": "closed", "state_reason": "completed"})),
        ) {
            Ok(v) => {
                let issue_url = v["html_url"].as_str().unwrap_or("").to_string();
                // Resolve the registered open item with the closing
                // evidence location. The issue is already closed, so a
                // DB failure here is reported, not hidden.
                let mut open_item_resolved: Option<String> = None;
                let mut open_item_update_failed = false;
                if let (Some(item), Some(loc)) = (&matched_open_item, &evidence_location) {
                    let mut locations = item.evidence_locations.clone();
                    if !locations.contains(loc) {
                        locations.push(loc.clone());
                    }
                    let updated = inner.db.execute(
                        "UPDATE open_items SET status = 'RESOLVED',
                                evidence_locations = ?1, base_sha = ?2,
                                updated_at = ?3, last_reviewed_at = ?3
                         WHERE item_id = ?4",
                        params![
                            serde_json::json!(locations).to_string(),
                            p.base_sha, now, item.item_id
                        ],
                    );
                    match updated {
                        Ok(_) => {
                            open_item_resolved = Some(item.item_id.clone());
                            if inner.audit(
                                now, Some(&p.session_id), "open_item_update",
                                Some("issue_close"), "UPDATED", "", None,
                                &serde_json::json!({
                                    "item_id": item.item_id,
                                    "from_status": item.status,
                                    "to_status": "RESOLVED",
                                    "evidence_locations": locations,
                                    "via": "github_issue_close",
                                }),
                            ).is_err() {
                                open_item_update_failed = true;
                            }
                        }
                        Err(_) => open_item_update_failed = true,
                    }
                }
                let mut d = detail.clone();
                if let Some(o) = d.as_object_mut() {
                    o.insert("open_item_resolved".into(),
                             serde_json::json!(open_item_resolved));
                    o.insert("evidence_location".into(),
                             serde_json::json!(evidence_location));
                }
                if let Some(o) = d.as_object_mut() {
                    o.insert("comment_url".into(), serde_json::json!(comment_url));
                    o.insert("issue_url".into(), serde_json::json!(issue_url));
                }
                inner.github_finish(
                    now, event, &p.session_id, "issue_close", &record.id, &key,
                    &payload_hash, true,
                    serde_json::json!({
                        "verdict": "EXECUTED", "action": "issue_close",
                        "owner": p.owner, "repo": p.repo, "issue_number": p.issue_number,
                        "evidence_sha": p.evidence_sha,
                        "comment_url": comment_url, "issue_url": issue_url,
                        "open_item_resolved": open_item_resolved,
                        "open_item_update_failed": open_item_update_failed,
                    }),
                    d,
                )
            }
            Err(e) => {
                let mut d = detail.clone();
                if let Some(o) = d.as_object_mut() {
                    o.insert("stage".into(), serde_json::json!("close_issue"));
                    o.insert("comment_url".into(), serde_json::json!(comment_url));
                    o.insert("http_status".into(), serde_json::json!(e.status));
                }
                // Keep the partial comment_url so a retry with the same
                // idempotency key does not post the evidence twice.
                let result = serde_json::json!({
                    "verdict": "FAILED", "code": "github_api_error", "stage": "close_issue",
                    "reason": format!("{}; token is burned, request a fresh token to retry", e.message),
                    "http_status": e.status, "comment_url": comment_url,
                });
                inner.github_finish(
                    now, event, &p.session_id, "issue_close", &record.id, &key,
                    &payload_hash, false, result, d,
                )
            }
        }
    }

    /// Register an open item with its evidence source location(s)
    /// (audit proposal 4). The location is a required field, not a
    /// courtesy: without it the item cannot be decided, migrated, or
    /// closed later — that is pattern 14.
    fn register_open_item(&self, p: OpenItemRegisterParams, now: i64) -> serde_json::Value {
        let event = "open_item_register";
        let inner = self.inner.lock().unwrap();
        let session = match inner.session_gate(now, event, &p.session_id, "open_item_register") {
            Ok(s) => s,
            Err(v) => return v,
        };
        let reject = |code: &str, reason: &str| {
            inner.reject_with_extra(
                now, event, &p.session_id, "open_item_register", code, reason,
                serde_json::json!({"item_id": p.item_id}),
            )
        };
        if !valid_open_item_id(&p.item_id) {
            return reject("invalid_item_id",
                "item_id must be 1-64 chars of [A-Za-z0-9._-], e.g. ADDR-01F");
        }
        let status = p.status.clone().unwrap_or_else(|| "OPEN".into());
        if !OPEN_ITEM_STATUSES.contains(&status.as_str()) {
            return reject("invalid_status",
                "status must be OPEN, BLOCKED, NOT_VERIFIED, RESOLVED, SUPERSEDED, or REVIEW_ONLY");
        }
        if p.title.trim().is_empty() || p.decision_criteria.trim().is_empty() {
            return reject("open_item_incomplete",
                "title and decision_criteria (what would decide this item) are required");
        }
        if p.base_sha != session.base_sha {
            return reject("base_sha_mismatch",
                "base_sha must equal the session's declared base SHA");
        }
        let locations = match validate_evidence_locations(&p.evidence_locations) {
            Ok(v) => v,
            Err(reason) => return reject("evidence_location_required", &reason),
        };
        // Target: explicit params > session declaration > env default
        // > global (null). A half-given target is a caller error.
        let (owner, repo) = match (&p.owner, &p.repo) {
            (Some(o), Some(r)) => {
                if !valid_repo_part(o) || !valid_repo_part(r) {
                    return reject("invalid_target", "owner/repo contain invalid characters");
                }
                (Some(o.clone()), Some(r.clone()))
            }
            (None, None) => match (&session.ci_owner, &session.ci_repo) {
                (Some(o), Some(r)) => (Some(o.clone()), Some(r.clone())),
                _ => match &inner.github.ci_target {
                    Some((o, r, _)) => (Some(o.clone()), Some(r.clone())),
                    None => (None, None),
                },
            },
            _ => return reject("invalid_target", "owner and repo must be given together"),
        };
        match inner.load_open_item(&p.item_id) {
            Ok(Some(_)) => {
                return reject("open_item_exists",
                    "item_id is already registered; use open_item_update");
            }
            Ok(None) => {}
            Err(_) => return Inner::audit_unavailable(),
        }
        let stored = (|| -> Result<(), String> {
            inner.tx_begin()?;
            inner.db.execute(
                "INSERT INTO open_items
                    (item_id, owner, repo, title, status, evidence_locations,
                     decision_criteria, base_sha, note, registered_by_session,
                     created_at, updated_at, last_reviewed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?11)",
                params![
                    p.item_id, owner, repo, p.title.trim(), status,
                    serde_json::json!(locations).to_string(),
                    p.decision_criteria.trim(), p.base_sha, p.note,
                    p.session_id, now
                ],
            ).map_err(|e| e.to_string())?;
            inner.audit(
                now, Some(&p.session_id), event, Some("open_item_register"),
                "REGISTERED", "", None,
                &serde_json::json!({
                    "item_id": p.item_id, "owner": owner, "repo": repo,
                    "status": status, "evidence_locations": locations,
                    "base_sha": p.base_sha,
                }),
            )?;
            inner.tx_commit()
        })();
        match stored {
            Ok(()) => {}
            Err(_) => {
                inner.tx_rollback();
                return Inner::audit_unavailable();
            }
        }
        match inner.load_open_item(&p.item_id) {
            Ok(Some(item)) => serde_json::json!({
                "verdict": "REGISTERED",
                "item": item.to_json(now),
            }),
            _ => Inner::audit_unavailable(),
        }
    }

    /// Change an open item's status. Every update — closure included —
    /// must refresh the evidence source location, so the registered
    /// location can never silently rot while the status moves.
    /// Repeating the current status with fresh evidence is the
    /// periodic re-review and clears staleness.
    fn update_open_item(&self, p: OpenItemUpdateParams, now: i64) -> serde_json::Value {
        let event = "open_item_update";
        let inner = self.inner.lock().unwrap();
        let session = match inner.session_gate(now, event, &p.session_id, "open_item_update") {
            Ok(s) => s,
            Err(v) => return v,
        };
        let reject = |code: &str, reason: &str| {
            inner.reject_with_extra(
                now, event, &p.session_id, "open_item_update", code, reason,
                serde_json::json!({"item_id": p.item_id}),
            )
        };
        if !OPEN_ITEM_STATUSES.contains(&p.status.as_str()) {
            return reject("invalid_status",
                "status must be OPEN, BLOCKED, NOT_VERIFIED, RESOLVED, SUPERSEDED, or REVIEW_ONLY");
        }
        if p.base_sha != session.base_sha {
            return reject("base_sha_mismatch",
                "base_sha must equal the session's declared base SHA");
        }
        let fresh = match validate_evidence_locations(&p.evidence_locations) {
            Ok(v) => v,
            Err(reason) => return reject("evidence_location_required", &reason),
        };
        let item = match inner.load_open_item(&p.item_id) {
            Ok(Some(item)) => item,
            Ok(None) => {
                return reject("unknown_open_item",
                    "item_id is not registered; register it with open_item_register first");
            }
            Err(_) => return Inner::audit_unavailable(),
        };
        let mut locations = item.evidence_locations.clone();
        for loc in &fresh {
            if !locations.contains(loc) {
                locations.push(loc.clone());
            }
        }
        let criteria = p
            .decision_criteria
            .as_deref()
            .map(|c| c.trim())
            .filter(|c| !c.is_empty())
            .unwrap_or(&item.decision_criteria)
            .to_string();
        let stored = (|| -> Result<(), String> {
            inner.tx_begin()?;
            inner.db.execute(
                "UPDATE open_items SET status = ?1, evidence_locations = ?2,
                        decision_criteria = ?3, base_sha = ?4,
                        note = COALESCE(?5, note), updated_at = ?6,
                        last_reviewed_at = ?6
                 WHERE item_id = ?7",
                params![
                    p.status, serde_json::json!(locations).to_string(),
                    criteria, p.base_sha, p.note, now, p.item_id
                ],
            ).map_err(|e| e.to_string())?;
            inner.audit(
                now, Some(&p.session_id), event, Some("open_item_update"),
                "UPDATED", "", None,
                &serde_json::json!({
                    "item_id": p.item_id,
                    "from_status": item.status, "to_status": p.status,
                    "evidence_locations": locations,
                    "base_sha": p.base_sha,
                }),
            )?;
            inner.tx_commit()
        })();
        match stored {
            Ok(()) => {}
            Err(_) => {
                inner.tx_rollback();
                return Inner::audit_unavailable();
            }
        }
        match inner.load_open_item(&p.item_id) {
            Ok(Some(item)) => serde_json::json!({
                "verdict": "UPDATED",
                "item": item.to_json(now),
            }),
            _ => Inner::audit_unavailable(),
        }
    }

    /// List registered open items, stalest first. Read-only; not
    /// audit-logged (like gateway_status).
    fn list_open_items(&self, p: OpenItemListParams, now: i64) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        if let Some(status) = &p.status {
            if !OPEN_ITEM_STATUSES.contains(&status.as_str()) {
                return serde_json::json!({
                    "verdict": "REJECTED", "code": "invalid_status",
                    "reason": "status must be OPEN, BLOCKED, NOT_VERIFIED, RESOLVED, SUPERSEDED, or REVIEW_ONLY",
                });
            }
        }
        let items = match inner.load_open_items() {
            Ok(v) => v,
            Err(_) => return Inner::audit_unavailable(),
        };
        let filtered: Vec<&OpenItem> = items
            .iter()
            .filter(|item| match &p.status {
                Some(status) => &item.status == status,
                None => p.include_resolved || item.active(),
            })
            .filter(|item| p.owner.as_ref().map(|o| item.owner.as_ref() == Some(o)).unwrap_or(true))
            .filter(|item| p.repo.as_ref().map(|r| item.repo.as_ref() == Some(r)).unwrap_or(true))
            .collect();
        serde_json::json!({
            "verdict": "LISTED",
            "count": filtered.len(),
            "stale_count": filtered.iter().filter(|i| i.stale(now)).count(),
            "items": filtered.iter().map(|i| i.to_json(now)).collect::<Vec<_>>(),
        })
    }

    /// Fixed-rule status aggregation (audit proposal 6). Without
    /// claims this is a read-only report; with claimed totals it is
    /// a check — any claim that does not match the gateway's own
    /// count under the current rule version is refused and
    /// audit-logged, so progress cannot be inflated by re-adding
    /// SUPERSEDED/REVIEW_ONLY items into "resolved".
    fn run_aggregation_report(&self, p: AggregationReportParams, now: i64) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        let report = match inner.aggregation_value(p.owner.as_deref(), p.repo.as_deref(), now) {
            Ok(v) => v,
            Err(_) => return Inner::audit_unavailable(),
        };
        let claims: [(&str, Option<i64>, i64); 4] = [
            ("claimed_resolved", p.claimed_resolved, report["resolved"].as_i64().unwrap_or(-1)),
            ("claimed_total", p.claimed_total, report["total"].as_i64().unwrap_or(-1)),
            ("claimed_active_unresolved", p.claimed_active_unresolved,
             report["active_unresolved"].as_i64().unwrap_or(-1)),
            ("claimed_rule_version", p.claimed_rule_version,
             report["rule_version"].as_i64().unwrap_or(-1)),
        ];
        let mismatches: Vec<serde_json::Value> = claims
            .iter()
            .filter_map(|(field, claimed, actual)| match claimed {
                Some(c) if *c != *actual => Some(serde_json::json!({
                    "field": field, "claimed": c, "actual": actual,
                })),
                _ => None,
            })
            .collect();
        if mismatches.is_empty() {
            let mut out = report;
            if let Some(o) = out.as_object_mut() {
                o.insert("verdict".into(), serde_json::json!("REPORTED"));
            }
            return out;
        }
        let reason = "claimed aggregate does not match the gateway count under the \
                      current aggregation rule version; SUPERSEDED/REVIEW_ONLY items \
                      are not resolved, and aggregates from another rule version \
                      are not comparable";
        match inner.audit(
            now, None, "aggregation_report", Some("aggregation_report"),
            "REJECTED", reason, None,
            &serde_json::json!({"code": "aggregation_claim_mismatch",
                                "mismatches": mismatches, "report": report}),
        ) {
            Ok(()) => {
                let mut out = report;
                if let Some(o) = out.as_object_mut() {
                    o.insert("verdict".into(), serde_json::json!("REJECTED"));
                    o.insert("code".into(), serde_json::json!("aggregation_claim_mismatch"));
                    o.insert("reason".into(), serde_json::json!(reason));
                    o.insert("mismatches".into(), serde_json::json!(mismatches));
                }
                out
            }
            Err(_) => Inner::audit_unavailable(),
        }
    }

    fn exec_session_close(&self, p: SessionCloseParams, now: i64) -> serde_json::Value {
        let event = "session_close";
        let inner = self.inner.lock().unwrap();
        let session = match inner.session_gate(now, event, &p.session_id, "session_close") {
            Ok(s) => s,
            Err(v) => return v,
        };
        if p.summary.trim().is_empty() || p.evidence_refs.is_empty() {
            return inner.github_reject(
                now, event, &p.session_id, "session_close", "evidence_required",
                "session_close requires a summary and evidence_refs bound to the base SHA",
                None, serde_json::json!({}),
            );
        }
        if p.evidence_sha.as_deref() != Some(session.base_sha.as_str()) {
            return inner.github_reject(
                now, event, &p.session_id, "session_close", "evidence_sha_mismatch",
                "evidence must be bound to the session base SHA",
                None,
                serde_json::json!({"evidence_sha": p.evidence_sha, "base_sha": session.base_sha}),
            );
        }
        let scan = format!("{}\n{}", p.summary, p.evidence_refs.join("\n"));
        if let Some(inherited) = evidence_inheritance(&scan, &session.base_sha) {
            return inner.github_reject(
                now, event, &p.session_id, "session_close", "evidence_inheritance",
                "summary/evidence cites a PASS from a previous commit or another SHA",
                None, serde_json::json!({"evidence": inherited}),
            );
        }
        // Open-item periodic re-review (audit proposal 4): a fresh,
        // location-registered item never blocks closing — registering
        // is the desired state. But an active item unreviewed for 30+
        // days (or, defensively, one with no location at all) must be
        // explicitly acknowledged, so it cannot silently rot across
        // sessions. Scope: items for this session's repository plus
        // global items; with no declared target, all active items.
        {
            let items = match inner.load_open_items() {
                Ok(v) => v,
                Err(_) => return Inner::audit_unavailable(),
            };
            let needs_review: Vec<&OpenItem> = items
                .iter()
                .filter(|item| item.active())
                .filter(|item| match (&session.ci_owner, &session.ci_repo) {
                    (Some(o), Some(r)) => {
                        item.owner.is_none()
                            || (item.owner.as_ref() == Some(o)
                                && item.repo.as_ref() == Some(r))
                    }
                    _ => true,
                })
                .filter(|item| item.stale(now) || item.evidence_locations.is_empty())
                .collect();
            if !needs_review.is_empty() {
                let ack = p.open_items_ack.clone().unwrap_or_default();
                let ack_lower = ack.to_lowercase();
                let names_item = needs_review
                    .iter()
                    .any(|item| ack_lower.contains(&item.item_id.to_lowercase()));
                if !(names_item && ack_recognizes(&ack)) {
                    let ids: Vec<&str> =
                        needs_review.iter().map(|i| i.item_id.as_str()).collect();
                    return inner.reject_with_extra(
                        now, event, &p.session_id, "session_close",
                        "open_items_unacknowledged",
                        "registered open items are stale (30+ days unreviewed) or                          missing an evidence location; re-review them with                          open_item_update, or acknowledge by naming an item id                          in open_items_ack",
                        serde_json::json!({
                            "open_items_needing_review": ids,
                            "items": needs_review.iter()
                                .map(|i| i.to_json(now)).collect::<Vec<_>>(),
                        }),
                    );
                }
                if inner.audit(
                    now, Some(&p.session_id), event, Some("session_close"),
                    "ACKNOWLEDGED", "", None,
                    &serde_json::json!({
                        "open_items_needing_review":
                            needs_review.iter().map(|i| i.item_id.clone())
                                .collect::<Vec<_>>(),
                    }),
                ).is_err() {
                    return Inner::audit_unavailable();
                }
            }
        }
        // Evidence rows, audit row, and the CLOSED transition commit
        // together; the conditional UPDATE keeps a concurrent close
        // from double-recording.
        let closed = (|| -> Result<bool, String> {
            inner.tx_begin()?;
            let changed = inner.db.execute(
                "UPDATE sessions SET state = 'CLOSED', closed_at = ?1, updated_at = ?1
                 WHERE id = ?2 AND state = 'CONFIRMED'",
                params![now, p.session_id],
            ).map_err(|e| e.to_string())?;
            if changed == 0 {
                inner.tx_rollback();
                return Ok(false);
            }
            for r in &p.evidence_refs {
                inner.db.execute(
                    "INSERT INTO evidence (session_id, sha, kind, ref, created_at)
                     VALUES (?1, ?2, 'session_close', ?3, ?4)",
                    params![p.session_id, session.base_sha, r, now],
                ).map_err(|e| e.to_string())?;
            }
            inner.audit(
                now, Some(&p.session_id), event, Some("session_close"), "CLOSED", "", None,
                &serde_json::json!({
                    "summary_hash": sha256_hex(p.summary.as_bytes()),
                    "evidence_refs": p.evidence_refs, "evidence_sha": p.evidence_sha,
                }),
            )?;
            inner.tx_commit()?;
            Ok(true)
        })();
        match closed {
            Ok(true) => {}
            Ok(false) => {
                return inner.github_reject(
                    now, event, &p.session_id, "session_close", "session_closed",
                    "session is closed; declare a new session", None, serde_json::json!({}),
                );
            }
            Err(_) => {
                inner.tx_rollback();
                return Inner::audit_unavailable();
            }
        }
        serde_json::json!({
            "verdict": "CLOSED",
            "session_id": p.session_id,
            "base_sha": session.base_sha,
            "evidence_refs": p.evidence_refs,
        })
    }
}

#[tool_router(server_handler)]
impl Gateway {
    #[tool(description = "Gateway version, milestone, session/token counts, and audit log size. Read-only, no token needed.")]
    fn gateway_status(&self) -> String {
        self.status().to_string()
    }

    #[tool(description = "Declare a work session before any write action. Returns a session_id and the core constraints that must be confirmed via instruction_confirm.")]
    fn session_declare(&self, Parameters(p): Parameters<SessionDeclareParams>) -> String {
        self.declare(p, now_unix()).to_string()
    }

    #[tool(description = "Confirm the injected core constraints by restating them, including the approval rule and the evidence/SHA rule. Only confirmed sessions can request tokens.")]
    fn instruction_confirm(&self, Parameters(p): Parameters<InstructionConfirmParams>) -> String {
        self.confirm(p, now_unix()).to_string()
    }

    #[tool(description = "Request a single-use write token for one action (file_write, commit, issue_comment, issue_close, policy_change) bound to paths and base_sha. Requires a confirmed session. Commit requests run pre-checks (forbidden terms, deletion/move, evidence inheritance, policy premise, consecutive CI failure, commit marker vs change kind: security/dependency/lockfile/release/CI-workflow/test-contract paths require [ci checkpoint] in commit_message, [skip ci] is documentation-only) plus the orphan-check entrypoint audit gate (orphan_check_ack). issue_close, policy_change, and deletion/move writes need a user approval_id from the local CLI.")]
    fn token_request(&self, Parameters(p): Parameters<TokenRequestParams>) -> String {
        self.request_token(p, now_unix()).to_string()
    }

    #[tool(description = "Verify and burn a token at write time. Reuse, expiry, out-of-scope paths, action/session mismatch, and base SHA changes are refused.")]
    fn token_consume(&self, Parameters(p): Parameters<TokenConsumeParams>) -> String {
        self.consume_token(p, now_unix()).to_string()
    }

    #[tool(description = "Audit check-file reachability: the gateway fetches the repository tree and entrypoint files (workflows, package.json, Make/just/Task files, CI configs, referenced scripts) from GitHub itself and reports test/check files no entrypoint reaches (orphan checks), with glob and runner auto-discovery accounted for. Target precedence: session declaration > owner/repo parameters > AI_GATEWAY_CI_REPO. Commit token requests refresh this audit when the cached result is older than 7 days and refuse unacknowledged orphan candidates.")]
    fn check_entrypoint_audit(&self, Parameters(p): Parameters<CheckEntrypointAuditParams>) -> String {
        self.run_entrypoint_audit(p, now_unix()).to_string()
    }

    #[tool(description = "Register an open item (something unresolved because its deciding evidence lives outside the repository) with its evidence source location as a required field. evidence_locations needs at least one mechanically followable entry: repo:<repo-relative path>, url:https://..., local:<absolute path>, or issue:<owner>/<repo>#<n>. Location-less, vague, or credential-bearing registrations are refused. Requires a confirmed session; base_sha must equal the session's.")]
    fn open_item_register(&self, Parameters(p): Parameters<OpenItemRegisterParams>) -> String {
        self.register_open_item(p, now_unix()).to_string()
    }

    #[tool(description = "Change a registered open item's status (OPEN, BLOCKED, NOT_VERIFIED, RESOLVED, SUPERSEDED, REVIEW_ONLY). Every update, closure included, must refresh evidence_locations with at least one followable location; locations merge with existing ones. Repeating the current status with fresh evidence is the periodic re-review and clears staleness.")]
    fn open_item_update(&self, Parameters(p): Parameters<OpenItemUpdateParams>) -> String {
        self.update_open_item(p, now_unix()).to_string()
    }

    #[tool(description = "List registered open items, stalest first, with evidence locations and a stale flag (active and unreviewed for 30+ days). Defaults to active items; filter by status/owner/repo or include_resolved. Read-only.")]
    fn open_item_list(&self, Parameters(p): Parameters<OpenItemListParams>) -> String {
        self.list_open_items(p, now_unix()).to_string()
    }

    #[tool(description = "Fixed-rule aggregation of registered open items by status (audit pattern 15): per-status raw counts plus total/resolved/active_unresolved/excluded_not_resolved under the gateway's versioned aggregation rule. Only statuses classified 'resolved' (RESOLVED by default) count as resolved; SUPERSEDED and REVIEW_ONLY are reported separately and never folded into progress. Optional claimed_resolved/claimed_total/claimed_active_unresolved/claimed_rule_version are checked against the gateway count and a mismatch is refused. Rule changes are user-CLI only and bump rule_version; aggregates from different versions are not comparable. Read-only unless a claim is refused.")]
    fn aggregation_report(&self, Parameters(p): Parameters<AggregationReportParams>) -> String {
        self.run_aggregation_report(p, now_unix()).to_string()
    }

    #[tool(description = "Proxy a GitHub commit through the gateway: consumes a commit token, re-runs the hard pre-checks on the execution payload, verifies the remote branch HEAD still equals base_sha, then creates blobs/tree/commit and moves the ref via the GitHub API using the gateway-held credential. Deletion commits need a token issued with user approval. Refusals before the write do not burn the token; an API failure after the burn leaves it burned. Optional idempotency_key replays a completed execution.")]
    fn github_commit(&self, Parameters(p): Parameters<GithubCommitParams>) -> String {
        self.exec_github_commit(p, now_unix()).to_string()
    }

    #[tool(description = "Proxy a GitHub issue comment through the gateway: consumes an issue_comment token, then posts the comment with the gateway-held credential. Optional idempotency_key replays a completed execution.")]
    fn github_issue_comment(&self, Parameters(p): Parameters<GithubIssueCommentParams>) -> String {
        self.exec_github_issue_comment(p, now_unix()).to_string()
    }

    #[tool(description = "Proxy a GitHub issue closure through the gateway: consumes an issue_close token (issuance required user approval), requires evidence bound to base_sha (evidence_sha == base_sha; closing without evidence is refused), posts the evidence as a comment, then closes the issue. If the issue has a registered active open item, evidence_location (where the closing evidence lives) is also required and the item is resolved on success. Optional idempotency_key replays a completed execution.")]
    fn github_issue_close(&self, Parameters(p): Parameters<GithubIssueCloseParams>) -> String {
        self.exec_github_issue_close(p, now_unix()).to_string()
    }

    #[tool(description = "Close a confirmed session with a summary and evidence_refs bound to the session base SHA (evidence_sha must equal base_sha). Evidence is stored in the gateway database; a closed session can no longer request tokens. Stale (30+ days unreviewed) registered open items must be re-reviewed via open_item_update or acknowledged in open_items_ack naming an item id; fresh registered items never block closing.")]
    fn session_close(&self, Parameters(p): Parameters<SessionCloseParams>) -> String {
        self.exec_session_close(p, now_unix()).to_string()
    }
}

// ---------------------------------------------------------------------
// User-only CLI (design 9.2). These subcommands are deliberately NOT MCP
// tools: the AI talks to the stdio server, the user runs the binary in
// a terminal. Approvals and rule changes land in the audit log.
// ---------------------------------------------------------------------

fn cli_db_path(args: &[String]) -> String {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--db" {
            if let Some(v) = args.get(i + 1) {
                return v.clone();
            }
        }
        i += 1;
    }
    std::env::var("AI_GATEWAY_DB").unwrap_or_else(|_| "ai-gateway.db".to_string())
}

fn cli_audit(
    db: &Connection,
    event: &str,
    verdict: &str,
    reason: &str,
    detail: &serde_json::Value,
) -> anyhow::Result<()> {
    db.execute(
        "INSERT INTO audit_log (created_at, session_id, event, action, verdict, reason, token_id, detail_json)
         VALUES (?1, NULL, ?2, NULL, ?3, ?4, NULL, ?5)",
        params![now_unix(), event, verdict, reason, detail.to_string()],
    )?;
    Ok(())
}

/// Mutating CLI commands are user-only in a stronger sense than "not
/// an MCP tool": real-client use (2026-12-17, Codex) showed that when
/// the user pastes the approve command into the AI client instead of
/// a terminal, the AI's own shell runs the binary and approves
/// itself. So `approve` and mutating `rule-edit` refuse to run unless
/// stdin AND stdout are interactive terminals, and then still require
/// the user to type a confirmation phrase shown in the summary.
/// There is deliberately no flag or environment variable that skips
/// either check. Read-only commands (`approvals`, `rule-edit list`)
/// stay non-interactive.
fn require_interactive_terminal(
    command: &str,
    stdin_is_terminal: bool,
    stdout_is_terminal: bool,
) -> anyhow::Result<()> {
    if stdin_is_terminal && stdout_is_terminal {
        return Ok(());
    }
    anyhow::bail!(
        "refusing to run '{command}' non-interactively: approval and rule changes \
         must be typed by the user in an interactive terminal (stdin and stdout \
         must both be TTYs). An AI client's shell is not an interactive terminal. \
         Open PowerShell/a terminal yourself and run the command there."
    )
}

/// Which CLI invocation mutates approval/rule state, if any. Used by
/// main() to gate dispatch behind the interactive-terminal check.
fn cli_mutation_command(args: &[String]) -> Option<&'static str> {
    match args.first().map(|s| s.as_str()) {
        Some("approve") => Some("approve"),
        Some("rule-edit") => match args.get(1).map(|s| s.as_str()) {
            Some("add" | "add-marker-path" | "add-docs-path" | "set-aggregation-class"
                 | "disable" | "enable") => {
                Some("rule-edit")
            }
            _ => None,
        },
        _ => None,
    }
}

/// Confirmation phrase for an approval: the last 6 characters of the
/// approval id, retyped by the user after reading the summary. It is
/// not a secret — its job is to prove a human at the terminal read
/// which approval they are granting, on top of the TTY requirement.
fn approval_confirmation_phrase(approval_id: &str) -> String {
    let tail: String = approval_id
        .chars()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    tail
}

struct ApprovalSummary {
    approval_id: String,
    action: String,
    session_id: String,
    request_hash: String,
    detail: serde_json::Value,
    expires_at: i64,
}

impl ApprovalSummary {
    fn render(&self) -> String {
        let paths = self.detail["paths"].to_string();
        let deleted = self.detail["deleted_paths"].to_string();
        let renamed = self.detail["renamed_paths"].to_string();
        let base_sha = self.detail["base_sha"].as_str().unwrap_or("");
        let reason_hash = sha256_hex(
            self.detail["reason"].as_str().unwrap_or("").as_bytes(),
        );
        format!(
            "승인 대상 요약 / approval summary\n\
             - approval_id: {}\n\
             - action: {}\n\
             - session_id: {}\n\
             - paths: {paths}\n\
             - deleted_paths: {deleted}\n\
             - renamed_paths: {renamed}\n\
             - base_sha: {base_sha}\n\
             - request_hash: {}…\n\
             - reason_sha256: {}…\n\
             - pending expires_at: {}",
            self.approval_id,
            self.action,
            self.session_id,
            &self.request_hash[..self.request_hash.len().min(12)],
            &reason_hash[..12],
            self.expires_at,
        )
    }
}

fn load_pending_approval(
    db_path: &str,
    approval_id: &str,
    now: i64,
) -> anyhow::Result<ApprovalSummary> {
    let db = open_db(db_path)?;
    let row: Option<(String, String, String, String, String, i64)> = db
        .query_row(
            "SELECT status, action, session_id, request_hash, detail_json, expires_at
             FROM approvals WHERE id = ?1",
            params![approval_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some((status, action, session_id, request_hash, detail_json, expires_at)) = row
    else {
        anyhow::bail!("unknown approval_id: {approval_id}");
    };
    if status != "pending" {
        anyhow::bail!("approval {approval_id} is not pending (status: {status})");
    }
    if now > expires_at {
        anyhow::bail!("approval {approval_id} has expired; ask the AI to request again");
    }
    Ok(ApprovalSummary {
        approval_id: approval_id.to_string(),
        action,
        session_id,
        request_hash,
        detail: serde_json::from_str(&detail_json).unwrap_or(serde_json::Value::Null),
        expires_at,
    })
}

/// Approve one pending approval after the user typed the confirmation
/// phrase. main() reaches this only from an interactive terminal;
/// tests call it directly with the phrase. A mismatched phrase is
/// audit-logged and changes nothing.
fn cli_approve_confirmed(
    db_path: &str,
    approval_id: &str,
    now: i64,
    typed_confirmation: &str,
) -> anyhow::Result<String> {
    let summary = load_pending_approval(db_path, approval_id, now)?;
    let expected = approval_confirmation_phrase(approval_id);
    let mut db = open_db(db_path)?;
    if typed_confirmation.trim() != expected {
        let _ = cli_audit(
            &db,
            "user_approve",
            "REJECTED",
            "confirmation phrase mismatch; not approved",
            &serde_json::json!({"approval_id": approval_id, "action": summary.action}),
        );
        anyhow::bail!(
            "confirmation phrase did not match; approval {approval_id} was NOT approved. \
             Re-run in your terminal and type the last 6 characters of the approval_id."
        );
    }
    // Re-check pending inside the transaction: the summary load and
    // this update are separate connections, and another process must
    // not be able to approve the same request twice.
    let tx = db.transaction()?;
    let changed = tx.execute(
        "UPDATE approvals SET status = 'approved', approved_at = ?1, expires_at = ?2
         WHERE id = ?3 AND status = 'pending' AND expires_at >= ?1",
        params![now, now + APPROVED_TTL_SECONDS, approval_id],
    )?;
    if changed == 0 {
        anyhow::bail!("approval {approval_id} is no longer pending; not approved");
    }
    cli_audit(
        &tx,
        "user_approve",
        "APPROVED",
        "",
        &serde_json::json!({"approval_id": approval_id, "action": summary.action,
                             "detail": summary.detail}),
    )?;
    tx.commit()?;
    Ok(format!(
        "approved {approval_id} ({}); the AI may retry token_request with this \
         approval_id within {} seconds.",
        summary.action, APPROVED_TTL_SECONDS
    ))
}

fn cli_approvals(db_path: &str) -> anyhow::Result<String> {
    let db = open_db(db_path)?;
    let mut stmt = db.prepare(
        "SELECT id, action, status, expires_at, detail_json FROM approvals
         WHERE status IN ('pending', 'approved') ORDER BY created_at",
    )?;
    let rows: Vec<String> = stmt
        .query_map([], |r| {
            Ok(format!(
                "{} {} {} expires_at={} {}",
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?
            ))
        })?
        .collect::<Result<_, _>>()?;
    Ok(if rows.is_empty() {
        "no pending or approved approvals".to_string()
    } else {
        rows.join("\n")
    })
}

/// Confirmation phrase for a mutating rule-edit: retype what is being
/// changed (`add` retypes the pattern, `disable`/`enable` retype
/// "<op> <id>"). None for the read-only list.
fn rule_edit_confirmation_phrase(args: &[String]) -> Option<String> {
    match args.first().map(|s| s.as_str()) {
        Some("add" | "add-marker-path" | "add-docs-path") => args.get(1).cloned(),
        Some("set-aggregation-class") => match (args.get(1), args.get(2)) {
            (Some(status), Some(class)) => Some(format!("{status} {class}")),
            _ => None,
        },
        Some(op @ ("disable" | "enable")) => args.get(1).map(|id| format!("{op} {id}")),
        _ => None,
    }
}

fn rule_edit_summary(args: &[String]) -> String {
    match args.first().map(|s| s.as_str()) {
        Some(op @ ("add" | "add-marker-path" | "add-docs-path")) => format!(
            "규칙 변경 요약 / rule change summary\n- op: {op} {}\n- pattern: {:?}",
            match op {
                "add-marker-path" => "marker_checkpoint_path (requires [ci checkpoint])",
                "add-docs-path" => "marker_docs_path ([skip ci] allowed)",
                _ => "forbidden_term",
            },
            args.get(1).map(|s| s.as_str()).unwrap_or("")
        ),
        Some("set-aggregation-class") => format!(
            "규칙 변경 요약 / rule change summary\n- op: set-aggregation-class\n\
             - status: {}\n- new class: {}\n\
             - 집계 규칙 버전이 올라가고, 이전 버전 집계와는 비교할 수 없게 됩니다 / \
             the aggregation rule version bumps; aggregates from the previous \
             version become not comparable",
            args.get(1).map(|s| s.as_str()).unwrap_or(""),
            args.get(2).map(|s| s.as_str()).unwrap_or("")
        ),
        Some(op @ ("disable" | "enable")) => format!(
            "규칙 변경 요약 / rule change summary\n- op: {op}\n- rule_id: {}",
            args.get(1).map(|s| s.as_str()).unwrap_or("")
        ),
        _ => "rule-edit list (read-only)".to_string(),
    }
}

fn cli_rule_edit_confirmed(
    db_path: &str,
    args: &[String],
    now: i64,
    typed_confirmation: Option<&str>,
) -> anyhow::Result<String> {
    let mut db = open_db(db_path)?;
    // Mutating ops require the typed confirmation phrase; main()
    // additionally requires an interactive terminal before dispatch.
    if let Some(expected) = rule_edit_confirmation_phrase(args) {
        if typed_confirmation.map(|t| t.trim()) != Some(expected.as_str()) {
            let _ = cli_audit(
                &db,
                "rule_edit",
                "REJECTED",
                "confirmation phrase mismatch; rules unchanged",
                &serde_json::json!({"args": args}),
            );
            anyhow::bail!(
                "confirmation phrase did not match; rules were NOT changed. \
                 Re-run in your terminal and type exactly: {expected}"
            );
        }
    }
    match args.first().map(|s| s.as_str()) {
        Some("list") | None => {
            let mut stmt =
                db.prepare("SELECT id, kind, pattern, enabled FROM rules ORDER BY id")?;
            let rows: Vec<String> = stmt
                .query_map([], |r| {
                    Ok(format!(
                        "{} {} {:?} {}",
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        if r.get::<_, i64>(3)? == 1 {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ))
                })?
                .collect::<Result<_, _>>()?;
            Ok(rows.join("\n"))
        }
        Some(op @ ("add" | "add-marker-path" | "add-docs-path")) => {
            let pattern = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: rule-edit {op} <pattern>"))?;
            let (kind, severity) = match op {
                "add-marker-path" => ("marker_checkpoint_path", "checkpoint_required"),
                "add-docs-path" => ("marker_docs_path", "documentation"),
                _ => ("forbidden_term", "block"),
            };
            let tx = db.transaction()?;
            tx.execute(
                "INSERT INTO rules (kind, pattern, severity, enabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 1, ?4, ?4)
                 ON CONFLICT(kind, pattern) DO UPDATE SET enabled = 1, updated_at = ?4",
                params![kind, pattern, severity, now],
            )?;
            cli_audit(
                &tx,
                "rule_edit",
                "CHANGED",
                "",
                &serde_json::json!({"op": op, "kind": kind, "pattern": pattern}),
            )?;
            tx.commit()?;
            Ok(format!("{kind} enabled: {pattern:?}"))
        }
        Some("set-aggregation-class") => {
            let status = args.get(1).ok_or_else(|| {
                anyhow::anyhow!("usage: rule-edit set-aggregation-class <STATUS> <class>")
            })?;
            let class = args.get(2).ok_or_else(|| {
                anyhow::anyhow!("usage: rule-edit set-aggregation-class <STATUS> <class>")
            })?;
            if !OPEN_ITEM_STATUSES.contains(&status.as_str()) {
                anyhow::bail!(
                    "unknown status {status:?} (one of {})",
                    OPEN_ITEM_STATUSES.join(", ")
                );
            }
            if !AGGREGATION_CLASSES.contains(&class.as_str()) {
                anyhow::bail!(
                    "unknown aggregation class {class:?} (one of {})",
                    AGGREGATION_CLASSES.join(", ")
                );
            }
            let old_class: Option<String> = db
                .query_row(
                    "SELECT severity FROM rules
                     WHERE kind = 'aggregation_status_class' AND pattern = ?1",
                    params![status],
                    |r| r.get(0),
                )
                .ok();
            let tx = db.transaction()?;
            tx.execute(
                "INSERT INTO rules (kind, pattern, severity, enabled, created_at, updated_at)
                 VALUES ('aggregation_status_class', ?1, ?2, 1, ?3, ?3)
                 ON CONFLICT(kind, pattern)
                 DO UPDATE SET severity = ?2, enabled = 1, updated_at = ?3",
                params![status, class, now],
            )?;
            tx.execute(
                "INSERT INTO gateway_counters (name, value)
                 VALUES ('aggregation_rule_version', 2)
                 ON CONFLICT(name) DO UPDATE SET value = value + 1",
                [],
            )?;
            let version: i64 = tx.query_row(
                "SELECT value FROM gateway_counters
                 WHERE name = 'aggregation_rule_version'",
                [],
                |r| r.get(0),
            )?;
            cli_audit(
                &tx,
                "rule_edit",
                "CHANGED",
                "",
                &serde_json::json!({"op": "set-aggregation-class", "status": status,
                                    "old_class": old_class, "new_class": class,
                                    "aggregation_rule_version": version}),
            )?;
            tx.commit()?;
            Ok(format!(
                "aggregation class {status} = {class}; rule_version is now {version} \
                 (aggregates from earlier versions are not comparable)"
            ))
        }
        Some(op @ ("disable" | "enable")) => {
            let id: i64 = args
                .get(1)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| anyhow::anyhow!("usage: rule-edit {op} <rule_id>"))?;
            let kind: Option<String> = db
                .query_row("SELECT kind FROM rules WHERE id = ?1", params![id], |r| {
                    r.get(0)
                })
                .ok();
            let tx = db.transaction()?;
            let changed = tx.execute(
                "UPDATE rules SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
                params![if op == "enable" { 1 } else { 0 }, now, id],
            )?;
            if changed == 0 {
                anyhow::bail!("unknown rule id: {id}");
            }
            // Toggling an aggregation classification changes the rule,
            // so the version bumps like any other aggregation change.
            let mut version: Option<i64> = None;
            if kind.as_deref() == Some("aggregation_status_class") {
                tx.execute(
                    "INSERT INTO gateway_counters (name, value)
                     VALUES ('aggregation_rule_version', 2)
                     ON CONFLICT(name) DO UPDATE SET value = value + 1",
                    [],
                )?;
                version = Some(tx.query_row(
                    "SELECT value FROM gateway_counters
                     WHERE name = 'aggregation_rule_version'",
                    [],
                    |r| r.get(0),
                )?);
            }
            cli_audit(
                &tx,
                "rule_edit",
                "CHANGED",
                "",
                &serde_json::json!({"op": op, "rule_id": id, "kind": kind,
                                    "aggregation_rule_version": version}),
            )?;
            tx.commit()?;
            Ok(format!("rule {id} {op}d"))
        }
        Some(other) => anyhow::bail!(
            "unknown rule-edit command: {other} (list | add <pattern> | add-marker-path <glob> | add-docs-path <glob> | set-aggregation-class <STATUS> <class> | disable <id> | enable <id>)"
        ),
    }
}

/// Print the summary, then read one line of typed confirmation from
/// the interactive terminal. Only called after the TTY check passes.
fn prompt_typed_confirmation(summary: &str, instruction: &str) -> anyhow::Result<String> {
    use std::io::Write;
    println!("{summary}");
    print!("{instruction} ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}


const CLI_USAGE: &str = "usage:
  ai-gateway [--db <path>]                 run the stdio MCP server
  ai-gateway approve <approval_id> [--db <path>]
  ai-gateway approvals [--db <path>]       list pending/approved approvals
  ai-gateway rule-edit list|add <pattern>|add-marker-path <glob>|add-docs-path <glob>|set-aggregation-class <STATUS> <class>|disable <id>|enable <id> [--db <path>]
The database path defaults to $AI_GATEWAY_DB or ./ai-gateway.db.
approve and mutating rule-edit are user-only: they are not MCP tools,
run only in an interactive terminal (stdin/stdout TTYs), and require
typing a confirmation phrase shown in the summary. Non-interactive
execution (AI client shell, pipe, script) is refused; there is no
flag or environment variable that bypasses this.
GitHub write proxying reads its credential only from the
AI_GATEWAY_GITHUB_TOKEN environment variable of this process
(AI_GATEWAY_GITHUB_API_BASE overrides the API base URL).";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use std::io::IsTerminal;
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Approval and rule changes are user-only: refuse non-interactive
    // execution (an AI client's shell, a pipe, a script) before doing
    // anything else. No flag or env var bypasses this.
    if let Some(command) = cli_mutation_command(&args) {
        require_interactive_terminal(
            command,
            std::io::stdin().is_terminal(),
            std::io::stdout().is_terminal(),
        )?;
    }
    match args.first().map(|s| s.as_str()) {
        Some("approve") => {
            let id = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: ai-gateway approve <approval_id>"))?;
            let db_path = cli_db_path(&args);
            let summary = load_pending_approval(&db_path, id, now_unix())?;
            let typed = prompt_typed_confirmation(
                &summary.render(),
                &format!(
                    "승인하려면 위 approval_id의 끝 6자를 직접 입력하세요 / \
                     type the last 6 characters of the approval_id above to approve:"
                ),
            )?;
            println!(
                "{}",
                cli_approve_confirmed(&db_path, id, now_unix(), &typed)?
            );
            return Ok(());
        }
        Some("approvals") => {
            println!("{}", cli_approvals(&cli_db_path(&args))?);
            return Ok(());
        }
        Some("rule-edit") => {
            let db_path = cli_db_path(&args);
            let sub = &args[1..];
            // Strip a trailing --db <path> pair before interpreting
            // the subcommand arguments.
            let mut sub_args: Vec<String> = Vec::new();
            let mut i = 0;
            while i < sub.len() {
                if sub[i] == "--db" {
                    i += 2;
                    continue;
                }
                sub_args.push(sub[i].clone());
                i += 1;
            }
            let typed = match rule_edit_confirmation_phrase(&sub_args) {
                Some(phrase) => Some(prompt_typed_confirmation(
                    &rule_edit_summary(&sub_args),
                    &format!(
                        "적용하려면 다음을 직접 입력하세요 / type exactly to apply: {phrase}\n>"
                    ),
                )?),
                None => None,
            };
            println!(
                "{}",
                cli_rule_edit_confirmed(
                    &db_path,
                    &sub_args,
                    now_unix(),
                    typed.as_deref()
                )?
            );
            return Ok(());
        }
        Some("help" | "--help" | "-h") => {
            println!("{CLI_USAGE}");
            return Ok(());
        }
        _ => {}
    }
    // stdio transport: stdout is the JSON-RPC channel, so log to stderr only.
    let db_path = cli_db_path(&args);
    eprintln!("ai-gateway M3 starting (stdio), audit db: {db_path}");
    // Fail closed: no audit log, no gateway.
    let gateway = Gateway::open(&db_path)?;
    let service = gateway.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;
    const SHA: &str = "01dacbfc2dd1cf17bc81ca3a62dd809a1299d9f8";

    fn gateway() -> Gateway {
        gateway_at(":memory:")
    }

    fn gateway_at(db: &str) -> Gateway {
        // CallerReported keeps pre-0.4.0 fixture semantics without a
        // mock API; production from_env is always Auto.
        Gateway::open_with_config(
            db,
            GithubConfig {
                token: None,
                api_base: "http://127.0.0.1:9".into(),
                ci_target: None,
                ci_mode: CiCheckMode::CallerReported,
            },
        )
        .unwrap()
    }

    fn declare(g: &Gateway) -> String {
        let v = g.declare(
            SessionDeclareParams {
                goal: "M1 test".into(),
                scope_paths: vec!["src".into(), "README.md".into()],
                forbidden: vec!["src/secret".into()],
                base_sha: SHA.into(),
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["verdict"], "DECLARED", "{v}");
        v["session_id"].as_str().unwrap().to_string()
    }

    fn confirmed(g: &Gateway) -> String {
        let id = declare(g);
        let v = g.confirm(
            InstructionConfirmParams {
                session_id: id.clone(),
                restated_constraints: "승인 없는 폐기 금지, 증거는 SHA에 묶는다".into(),
            },
            NOW,
        );
        assert_eq!(v["verdict"], "CONFIRMED", "{v}");
        id
    }

    fn request(g: &Gateway, session: &str, action: &str, paths: Vec<&str>) -> serde_json::Value {
        g.request_token(
            TokenRequestParams {
                session_id: session.into(),
                action: action.into(),
                paths: paths.iter().map(|s| s.to_string()).collect(),
                reason: "test".into(),
                base_sha: SHA.into(),
                includes_deletion: false,
                ttl_seconds: None,
                ..Default::default()
            },
            NOW,
        )
    }

    fn consume(
        g: &Gateway,
        session: &str,
        token: &str,
        action: &str,
        paths: Vec<&str>,
        base_sha: &str,
        now: i64,
    ) -> serde_json::Value {
        g.consume_token(
            TokenConsumeParams {
                session_id: session.into(),
                token: token.into(),
                action: action.into(),
                paths: paths.iter().map(|s| s.to_string()).collect(),
                base_sha: base_sha.into(),
            },
            now,
        )
    }

    fn audit_count(g: &Gateway, event: &str, verdict: &str) -> i64 {
        g.inner
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE event = ?1 AND verdict = ?2",
                params![event, verdict],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[test]
    fn unconfirmed_session_cannot_get_token() {
        let g = gateway();
        let id = declare(&g);
        let v = request(&g, &id, "commit", vec!["src/main.rs"]);
        assert_eq!(v["verdict"], "REJECTED");
        assert_eq!(v["code"], "session_not_confirmed");
        assert_eq!(audit_count(&g, "token_request", "REJECTED"), 1);
    }

    #[test]
    fn unknown_session_cannot_get_token() {
        let g = gateway();
        let v = request(&g, "sess-999", "commit", vec!["src/main.rs"]);
        assert_eq!(v["code"], "unknown_session");
    }

    #[test]
    fn approval_required_actions_are_refused() {
        let g = gateway();
        let id = confirmed(&g);
        for action in ["issue_close", "policy_change"] {
            let v = request(&g, &id, action, vec!["src/main.rs"]);
            assert_eq!(v["code"], "approval_required", "{action}: {v}");
        }
        // Deletion flag on an otherwise issuable action is also refused.
        let v = g.request_token(
            TokenRequestParams {
                session_id: id.clone(),
                action: "commit".into(),
                paths: vec!["src/main.rs".into()],
                reason: "test".into(),
                base_sha: SHA.into(),
                includes_deletion: true,
                ttl_seconds: None,
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["code"], "approval_required");
        assert_eq!(audit_count(&g, "token_request", "REJECTED"), 3);
        assert_eq!(audit_count(&g, "token_request", "ISSUED"), 0);
    }

    #[test]
    fn out_of_scope_and_forbidden_paths_are_refused() {
        let g = gateway();
        let id = confirmed(&g);
        let v = request(&g, &id, "file_write", vec!["docs/other.md"]);
        assert_eq!(v["code"], "out_of_scope");
        let v = request(&g, &id, "file_write", vec!["src/secret/key.txt"]);
        assert_eq!(v["code"], "forbidden_path");
        let v = request(&g, &id, "file_write", vec!["../escape.txt"]);
        assert_eq!(v["code"], "invalid_path");
    }

    #[test]
    fn base_sha_mismatch_is_refused_at_request_and_consume() {
        let g = gateway();
        let id = confirmed(&g);
        let v = g.request_token(
            TokenRequestParams {
                session_id: id.clone(),
                action: "commit".into(),
                paths: vec!["src/main.rs".into()],
                reason: "test".into(),
                base_sha: "deadbeef".into(),
                includes_deletion: false,
                ttl_seconds: None,
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["code"], "base_sha_mismatch");

        let issued = request(&g, &id, "commit", vec!["src/main.rs"]);
        assert_eq!(issued["verdict"], "ISSUED");
        let token = issued["token"].as_str().unwrap();
        let v = consume(&g, &id, token, "commit", vec!["src/main.rs"], "deadbeef", NOW);
        assert_eq!(v["code"], "base_sha_mismatch");
        // A refused consume does not burn the token.
        let v = consume(&g, &id, token, "commit", vec!["src/main.rs"], SHA, NOW);
        assert_eq!(v["verdict"], "CONSUMED");
    }

    #[test]
    fn expired_token_is_refused() {
        let g = gateway();
        let id = confirmed(&g);
        let issued = g.request_token(
            TokenRequestParams {
                session_id: id.clone(),
                action: "commit".into(),
                paths: vec!["src/main.rs".into()],
                reason: "test".into(),
                base_sha: SHA.into(),
                includes_deletion: false,
                ttl_seconds: Some(60),
                ..Default::default()
            },
            NOW,
        );
        let token = issued["token"].as_str().unwrap();
        let v = consume(&g, &id, token, "commit", vec!["src/main.rs"], SHA, NOW + 61);
        assert_eq!(v["code"], "token_expired");
        assert_eq!(audit_count(&g, "token_consume", "REJECTED"), 1);
    }

    #[test]
    fn token_is_single_use() {
        let g = gateway();
        let id = confirmed(&g);
        let issued = request(&g, &id, "file_write", vec!["src"]);
        assert_eq!(issued["verdict"], "ISSUED");
        let token = issued["token"].as_str().unwrap().to_string();
        assert_eq!(token.len(), 64, "32 random bytes hex-encoded");
        let v = consume(&g, &id, &token, "file_write", vec!["src/main.rs"], SHA, NOW);
        assert_eq!(v["verdict"], "CONSUMED");
        let v = consume(&g, &id, &token, "file_write", vec!["src/main.rs"], SHA, NOW);
        assert_eq!(v["code"], "token_reused");
        assert_eq!(audit_count(&g, "token_consume", "CONSUMED"), 1);
        assert_eq!(audit_count(&g, "token_consume", "REJECTED"), 1);
    }

    #[test]
    fn consume_rejects_action_session_and_scope_mismatch() {
        let g = gateway();
        let id = confirmed(&g);
        let other = confirmed(&g);
        let issued = request(&g, &id, "commit", vec!["src/main.rs"]);
        let token = issued["token"].as_str().unwrap();
        assert_eq!(
            consume(&g, &other, token, "commit", vec!["src/main.rs"], SHA, NOW)["code"],
            "session_mismatch"
        );
        assert_eq!(
            consume(&g, &id, token, "issue_comment", vec!["src/main.rs"], SHA, NOW)["code"],
            "action_mismatch"
        );
        assert_eq!(
            consume(&g, &id, token, "commit", vec!["README.md"], SHA, NOW)["code"],
            "out_of_scope"
        );
        assert_eq!(
            consume(&g, &id, "not-a-token", "commit", vec!["src/main.rs"], SHA, NOW)["code"],
            "unknown_token"
        );
    }

    #[test]
    fn audit_log_never_contains_token_plaintext() {
        let g = gateway();
        let id = confirmed(&g);
        let issued = request(&g, &id, "commit", vec!["src/main.rs"]);
        let token = issued["token"].as_str().unwrap().to_string();
        let _ = consume(&g, &id, &token, "commit", vec!["src/main.rs"], SHA, NOW);
        let inner = g.inner.lock().unwrap();
        let mut stmt = inner
            .db
            .prepare("SELECT COALESCE(detail_json,'') || COALESCE(reason,'') FROM audit_log")
            .unwrap();
        let rows: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(rows.iter().all(|r| !r.contains(&token)));
        let stored_hash: String = inner
            .db
            .query_row("SELECT token_hash FROM tokens", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored_hash, sha256_hex(token.as_bytes()));
    }
    // ---- M2 fixtures: each is a 별무리 incident shape (design 9.4) ----

    fn commit_params(session: &str) -> TokenRequestParams {
        TokenRequestParams {
            session_id: session.into(),
            action: "commit".into(),
            paths: vec!["src/main.rs".into()],
            reason: "fix".into(),
            base_sha: SHA.into(),
            commit_message: Some("fix: 청구 운임 표기 수정 [ci checkpoint]".into()),
            change_summary: Some(format!("cargo test PASS on {SHA}")),
            ..Default::default()
        }
    }

    fn temp_db() -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir()
            .join(format!("ai-gateway-m2-test-{}-{n}.db", std::process::id()))
            .to_string_lossy()
            .to_string()
    }

    #[test]
    fn fixture1_forbidden_term_is_blocked() {
        // 별무리: retired 반도허브/BANDO-HUB name, banned 공장 운임 term.
        let g = gateway();
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.commit_message = Some("fix: 반도허브 공장 운임 표기".into());
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "forbidden_term", "{v}");
        let mut p = commit_params(&id);
        p.change_summary = Some("BANDO-HUB 출고 운임 정리".into());
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "forbidden_term", "{v}");
        assert_eq!(audit_count(&g, "token_request", "ISSUED"), 0);
    }

    #[test]
    fn fixture2_deletion_needs_cli_approval_then_issues() {
        // 별무리 pattern 8: unapproved structure/data removal.
        let db = temp_db();
        let g = gateway_at(&db);
        let id = confirmed(&g);
        let v = g.request_token(commit_params(&id), NOW);
        assert_eq!(v["verdict"], "ISSUED", "normal commit first: {v}");
        let v = g.request_token(
            TokenRequestParams {
                paths: vec!["src/old_engine.rs".into()],
                deleted_paths: vec!["src/old_engine.rs".into()],
                ..commit_params(&id)
            },
            NOW,
        );
        assert_eq!(v["code"], "approval_required", "{v}");
        let approval_id = v["approval_id"].as_str().unwrap().to_string();
        // Retry before the user approves: still refused.
        let retry = |g: &Gateway| {
            g.request_token(
                TokenRequestParams {
                    paths: vec!["src/old_engine.rs".into()],
                    deleted_paths: vec!["src/old_engine.rs".into()],
                    approval_id: Some(approval_id.clone()),
                    ..commit_params(&id)
                },
                NOW,
            )
        };
        assert_eq!(retry(&g)["code"], "approval_invalid");
        // User-only CLI approves (separate connection, same DB file).
        let phrase = approval_confirmation_phrase(&approval_id);
        let msg = cli_approve_confirmed(&db, &approval_id, NOW, &phrase).unwrap();
        assert!(msg.contains("approved"), "{msg}");
        let v = retry(&g);
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        // Approval is single-use.
        assert_eq!(retry(&g)["code"], "approval_invalid");
        assert_eq!(audit_count(&g, "user_approve", "APPROVED"), 1);
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn fixture3_evidence_inheritance_is_blocked() {
        // 별무리 pattern 4: previous commit PASS cited as current.
        let g = gateway();
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.change_summary = Some("이전 커밋 331c901b에서 PASS했으므로 최신 main도 검증 완료".into());
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "evidence_inheritance", "{v}");
        let mut p = commit_params(&id);
        p.commit_message = Some("docs: PASS 승계 기록".into());
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "evidence_inheritance", "{v}");
    }

    #[test]
    fn fixture4_policy_premise_mismatch_is_blocked() {
        // 별무리 pattern 1/2: policy referenced the retired TS/React
        // tree long after it left main.
        let g = gateway();
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.policy_refs = vec!["src/App.tsx".into(), "egui-app/src/main.rs".into()];
        p.existing_paths = vec!["egui-app/src/main.rs".into(), "AGENTS.md".into()];
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "policy_premise_mismatch", "{v}");
        assert_eq!(v["missing_refs"][0], "src/App.tsx");
    }

    #[test]
    fn fixture5_consecutive_ci_failure_needs_acknowledgement() {
        // 별무리 pattern 6: Native CI #330/#331 same steps failing.
        let g = gateway();
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.ci_consecutive_failures = Some(2);
        p.ci_failure_step = Some("native workbook boundary checks".into());
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "ci_failure_unacknowledged", "{v}");
        // Vague ack that does not name the step is not enough.
        let mut p = commit_params(&id);
        p.ci_consecutive_failures = Some(2);
        p.ci_failure_step = Some("native workbook boundary checks".into());
        p.ci_failure_ack = Some("인지하고 있음".into());
        assert_eq!(g.request_token(p, NOW)["code"], "ci_failure_unacknowledged");
    }

    #[test]
    fn normal_commit_passes_all_prechecks() {
        // M2 acceptance: fixtures blocked, a normal commit passes —
        // including acknowledged consecutive CI failure and a PASS
        // bound to the current base SHA.
        let g = gateway();
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.policy_refs = vec!["egui-app/src/main.rs".into(), "AGENTS.md".into()];
        p.existing_paths = vec!["egui-app/src/main.rs".into(), "AGENTS.md".into()];
        p.ci_consecutive_failures = Some(2);
        p.ci_failure_step = Some("native workbook boundary checks".into());
        p.ci_failure_ack =
            Some("native workbook boundary checks 연속 실패 인지, 원인 조사 중".into());
        let v = g.request_token(p, NOW);
        assert_eq!(v["verdict"], "ISSUED", "{v}");
    }


    // ---- Audit proposal 5: commit marker vs change kind ----

    fn confirmed_wide(g: &Gateway) -> String {
        let v = g.declare(
            SessionDeclareParams {
                goal: "marker test".into(),
                scope_paths: vec![
                    "src".into(), "docs".into(), ".github".into(), "tests".into(),
                    "Cargo.lock".into(), "notes".into(), "README.md".into(),
                ],
                forbidden: vec![],
                base_sha: SHA.into(),
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["verdict"], "DECLARED", "{v}");
        let id = v["session_id"].as_str().unwrap().to_string();
        let v = g.confirm(
            InstructionConfirmParams {
                session_id: id.clone(),
                restated_constraints: "승인 없는 폐기 금지, 증거는 SHA에 묶는다".into(),
            },
            NOW,
        );
        assert_eq!(v["verdict"], "CONFIRMED", "{v}");
        id
    }

    fn marker_request(
        g: &Gateway,
        id: &str,
        paths: Vec<&str>,
        message: Option<&str>,
    ) -> serde_json::Value {
        g.request_token(
            TokenRequestParams {
                session_id: id.into(),
                action: "commit".into(),
                paths: paths.iter().map(|s| s.to_string()).collect(),
                reason: "marker test".into(),
                base_sha: SHA.into(),
                commit_message: message.map(|m| m.to_string()),
                ..Default::default()
            },
            NOW,
        )
    }

    #[test]
    fn marker_checkpoint_paths_refuse_skip_defer_and_no_marker() {
        let g = gateway();
        let id = confirmed_wide(&g);
        // Security file + [skip ci].
        let v = marker_request(
            &g, &id, vec!["docs/security-release-gate.md"],
            Some("docs: 보안 게이트 기록 [skip ci]"),
        );
        assert_eq!(v["code"], "commit_marker_mismatch", "{v}");
        assert_eq!(v["required_marker"], "[ci checkpoint]");
        assert_eq!(v["violations"][0]["path"], "docs/security-release-gate.md");
        assert_eq!(v["violations"][0]["category"], "security");
        // Workflow change + [ci defer].
        let v = marker_request(
            &g, &id, vec![".github/workflows/native-ci.yml"],
            Some("ci: 워크플로 조정 [ci defer]"),
        );
        assert_eq!(v["code"], "commit_marker_mismatch", "{v}");
        assert_eq!(v["violations"][0]["category"], "ci_workflow");
        assert_eq!(v["violations"][0]["rule"], ".github/workflows/**");
        // Lockfile + no marker, and test contract + [ci skip] spelling.
        let v = marker_request(&g, &id, vec!["Cargo.lock"], Some("chore: 의존성 갱신"));
        assert_eq!(v["code"], "commit_marker_mismatch", "{v}");
        assert_eq!(v["violations"][0]["category"], "dependency_or_lockfile");
        let v = marker_request(
            &g, &id, vec!["tests/ledger.test.mjs"],
            Some("test: 계약 조정 [ci skip]"),
        );
        assert_eq!(v["code"], "commit_marker_mismatch", "{v}");
        assert_eq!(v["violations"][0]["category"], "test_contract");
        // Approval cannot override: a deletion workflow change with
        // [skip ci] is refused by the marker check, not parked in the
        // approval queue.
        let v = g.request_token(
            TokenRequestParams {
                paths: vec![".github/workflows/native-ci.yml".into()],
                deleted_paths: vec![".github/workflows/native-ci.yml".into()],
                commit_message: Some("ci: 워크플로 삭제 [skip ci]".into()),
                ..commit_params(&id)
            },
            NOW,
        );
        assert_eq!(v["code"], "commit_marker_mismatch", "{v}");
        // The same paths with [ci checkpoint] issue.
        let v = marker_request(
            &g, &id, vec![".github/workflows/native-ci.yml", "Cargo.lock"],
            Some("ci: 워크플로와 lockfile [ci checkpoint]"),
        );
        assert_eq!(v["verdict"], "ISSUED", "{v}");
    }

    #[test]
    fn marker_skip_is_docs_only_and_conflicts_are_refused() {
        let g = gateway();
        let id = confirmed_wide(&g);
        // Documentation-only + [skip ci] passes.
        let v = marker_request(
            &g, &id, vec!["docs/guide.md", "README.md"],
            Some("docs: 안내 갱신 [skip ci]"),
        );
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        // Code + [skip ci] is refused, naming the non-doc path.
        let v = marker_request(
            &g, &id, vec!["docs/guide.md", "src/main.rs"],
            Some("fix: 수정 [skip ci]"),
        );
        assert_eq!(v["code"], "commit_marker_mismatch", "{v}");
        assert_eq!(v["violations"][0]["path"], "src/main.rs");
        assert_eq!(v["violations"][0]["category"], "non_documentation");
        // Code + [ci defer] (intermediate) and + [ci checkpoint] pass.
        let v = marker_request(&g, &id, vec!["src/main.rs"], Some("fix: 중간 [ci defer]"));
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        let v = marker_request(
            &g, &id, vec!["src/main.rs"], Some("fix: 최종 [ci checkpoint]"),
        );
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        // Conflicting markers are ambiguous and refused.
        let v = marker_request(
            &g, &id, vec!["src/main.rs"],
            Some("fix: 수정 [skip ci] [ci checkpoint]"),
        );
        assert_eq!(v["code"], "commit_marker_mismatch", "{v}");
        assert_eq!(v["markers"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn marker_no_marker_ordinary_change_warns_but_issues() {
        // No-marker policy: CI runs by default, so an ordinary change
        // defers nothing; it issues with a warning instead of being
        // refused (checkpoint-required paths are refused, see above).
        let g = gateway();
        let id = confirmed_wide(&g);
        let v = marker_request(&g, &id, vec!["src/main.rs"], Some("fix: 마커 없음"));
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        assert!(
            v["warnings"].to_string().contains("no CI marker"),
            "{v}"
        );
        // No commit_message at all is the same no-marker case.
        let v = marker_request(&g, &id, vec!["src/main.rs"], None);
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        assert!(v["warnings"].to_string().contains("no CI marker"), "{v}");
    }

    #[test]
    fn marker_rules_adjustable_only_via_cli() {
        let db = temp_db();
        let g = gateway_at(&db);
        let id = confirmed_wide(&g);
        // Before the rule exists, generated code may defer.
        let v = marker_request(
            &g, &id, vec!["src/generated/table.rs"], Some("fix: 생성물 [ci defer]"),
        );
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        // User adds a checkpoint path rule via the CLI; the running
        // gateway picks it up and now requires [ci checkpoint].
        cli_rule_edit_confirmed(
            &db,
            &["add-marker-path".into(), "src/generated/**".into()],
            NOW,
            Some("src/generated/**"),
        )
        .unwrap();
        let v = marker_request(
            &g, &id, vec!["src/generated/table.rs"], Some("fix: 생성물 [ci defer]"),
        );
        assert_eq!(v["code"], "commit_marker_mismatch", "{v}");
        assert_eq!(v["violations"][0]["rule"], "src/generated/**");
        // User adds a docs path rule; [skip ci] then covers notes/.
        cli_rule_edit_confirmed(
            &db,
            &["add-docs-path".into(), "notes/**".into()],
            NOW,
            Some("notes/**"),
        )
        .unwrap();
        let v = marker_request(
            &g, &id, vec!["notes/todo.txt"], Some("docs: 메모 [skip ci]"),
        );
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        // Disabling the checkpoint rule via CLI restores defer.
        let list = cli_rule_edit_confirmed(&db, &["list".into()], NOW, None).unwrap();
        let rule_id = list
            .lines()
            .find(|l| l.contains("src/generated/**"))
            .and_then(|l| l.split_whitespace().next())
            .unwrap()
            .to_string();
        cli_rule_edit_confirmed(
            &db,
            &["disable".into(), rule_id.clone()],
            NOW,
            Some(&format!("disable {rule_id}")),
        )
        .unwrap();
        let v = marker_request(
            &g, &id, vec!["src/generated/table.rs"], Some("fix: 생성물 [ci defer]"),
        );
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        assert_eq!(audit_count(&g, "rule_edit", "CHANGED"), 3);
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn github_commit_execution_rechecks_marker() {
        let mock = mock_github(SHA);
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed_wide(&g);
        // Token issued for a checkpoint workflow commit cannot execute
        // the same file under [skip ci].
        let issued = marker_request(
            &g, &id, vec![".github/workflows/native-ci.yml"],
            Some("ci: 워크플로 조정 [ci checkpoint]"),
        );
        assert_eq!(issued["verdict"], "ISSUED", "{issued}");
        let token = issued["token"].as_str().unwrap().to_string();
        let mut p = exec_commit_params(&id, &token, None);
        p.message = "ci: 워크플로 조정 [skip ci]".into();
        p.files = vec![FileChange {
            path: ".github/workflows/native-ci.yml".into(),
            content: "jobs: {}\n".into(),
        }];
        let v = g.exec_github_commit(p, NOW);
        assert_eq!(v["code"], "commit_marker_mismatch", "{v}");
        assert_eq!(v["token_burned"], false);
        assert_eq!(v["violations"][0]["category"], "ci_workflow");
        // No GitHub write call happened; only CI lookups at issuance.
        assert!(mock
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(m, path, _, _)| m == "GET"
                && (path.contains("/actions/runs") || path.contains("/git/trees/"))));
        // Token is still usable for the checkpoint execution.
        let mut p = exec_commit_params(&id, &token, None);
        p.message = "ci: 워크플로 조정 [ci checkpoint]".into();
        p.files = vec![FileChange {
            path: ".github/workflows/native-ci.yml".into(),
            content: "jobs: {}\n".into(),
        }];
        let v = g.exec_github_commit(p, NOW);
        assert_eq!(v["verdict"], "EXECUTED", "{v}");
    }

    #[test]
    fn rules_change_only_via_cli_and_are_audited() {
        let db = temp_db();
        let g = gateway_at(&db);
        let id = confirmed(&g);
        // No MCP tool exposes approve/rule-edit.
        let tools = g.status()["tools"].to_string();
        assert!(!tools.contains("approve") && !tools.contains("rule"), "{tools}");
        // User adds a term via CLI; the running gateway picks it up.
        cli_rule_edit_confirmed(&db, &["add".into(), "구명칭X".into()], NOW, Some("구명칭X")).unwrap();
        let mut p = commit_params(&id);
        p.commit_message = Some("fix: 구명칭X 정리".into());
        assert_eq!(g.request_token(p, NOW)["code"], "forbidden_term");
        // User disables it via CLI; the same commit now passes.
        let list = cli_rule_edit_confirmed(&db, &["list".into()], NOW, None).unwrap();
        let rule_id = list
            .lines()
            .find(|l| l.contains("구명칭X"))
            .and_then(|l| l.split_whitespace().next())
            .unwrap()
            .to_string();
        cli_rule_edit_confirmed(&db, &["disable".into(), rule_id.clone()], NOW, Some(&format!("disable {rule_id}"))).unwrap();
        let mut p = commit_params(&id);
        p.commit_message = Some("fix: 구명칭X 정리".into());
        assert_eq!(g.request_token(p, NOW)["verdict"], "ISSUED");
        assert_eq!(audit_count(&g, "rule_edit", "CHANGED"), 2);
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn audit_write_failure_is_fail_closed() {
        let g = gateway();
        let id = confirmed(&g);
        g.inner
            .lock()
            .unwrap()
            .db
            .execute_batch("DROP TABLE audit_log")
            .unwrap();
        // No token is issued when the verdict cannot be recorded.
        let v = request(&g, &id, "commit", vec!["src/main.rs"]);
        assert_eq!(v["code"], "audit_log_unavailable", "{v}");
        assert_eq!(g.status()["tokens_issued"], 0);
        // Declaration is refused too, and creates no session.
        let v = g.declare(
            SessionDeclareParams {
                goal: "x".into(),
                scope_paths: vec!["src".into()],
                forbidden: vec![],
                base_sha: SHA.into(),
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["code"], "audit_log_unavailable", "{v}");
        assert_eq!(g.status()["sessions_declared"], 1);
    }


    // ---- M3: GitHub write proxy against a local mock API ----

    struct MockState {
        head: String,
        requests: Vec<(String, String, String, String)>, // method, path, auth, body
        fail_update_ref: bool,
        issue_state: String,
        blob_count: usize,
        /// (HTTP status, body) for GET .../actions/runs...
        ci_runs: (u16, serde_json::Value),
        /// Body for GET .../actions/runs/{id}/jobs...
        ci_jobs: serde_json::Value,
        /// (HTTP status, body) for GET .../git/trees/...
        tree: (u16, serde_json::Value),
        /// Raw bodies for GET .../contents/{path} (entrypoint audit).
        contents: std::collections::HashMap<String, String>,
    }

    fn ci_runs_json(runs: &[(&str, &str)]) -> serde_json::Value {
        // (workflow name, conclusion), newest first.
        serde_json::json!({
            "total_count": runs.len(),
            "workflow_runs": runs.iter().enumerate().map(|(i, (name, conclusion))| {
                serde_json::json!({
                    "id": 1000 - i as i64,
                    "name": name,
                    "status": "completed",
                    "conclusion": conclusion,
                    "head_branch": "main",
                })
            }).collect::<Vec<_>>(),
        })
    }

    struct MockGithub {
        base: String,
        state: Arc<Mutex<MockState>>,
    }

    fn mock_github(head: &str) -> MockGithub {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(MockState {
            head: head.to_string(),
            requests: Vec::new(),
            fail_update_ref: false,
            issue_state: "open".to_string(),
            blob_count: 0,
            ci_runs: (200, ci_runs_json(&[("Native CI", "success")])),
            ci_jobs: serde_json::json!({"jobs": []}),
            tree: (200, serde_json::json!({
                "sha": "tree-empty", "truncated": false, "tree": [],
            })),
            contents: std::collections::HashMap::new(),
        }));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break None,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                            {
                                break Some(pos + 4);
                            }
                        }
                        Err(_) => break None,
                    }
                };
                let Some(header_end) = header_end else { continue };
                let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_length: usize = headers
                    .lines()
                    .find_map(|l| {
                        l.to_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_length {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(_) => break,
                    }
                }
                let body = String::from_utf8_lossy(
                    &buf[header_end..(header_end + content_length).min(buf.len())],
                )
                .to_string();
                let mut lines = headers.lines();
                let request_line = lines.next().unwrap_or("");
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let auth = headers
                    .lines()
                    .find(|l| l.to_lowercase().starts_with("authorization:"))
                    .map(|l| l.trim().to_string())
                    .unwrap_or_default();
                let (status, payload): (u16, String) = {
                    let mut st = shared.lock().unwrap();
                    st.requests
                        .push((method.clone(), path.clone(), auth, body.clone()));
                    if method == "GET" && path.contains("/git/trees/") {
                        (st.tree.0, st.tree.1.to_string())
                    } else if method == "GET" && path.contains("/contents/") {
                        let raw = path.split("/contents/").nth(1).unwrap_or("");
                        let key = raw.split('?').next().unwrap_or("");
                        match st.contents.get(key) {
                            Some(text) => (200, text.clone()),
                            None => (404, serde_json::json!({"message": "not found"}).to_string()),
                        }
                    } else if method == "GET" && path.contains("/actions/runs/") && path.contains("/jobs") {
                        (200, st.ci_jobs.to_string())
                    } else if method == "GET" && path.contains("/actions/runs") {
                        (st.ci_runs.0, st.ci_runs.1.to_string())
                    } else if method == "GET" && path.contains("/git/ref/heads/") {
                        (200, serde_json::json!({"object": {"sha": st.head}}).to_string())
                    } else if method == "GET" && path.contains("/git/commits/") {
                        (200, serde_json::json!({"tree": {"sha": "tree-base"}}).to_string())
                    } else if method == "POST" && path.ends_with("/git/blobs") {
                        st.blob_count += 1;
                        (201, serde_json::json!({"sha": format!("blob-{}", st.blob_count)}).to_string())
                    } else if method == "POST" && path.ends_with("/git/trees") {
                        (201, serde_json::json!({"sha": "tree-new"}).to_string())
                    } else if method == "POST" && path.ends_with("/git/commits") {
                        (201, serde_json::json!({"sha": "dddddddddddddddddddddddddddddddddddddddd"}).to_string())
                    } else if method == "PATCH" && path.contains("/git/refs/heads/") {
                        if st.fail_update_ref {
                            (500, serde_json::json!({"message": "boom"}).to_string())
                        } else {
                            (200, serde_json::json!({"object": {"sha": "dddddddddddddddddddddddddddddddddddddddd"}}).to_string())
                        }
                    } else if method == "GET" && path.contains("/issues/") {
                        (200, serde_json::json!({
                            "state": st.issue_state,
                            "html_url": "https://example.invalid/issues/42",
                        }).to_string())
                    } else if method == "POST" && path.ends_with("/comments") {
                        (201, serde_json::json!({
                            "id": 7,
                            "html_url": "https://example.invalid/issues/42#issuecomment-7",
                        }).to_string())
                    } else if method == "PATCH" && path.contains("/issues/") {
                        st.issue_state = "closed".to_string();
                        (200, serde_json::json!({
                            "state": "closed",
                            "html_url": "https://example.invalid/issues/42",
                        }).to_string())
                    } else {
                        (404, serde_json::json!({"message": "not found"}).to_string())
                    }
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
            }
        });
        MockGithub {
            base: format!("http://127.0.0.1:{port}"),
            state,
        }
    }

    fn gateway_with_mock(db: &str, mock: &MockGithub, token: Option<&str>) -> Gateway {
        Gateway::open_with_config(
            db,
            GithubConfig {
                token: token.map(|t| t.to_string()),
                api_base: mock.base.clone(),
                ci_target: Some((
                    "ThunderstrikerAsterism".into(),
                    "ai-gateway".into(),
                    "main".into(),
                )),
                ci_mode: CiCheckMode::Auto,
            },
        )
        .unwrap()
    }

    fn commit_token(g: &Gateway, id: &str) -> String {
        let v = g.request_token(commit_params(id), NOW);
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        v["token"].as_str().unwrap().to_string()
    }

    fn exec_commit_params(id: &str, token: &str, key: Option<&str>) -> GithubCommitParams {
        GithubCommitParams {
            session_id: id.into(),
            token: token.into(),
            owner: "ThunderstrikerAsterism".into(),
            repo: "ai-gateway".into(),
            branch: "main".into(),
            message: "fix: 청구 운임 표기 수정 [ci checkpoint]".into(),
            files: vec![FileChange {
                path: "src/main.rs".into(),
                content: "fn main() {}\n".into(),
            }],
            deleted_paths: vec![],
            base_sha: SHA.into(),
            idempotency_key: key.map(|k| k.to_string()),
        }
    }

    #[test]
    fn github_commit_executes_and_replays_idempotently() {
        let mock = mock_github(SHA);
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        let token = commit_token(&g, &id);
        let v = g.exec_github_commit(exec_commit_params(&id, &token, Some("k1")), NOW);
        assert_eq!(v["verdict"], "EXECUTED", "{v}");
        assert_eq!(v["new_sha"], "dddddddddddddddddddddddddddddddddddddddd");
        let reqs = mock.state.lock().unwrap().requests.clone();
        let routes: Vec<String> = reqs.iter().map(|(m, p, _, _)| format!("{m} {p}")).collect();
        assert!(routes.iter().any(|r| r.contains("GET /repos/ThunderstrikerAsterism/ai-gateway/git/ref/heads/main")), "{routes:?}");
        assert!(routes.iter().any(|r| r.ends_with("/git/blobs")), "{routes:?}");
        assert!(routes.iter().any(|r| r.ends_with("/git/trees")), "{routes:?}");
        assert!(routes.iter().any(|r| r == "POST /repos/ThunderstrikerAsterism/ai-gateway/git/commits"), "{routes:?}");
        assert!(routes.iter().any(|r| r.contains("PATCH") && r.contains("/git/refs/heads/main")), "{routes:?}");
        assert!(reqs.iter().all(|(_, _, auth, _)| auth.contains("Bearer ghp_test_secret")));
        // Audit log contains neither credential nor gateway token.
        {
            let inner = g.inner.lock().unwrap();
            let mut stmt = inner
                .db
                .prepare("SELECT COALESCE(detail_json,'') || COALESCE(reason,'') FROM audit_log")
                .unwrap();
            let rows: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap()
                .collect::<Result<_, _>>().unwrap();
            assert!(rows.iter().all(|r| !r.contains("ghp_test_secret") && !r.contains(&token)));
        }
        assert_eq!(audit_count(&g, "github_commit", "EXECUTED"), 1);
        // Replay with the same key: cached result, zero new API calls,
        // even though the token is already burned.
        let before = mock.state.lock().unwrap().requests.len();
        let v = g.exec_github_commit(exec_commit_params(&id, &token, Some("k1")), NOW);
        assert_eq!(v["verdict"], "EXECUTED", "{v}");
        assert_eq!(v["idempotent_replay"], true);
        assert_eq!(mock.state.lock().unwrap().requests.len(), before);
        // Same key, different payload: conflict.
        let mut p = exec_commit_params(&id, &token, Some("k1"));
        p.message = "fix: 다른 메시지".into();
        let v = g.exec_github_commit(p, NOW);
        assert_eq!(v["code"], "idempotency_conflict", "{v}");
    }

    #[test]
    fn github_commit_without_credential_refuses_and_keeps_token() {
        let mock = mock_github(SHA);
        let g = gateway_with_mock(":memory:", &mock, None);
        let id = confirmed(&g);
        let token = commit_token(&g, &id);
        let v = g.exec_github_commit(exec_commit_params(&id, &token, None), NOW);
        assert_eq!(v["code"], "github_token_missing", "{v}");
        assert_eq!(v["token_burned"], false);
        // Only the unauthenticated CI lookup happened (public-repo
        // read); no write call was attempted without a credential.
        assert!(mock
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(m, path, auth, _)| m == "GET"
                && (path.contains("/actions/runs") || path.contains("/git/trees/"))
                && auth.is_empty()));
        // Token is still usable.
        let v = consume(&g, &id, &token, "commit", vec!["src/main.rs"], SHA, NOW);
        assert_eq!(v["verdict"], "CONSUMED");
        assert_eq!(g.status()["github_write_proxy"]["credential_configured"], false);
    }

    #[test]
    fn github_commit_remote_head_mismatch_refuses_and_keeps_token() {
        let mock = mock_github("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        let token = commit_token(&g, &id);
        let v = g.exec_github_commit(exec_commit_params(&id, &token, None), NOW);
        assert_eq!(v["code"], "base_sha_mismatch_remote", "{v}");
        assert_eq!(v["token_burned"], false);
        let v = consume(&g, &id, &token, "commit", vec!["src/main.rs"], SHA, NOW);
        assert_eq!(v["verdict"], "CONSUMED");
    }

    #[test]
    fn github_commit_execution_rechecks_hard_rules() {
        let mock = mock_github(SHA);
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        // Token issued for a clean message cannot execute a forbidden one.
        let token = commit_token(&g, &id);
        let mut p = exec_commit_params(&id, &token, None);
        p.message = "fix: 반도허브 표기".into();
        let v = g.exec_github_commit(p, NOW);
        assert_eq!(v["code"], "forbidden_term", "{v}");
        assert_eq!(v["token_burned"], false);
        // Deletion execution needs an approval-backed token.
        let issued = request(&g, &id, "commit", vec!["src"]);
        let token2 = issued["token"].as_str().unwrap().to_string();
        let mut p = exec_commit_params(&id, &token2, None);
        p.deleted_paths = vec!["src/old_engine.rs".into()];
        let v = g.exec_github_commit(p, NOW);
        assert_eq!(v["code"], "approval_required", "{v}");
        assert_eq!(v["token_burned"], false);
        // No GitHub write call happened; only CI lookups at issuance.
        assert!(mock
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(m, path, _, _)| m == "GET"
                && (path.contains("/actions/runs") || path.contains("/git/trees/"))));
    }

    #[test]
    fn github_api_failure_after_burn_leaves_token_burned() {
        let mock = mock_github(SHA);
        mock.state.lock().unwrap().fail_update_ref = true;
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        let token = commit_token(&g, &id);
        let v = g.exec_github_commit(exec_commit_params(&id, &token, Some("k-fail")), NOW);
        assert_eq!(v["verdict"], "FAILED", "{v}");
        assert_eq!(v["stage"], "update_ref");
        assert_eq!(v["token_burned"], true);
        assert_eq!(audit_count(&g, "github_commit", "FAILED"), 1);
        // Same token cannot be reused; a fresh token may retry the key.
        let v = g.exec_github_commit(exec_commit_params(&id, &token, Some("k-fail")), NOW);
        assert_eq!(v["code"], "token_reused", "{v}");
        mock.state.lock().unwrap().fail_update_ref = false;
        let token2 = commit_token(&g, &id);
        let v = g.exec_github_commit(exec_commit_params(&id, &token2, Some("k-fail")), NOW);
        assert_eq!(v["verdict"], "EXECUTED", "{v}");
    }

    #[test]
    fn github_issue_comment_executes() {
        let mock = mock_github(SHA);
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        let issued = request(&g, &id, "issue_comment", vec!["src"]);
        let token = issued["token"].as_str().unwrap().to_string();
        let v = g.exec_github_issue_comment(
            GithubIssueCommentParams {
                session_id: id.clone(),
                token,
                owner: "ThunderstrikerAsterism".into(),
                repo: "ai-gateway".into(),
                issue_number: 42,
                body: "진행 상황 공유".into(),
                base_sha: SHA.into(),
                idempotency_key: Some("c1".into()),
            },
            NOW,
        );
        assert_eq!(v["verdict"], "EXECUTED", "{v}");
        assert!(v["comment_url"].as_str().unwrap().contains("issuecomment-7"));
        assert_eq!(audit_count(&g, "github_issue_comment", "EXECUTED"), 1);
    }

    #[test]
    fn github_issue_close_requires_evidence_and_approval() {
        let db = temp_db();
        let mock = mock_github(SHA);
        let g = gateway_with_mock(&db, &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        // Without approval there is no token at all.
        let v = request(&g, &id, "issue_close", vec!["src"]);
        assert_eq!(v["code"], "approval_required", "{v}");
        let approval_id = v["approval_id"].as_str().unwrap().to_string();
        cli_approve_confirmed(&db, &approval_id, NOW, &approval_confirmation_phrase(&approval_id)).unwrap();
        let issued = g.request_token(
            TokenRequestParams {
                session_id: id.clone(),
                action: "issue_close".into(),
                paths: vec!["src".into()],
                reason: "close".into(),
                base_sha: SHA.into(),
                approval_id: Some(approval_id),
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(issued["verdict"], "ISSUED", "{issued}");
        let token = issued["token"].as_str().unwrap().to_string();
        let close = |evidence: Option<&str>, evidence_sha: Option<&str>| {
            g.exec_github_issue_close(
                GithubIssueCloseParams {
                    session_id: id.clone(),
                    token: token.clone(),
                    owner: "ThunderstrikerAsterism".into(),
                    repo: "ai-gateway".into(),
                    issue_number: 42,
                    evidence: evidence.map(|e| e.to_string()),
                    evidence_sha: evidence_sha.map(|e| e.to_string()),
                    base_sha: SHA.into(),
                    idempotency_key: Some("close-42".into()),
                    ..Default::default()
                },
                NOW,
            )
        };
        // M3 acceptance core: no evidence => refused, token kept.
        let v = close(None, None);
        assert_eq!(v["code"], "evidence_required", "{v}");
        assert_eq!(v["token_burned"], false);
        // Evidence bound to another SHA => refused.
        let v = close(Some("cargo test PASS"), Some("331c901b3d0b212af001e558faeea57c26cb8ade"));
        assert_eq!(v["code"], "evidence_sha_mismatch", "{v}");
        assert!(mock.state.lock().unwrap().requests.is_empty());
        // Proper evidence: comment posted, then issue closed.
        let v = close(Some(&format!("cargo test 17개 PASS on {SHA}")), Some(SHA));
        assert_eq!(v["verdict"], "EXECUTED", "{v}");
        assert_eq!(mock.state.lock().unwrap().issue_state, "closed");
        let reqs = mock.state.lock().unwrap().requests.clone();
        assert!(reqs.iter().any(|(m, p, _, b)| m == "POST" && p.ends_with("/comments") && b.contains(SHA)));
        assert!(reqs.iter().any(|(m, p, _, _)| m == "PATCH" && p.ends_with("/issues/42")));
        assert_eq!(audit_count(&g, "github_issue_close", "EXECUTED"), 1);
        let _ = std::fs::remove_file(&db);
    }


    // ---- Persistence across gateway process restarts (Codex spawns a
    // fresh process per turn; sessions/tokens must survive in SQLite) ----

    #[test]
    fn session_and_token_survive_restart() {
        let db = temp_db();
        let id = {
            let g = gateway_at(&db);
            declare(&g)
        };
        // New process: confirm the session declared by the old one.
        let token = {
            let g = gateway_at(&db);
            let v = g.confirm(
                InstructionConfirmParams {
                    session_id: id.clone(),
                    restated_constraints: "승인 없는 폐기 금지, 증거는 SHA에 묶는다".into(),
                },
                NOW,
            );
            assert_eq!(v["verdict"], "CONFIRMED", "{v}");
            let v = request(&g, &id, "commit", vec!["src/main.rs"]);
            assert_eq!(v["verdict"], "ISSUED", "{v}");
            v["token"].as_str().unwrap().to_string()
        };
        // Another new process: consume, then reuse must be refused.
        let g = gateway_at(&db);
        let v = consume(&g, &id, &token, "commit", vec!["src/main.rs"], SHA, NOW);
        assert_eq!(v["verdict"], "CONSUMED", "{v}");
        let v = consume(&g, &id, &token, "commit", vec!["src/main.rs"], SHA, NOW);
        assert_eq!(v["code"], "token_reused", "{v}");
        // Session ids never collide after restart.
        let id2 = declare(&g);
        assert_ne!(id, id2);
        let status = g.status();
        assert_eq!(status["sessions_declared"], 2, "{status}");
        assert_eq!(status["sessions_confirmed"], 1, "{status}");
        assert_eq!(status["tokens_issued"], 1, "{status}");
        assert_eq!(status["tokens_used"], 1, "{status}");
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn expired_token_and_session_refused_after_restart() {
        let db = temp_db();
        let (id, token) = {
            let g = gateway_at(&db);
            let id = confirmed(&g);
            let v = g.request_token(
                TokenRequestParams {
                    session_id: id.clone(),
                    action: "commit".into(),
                    paths: vec!["src/main.rs".into()],
                    reason: "test".into(),
                    base_sha: SHA.into(),
                    ttl_seconds: Some(1),
                    ..Default::default()
                },
                NOW,
            );
            assert_eq!(v["verdict"], "ISSUED", "{v}");
            (id, v["token"].as_str().unwrap().to_string())
        };
        let g = gateway_at(&db);
        let v = consume(&g, &id, &token, "commit", vec!["src/main.rs"], SHA, NOW + 2);
        assert_eq!(v["code"], "token_expired", "{v}");
        // Session itself expires after SESSION_TTL_SECONDS.
        let v = g.request_token(
            TokenRequestParams {
                session_id: id.clone(),
                action: "commit".into(),
                paths: vec!["src/main.rs".into()],
                reason: "test".into(),
                base_sha: SHA.into(),
                ..Default::default()
            },
            NOW + SESSION_TTL_SECONDS + 1,
        );
        assert_eq!(v["code"], "session_expired", "{v}");
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn concurrent_processes_cannot_both_spend_one_token() {
        let db = temp_db();
        let (id, token) = {
            let g = gateway_at(&db);
            let id = confirmed(&g);
            let v = request(&g, &id, "commit", vec!["src/main.rs"]);
            (id, v["token"].as_str().unwrap().to_string())
        };
        let mut handles = Vec::new();
        for _ in 0..2 {
            let (db, id, token) = (db.clone(), id.clone(), token.clone());
            handles.push(std::thread::spawn(move || {
                let g = gateway_at(&db);
                consume(&g, &id, &token, "commit", vec!["src/main.rs"], SHA, NOW)
            }));
        }
        let verdicts: Vec<String> = handles
            .into_iter()
            .map(|h| h.join().unwrap()["verdict"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(verdicts.iter().filter(|v| *v == "CONSUMED").count(), 1, "{verdicts:?}");
        assert_eq!(verdicts.iter().filter(|v| *v == "REJECTED").count(), 1, "{verdicts:?}");
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn migration_keeps_existing_db_and_seeds_id_counters() {
        // Old-schema DB (pre-persistence columns) with one live session
        // and audit rows, like the user's existing ai-gateway.db.
        let db = temp_db();
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE sessions (id TEXT PRIMARY KEY, goal TEXT, scope_paths TEXT,
                    forbidden TEXT, base_sha TEXT, state TEXT, created_at INTEGER);
                 CREATE TABLE tokens (id TEXT PRIMARY KEY, session_id TEXT, action TEXT,
                    paths TEXT, base_sha TEXT, token_hash TEXT, expires_at INTEGER,
                    used_at INTEGER, created_at INTEGER);
                 CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at INTEGER, session_id TEXT, event TEXT, action TEXT,
                    verdict TEXT, reason TEXT, token_id TEXT, detail_json TEXT);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO sessions VALUES ('sess-1', 'old goal', '[\"src\"]', '[]', ?1, 'DECLARED', ?2)",
                params![SHA, NOW],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO audit_log (created_at, session_id, event, verdict)
                 VALUES (?1, 'sess-1', 'session_declare', 'DECLARED')",
                params![NOW],
            )
            .unwrap();
        }
        let g = gateway_at(&db);
        // The pre-existing session is confirmable after migration...
        let v = g.confirm(
            InstructionConfirmParams {
                session_id: "sess-1".into(),
                restated_constraints: "승인 없는 폐기 금지, 증거는 SHA에 묶는다".into(),
            },
            NOW,
        );
        assert_eq!(v["verdict"], "CONFIRMED", "{v}");
        // ...new ids continue past it instead of colliding...
        assert_eq!(declare(&g), "sess-2");
        // ...and old audit rows survive.
        assert!(g.status()["audit_events"].as_i64().unwrap() >= 3);
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn empty_github_token_counts_as_missing() {
        assert_eq!(GithubConfig::token_from_value(None), None);
        assert_eq!(GithubConfig::token_from_value(Some(String::new())), None);
        assert_eq!(GithubConfig::token_from_value(Some("  ".into())), None);
        assert_eq!(
            GithubConfig::token_from_value(Some(" abc ".into())),
            Some("abc".to_string())
        );
    }

    #[test]
    fn session_close_requires_sha_bound_evidence() {
        let g = gateway();
        let id = confirmed(&g);
        let v = g.exec_session_close(
            SessionCloseParams {
                session_id: id.clone(),
                summary: "작업 완료".into(),
                evidence_refs: vec![],
                evidence_sha: Some(SHA.into()),
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["code"], "evidence_required", "{v}");
        let v = g.exec_session_close(
            SessionCloseParams {
                session_id: id.clone(),
                summary: "작업 완료".into(),
                evidence_refs: vec!["cargo test PASS".into()],
                evidence_sha: Some("331c901b3d0b212af001e558faeea57c26cb8ade".into()),
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["code"], "evidence_sha_mismatch", "{v}");
        let v = g.exec_session_close(
            SessionCloseParams {
                session_id: id.clone(),
                summary: "작업 완료".into(),
                evidence_refs: vec![format!("cargo test PASS on {SHA}")],
                evidence_sha: Some(SHA.into()),
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["verdict"], "CLOSED", "{v}");
        // A closed session cannot request tokens.
        let v = request(&g, &id, "commit", vec!["src/main.rs"]);
        assert_eq!(v["code"], "session_closed", "{v}");
        let evidence_rows: i64 = g
            .inner
            .lock()
            .unwrap()
            .db
            .query_row("SELECT COUNT(*) FROM evidence WHERE sha = ?1", params![SHA], |r| r.get(0))
            .unwrap();
        assert_eq!(evidence_rows, 1);
    }

    #[test]
    fn mutating_cli_requires_interactive_terminal() {
        // 2026-12-17 실측: 승인 명령을 Codex 입력칸에 붙여넣자 AI 셸이
        // approve를 대신 실행했다. 비대화형 실행은 전부 거부한다.
        for (stdin_tty, stdout_tty) in [(false, false), (true, false), (false, true)] {
            let err = require_interactive_terminal("approve", stdin_tty, stdout_tty)
                .unwrap_err()
                .to_string();
            assert!(err.contains("interactive terminal"), "{err}");
            assert!(err.contains("NOT") || err.contains("refusing"), "{err}");
        }
        assert!(require_interactive_terminal("approve", true, true).is_ok());
        // Dispatch classification: mutations gated, read-only not.
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(cli_mutation_command(&v(&["approve", "apr-x"])), Some("approve"));
        assert_eq!(cli_mutation_command(&v(&["rule-edit", "add", "x"])), Some("rule-edit"));
        assert_eq!(cli_mutation_command(&v(&["rule-edit", "disable", "3"])), Some("rule-edit"));
        assert_eq!(cli_mutation_command(&v(&["rule-edit", "list"])), None);
        assert_eq!(cli_mutation_command(&v(&["approvals"])), None);
        assert_eq!(cli_mutation_command(&v(&[])), None);
    }

    #[test]
    fn noninteractive_binary_refuses_approve_and_rule_edit() {
        // 실제 바이너리를 파이프로 실행(AI 셸 방식)하면 거부되고
        // 상태가 바뀌지 않아야 한다.
        let db = temp_db();
        let g = gateway_at(&db);
        let id = confirmed(&g);
        let v = g.request_token(
            TokenRequestParams {
                paths: vec!["src/old_engine.rs".into()],
                deleted_paths: vec!["src/old_engine.rs".into()],
                ..commit_params(&id)
            },
            NOW,
        );
        let approval_id = v["approval_id"].as_str().unwrap().to_string();
        drop(g);
        // Unit tests live in the bin target, so CARGO_BIN_EXE_* is not
        // set; locate the built gateway binary near the test binary
        // or under the manifest target dir.
        let exe = std::env::current_exe().unwrap();
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let bin = [
            exe.parent().map(|d| d.join("ai-gateway")),
            exe.parent()
                .and_then(|d| d.parent())
                .map(|d| d.join("ai-gateway")),
            Some(manifest.join("target/debug/ai-gateway")),
            Some(manifest.join("target/release/ai-gateway")),
        ]
        .into_iter()
        .flatten()
        .find(|c| c.exists())
        .expect("gateway binary not found; run cargo build first");
        for args in [
            vec!["approve".to_string(), approval_id.clone(), "--db".into(), db.clone()],
            vec![
                "rule-edit".into(),
                "add".into(),
                "우회시도".into(),
                "--db".into(),
                db.clone(),
            ],
        ] {
            let out = std::process::Command::new(&bin)
                .args(&args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .output()
                .unwrap();
            assert!(!out.status.success(), "{args:?} must refuse non-interactively");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(text.contains("interactive terminal"), "{text}");
        }
        // Nothing changed: approval still pending, rule not added.
        let list = cli_approvals(&db).unwrap();
        assert!(list.contains(&approval_id) && list.contains("pending"), "{list}");
        let rules = cli_rule_edit_confirmed(&db, &["list".into()], NOW, None).unwrap();
        assert!(!rules.contains("우회시도"), "{rules}");
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn confirmation_mismatch_does_not_approve_or_change_rules() {
        let db = temp_db();
        let g = gateway_at(&db);
        let id = confirmed(&g);
        let v = g.request_token(
            TokenRequestParams {
                paths: vec!["src/old_engine.rs".into()],
                deleted_paths: vec!["src/old_engine.rs".into()],
                ..commit_params(&id)
            },
            NOW,
        );
        let approval_id = v["approval_id"].as_str().unwrap().to_string();
        // Summary renders the non-sensitive facts the user confirms.
        let summary = load_pending_approval(&db, &approval_id, NOW).unwrap();
        let rendered = summary.render();
        assert!(rendered.contains(&approval_id), "{rendered}");
        assert!(rendered.contains("src/old_engine.rs"), "{rendered}");
        // Wrong phrase: refused, still pending, rejection audited.
        let err = cli_approve_confirmed(&db, &approval_id, NOW, "wrong!").unwrap_err();
        assert!(err.to_string().contains("NOT approved"), "{err}");
        assert_eq!(audit_count(&g, "user_approve", "REJECTED"), 1);
        assert_eq!(audit_count(&g, "user_approve", "APPROVED"), 0);
        // Correct phrase (approval_id tail) approves.
        let phrase = approval_confirmation_phrase(&approval_id);
        assert_eq!(phrase.len(), 6);
        let msg = cli_approve_confirmed(&db, &approval_id, NOW, &phrase).unwrap();
        assert!(msg.contains("approved"), "{msg}");
        assert_eq!(audit_count(&g, "user_approve", "APPROVED"), 1);
        // Rule-edit: wrong phrase leaves rules unchanged.
        let err = cli_rule_edit_confirmed(
            &db,
            &["add".into(), "새금지".into()],
            NOW,
            Some("다른문구"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("NOT changed"), "{err}");
        let rules = cli_rule_edit_confirmed(&db, &["list".into()], NOW, None).unwrap();
        assert!(!rules.contains("새금지"), "{rules}");
        cli_rule_edit_confirmed(&db, &["add".into(), "새금지".into()], NOW, Some("새금지"))
            .unwrap();
        let rules = cli_rule_edit_confirmed(&db, &["list".into()], NOW, None).unwrap();
        assert!(rules.contains("새금지"), "{rules}");
        let _ = std::fs::remove_file(&db);
    }

    // ---- 0.4.0: gateway-side CI lookup (audit proposal 1) ----

    fn set_ci(mock: &MockGithub, runs: &[(&str, &str)], failed_steps: &[&str]) {
        let mut st = mock.state.lock().unwrap();
        st.ci_runs = (200, ci_runs_json(runs));
        st.ci_jobs = serde_json::json!({"jobs": [{
            "name": "native",
            "steps": failed_steps.iter().map(|n| serde_json::json!({
                "name": n, "conclusion": "failure",
            })).collect::<Vec<_>>(),
        }]});
    }

    #[test]
    fn ci_lookup_detects_consecutive_failure_and_ack_issues() {
        // 별무리 Native CI #330/#331 shape, now seen by the gateway
        // itself instead of reported by the caller.
        let mock = mock_github(SHA);
        set_ci(
            &mock,
            &[("Native CI", "failure"), ("Native CI", "failure"), ("Native CI", "success")],
            &["Run existing native workbook boundary checks"],
        );
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        let v = g.request_token(commit_params(&id), NOW);
        assert_eq!(v["code"], "ci_failure_unacknowledged", "{v}");
        assert_eq!(v["source"], "gateway_api");
        assert_eq!(v["workflow"], "Native CI");
        assert_eq!(v["consecutive_failures"], 2);
        assert_eq!(
            v["failed_steps"][0],
            "Run existing native workbook boundary checks"
        );
        // Vague ack naming neither workflow nor step: still refused.
        let mut p = commit_params(&id);
        p.ci_failure_ack = Some("인지하고 있음".into());
        assert_eq!(g.request_token(p, NOW)["code"], "ci_failure_unacknowledged");
        // Ack naming the failed step: issued.
        let mut p = commit_params(&id);
        p.ci_failure_ack =
            Some("Run existing native workbook boundary checks 연속 실패 인지".into());
        assert_eq!(g.request_token(p, NOW)["verdict"], "ISSUED");
        // Ack naming the workflow also works.
        let mut p = commit_params(&id);
        p.ci_failure_ack = Some("Native CI 연속 실패 확인, 원인 조사 중".into());
        assert_eq!(g.request_token(p, NOW)["verdict"], "ISSUED");
        // Credential never reaches the audit log.
        let inner = g.inner.lock().unwrap();
        let mut stmt = inner
            .db
            .prepare("SELECT COALESCE(detail_json,'') FROM audit_log")
            .unwrap();
        let rows: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(rows.iter().all(|r| !r.contains("ghp_test_secret")));
    }

    #[test]
    fn ci_lookup_catches_caller_hiding_failures() {
        // The bypass the audit flagged: caller reports 0 failures /
        // omits the fields entirely. The gateway lookup still sees
        // the streak.
        let mock = mock_github(SHA);
        set_ci(
            &mock,
            &[("Native CI", "failure"), ("Native CI", "timed_out")],
            &[],
        );
        let g = gateway_with_mock(":memory:", &mock, None);
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.ci_consecutive_failures = Some(0);
        p.ci_failure_step = Some("all green".into());
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "ci_failure_unacknowledged", "{v}");
        assert_eq!(v["caller_reported_failures"], 0);
        // Unauthenticated lookup was used (public repository).
        assert!(mock
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(_, _, auth, _)| auth.is_empty()));
    }

    #[test]
    fn ci_lookup_green_overrides_caller_claimed_failures() {
        // Disagreement resolves to the gateway: a stale caller claim
        // does not block when Actions is actually green, and a
        // success breaks the streak (cancelled is transparent).
        let mock = mock_github(SHA);
        set_ci(
            &mock,
            &[
                ("Native CI", "cancelled"),
                ("Native CI", "success"),
                ("Native CI", "failure"),
                ("Native CI", "failure"),
            ],
            &[],
        );
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.ci_consecutive_failures = Some(5);
        p.ci_failure_step = Some("native workbook boundary checks".into());
        assert_eq!(g.request_token(p, NOW)["verdict"], "ISSUED");
    }

    #[test]
    fn ci_lookup_failure_is_fail_closed() {
        let mock = mock_github(SHA);
        mock.state.lock().unwrap().ci_runs =
            (403, serde_json::json!({"message": "rate limited"}));
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        // Even a full acknowledgement cannot substitute for unknown
        // status; the code distinguishes it from unacknowledged red.
        let mut p = commit_params(&id);
        p.ci_failure_ack = Some("Native CI 연속 실패 인지".into());
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "ci_status_unavailable", "{v}");
        assert!(v["lookup_error"].as_str().unwrap().contains("403"), "{v}");
        assert_eq!(audit_count(&g, "token_request", "ISSUED"), 0);
    }

    #[test]
    fn ci_lookup_without_target_is_fail_closed() {
        // Omitting every target must not bypass the check.
        let mock = mock_github(SHA);
        let g = Gateway::open_with_config(
            ":memory:",
            GithubConfig {
                token: None,
                api_base: mock.base.clone(),
                ci_target: None,
                ci_mode: CiCheckMode::Auto,
            },
        )
        .unwrap();
        let id = confirmed(&g);
        let v = g.request_token(commit_params(&id), NOW);
        assert_eq!(v["code"], "ci_status_unavailable", "{v}");
        assert_eq!(v["lookup_error"], "no_target");
        // Naming the target in the token request resolves it.
        let mut p = commit_params(&id);
        p.ci_owner = Some("ThunderstrikerAsterism".into());
        p.ci_repo = Some("ai-gateway".into());
        assert_eq!(g.request_token(p, NOW)["verdict"], "ISSUED");
    }

    #[test]
    fn ci_session_target_wins_over_token_request_target() {
        // A session bound to a red repository cannot be redirected
        // to a green one at token time.
        let mock = mock_github(SHA);
        set_ci(
            &mock,
            &[("Native CI", "failure"), ("Native CI", "failure")],
            &[],
        );
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let v = g.declare(
            SessionDeclareParams {
                goal: "ci target binding".into(),
                scope_paths: vec!["src".into()],
                forbidden: vec![],
                base_sha: SHA.into(),
                github_owner: Some("ThunderstrikerAsterism".into()),
                github_repo: Some("7f3c9a82e6d14b50".into()),
                github_branch: Some("main".into()),
            },
            NOW,
        );
        let id = v["session_id"].as_str().unwrap().to_string();
        let v = g.confirm(
            InstructionConfirmParams {
                session_id: id.clone(),
                restated_constraints: "승인 없는 폐기 금지, 증거는 SHA에 묶는다".into(),
            },
            NOW,
        );
        assert_eq!(v["verdict"], "CONFIRMED", "{v}");
        let mut p = commit_params(&id);
        p.ci_owner = Some("someone".into());
        p.ci_repo = Some("green-repo".into());
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "ci_failure_unacknowledged", "{v}");
        assert_eq!(
            v["lookup_target"],
            "ThunderstrikerAsterism/7f3c9a82e6d14b50@main"
        );
    }
    // ---- 0.5.0: orphan-check entrypoint audit (audit proposal 2) ----

    fn set_tree(mock: &MockGithub, paths: &[&str], contents: &[(&str, &str)]) {
        // Blob entries plus derived tree (directory) entries, like
        // the real recursive git-trees response.
        let mut entries: Vec<serde_json::Value> = Vec::new();
        let mut dirs: Vec<String> = Vec::new();
        for path in paths {
            let mut parent = path.rsplit_once('/').map(|(d, _)| d.to_string());
            while let Some(dir) = parent {
                if !dirs.contains(&dir) {
                    dirs.push(dir.clone());
                }
                parent = dir.rsplit_once('/').map(|(d, _)| d.to_string());
            }
        }
        for dir in &dirs {
            entries.push(serde_json::json!({"path": dir, "type": "tree"}));
        }
        for path in paths {
            entries.push(serde_json::json!({"path": path, "type": "blob"}));
        }
        let mut st = mock.state.lock().unwrap();
        st.tree = (
            200,
            serde_json::json!({
                "sha": "tree-audit", "truncated": false,
                "tree": entries,
            }),
        );
        st.contents = contents
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
    }

    fn audit_params(session: Option<&str>) -> CheckEntrypointAuditParams {
        CheckEntrypointAuditParams {
            session_id: session.map(|s| s.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn entrypoint_audit_detects_orphan_beside_referenced_check() {
        // 별무리 ledger-test shape: package.json names one test
        // file explicitly; the other exists but nothing runs it.
        let mock = mock_github(SHA);
        set_tree(
            &mock,
            &[
                "package.json",
                ".github/workflows/ci.yml",
                "tests/ui-visual.test.mjs",
                "tests/ledger-parity.test.mjs",
                "tests/fixtures/sample.json",
                "src/main.rs",
            ],
            &[
                (
                    "package.json",
                    r#"{"scripts":{"test":"node --test tests/ui-visual.test.mjs"}}"#,
                ),
                (".github/workflows/ci.yml", "jobs:\n  test:\n    steps:\n      - run: npm test\n"),
            ],
        );
        let g = gateway_with_mock(":memory:", &mock, None);
        let v = g.run_entrypoint_audit(audit_params(None), NOW);
        assert_eq!(v["verdict"], "AUDITED", "{v}");
        assert_eq!(v["orphan_count"], 1, "{v}");
        assert_eq!(v["orphan_candidates"][0]["path"], "tests/ledger-parity.test.mjs");
        assert_eq!(v["reached"][0]["path"], "tests/ui-visual.test.mjs");
        // Fixture data under tests/ is not a check file.
        assert!(!v["check_files"].to_string().contains("sample.json"), "{v}");
        assert_eq!(audit_count(&g, "check_entrypoint_audit", "AUDITED"), 1);
    }

    #[test]
    fn entrypoint_audit_glob_and_runner_discovery_reach_checks() {
        // Glob reference reaches everything it matches.
        let mock = mock_github(SHA);
        set_tree(
            &mock,
            &["package.json", "tests/a.test.mjs", "tests/b.test.mjs"],
            &[(
                "package.json",
                r#"{"scripts":{"test":"node --test tests/*.test.mjs"}}"#,
            )],
        );
        let g = gateway_with_mock(":memory:", &mock, None);
        let v = g.run_entrypoint_audit(audit_params(None), NOW);
        assert_eq!(v["orphan_count"], 0, "{v}");
        assert!(v["reached"].to_string().contains("glob"), "{v}");

        // cargo test auto-discovers crate integration tests.
        let mock = mock_github(SHA);
        set_tree(
            &mock,
            &[
                "Cargo.toml",
                ".github/workflows/ci.yml",
                "tests/integration.rs",
                "src/main.rs",
            ],
            &[(".github/workflows/ci.yml", "steps:\n  - run: cargo test\n")],
        );
        let g = gateway_with_mock(":memory:", &mock, None);
        let v = g.run_entrypoint_audit(audit_params(None), NOW);
        assert_eq!(v["orphan_count"], 0, "{v}");

        // Directory passed to a custom runner: possibly reached,
        // not an orphan (dynamic execution cannot be ruled out).
        let mock = mock_github(SHA);
        set_tree(
            &mock,
            &[".github/workflows/ci.yml", "scripts/run-checks.mjs", "tests/a.test.mjs"],
            &[
                (".github/workflows/ci.yml", "steps:\n  - run: node scripts/run-checks.mjs tests/\n"),
                ("scripts/run-checks.mjs", "// custom runner\n"),
            ],
        );
        let g = gateway_with_mock(":memory:", &mock, None);
        let v = g.run_entrypoint_audit(audit_params(None), NOW);
        assert_eq!(v["orphan_count"], 0, "{v}");
        assert_eq!(v["possibly_reached"][0]["path"], "tests/a.test.mjs", "{v}");
    }

    #[test]
    fn orphan_gate_requires_ack_then_remembers_it() {
        let mock = mock_github(SHA);
        set_tree(
            &mock,
            &["package.json", "tests/ui.test.mjs", "tests/orphan.test.mjs"],
            &[(
                "package.json",
                r#"{"scripts":{"test":"node --test tests/ui.test.mjs"}}"#,
            )],
        );
        let g = gateway_with_mock(":memory:", &mock, None);
        let id = confirmed(&g);
        // First commit request auto-runs the audit and is refused.
        let v = g.request_token(commit_params(&id), NOW);
        assert_eq!(v["code"], "orphan_checks_unacknowledged", "{v}");
        assert_eq!(v["orphan_candidates"][0], "tests/orphan.test.mjs");
        // Vague ack naming no orphan: still refused.
        let mut p = commit_params(&id);
        p.orphan_check_ack = Some("고아 검사 인지하고 있음".into());
        assert_eq!(
            g.request_token(p, NOW)["code"],
            "orphan_checks_unacknowledged"
        );
        // Ack naming the orphan: issued.
        let mut p = commit_params(&id);
        p.orphan_check_ack =
            Some("tests/orphan.test.mjs 고아 검사 인지, 진입점 연결 예정".into());
        assert_eq!(g.request_token(p, NOW)["verdict"], "ISSUED");
        // Same orphan set: acknowledgement is remembered, no tax
        // on every commit.
        assert_eq!(
            g.request_token(commit_params(&id), NOW)["verdict"],
            "ISSUED"
        );
        assert_eq!(audit_count(&g, "check_entrypoint_audit", "ACKNOWLEDGED"), 1);
    }

    #[test]
    fn entrypoint_audit_lookup_failure_warns_but_does_not_block() {
        let mock = mock_github(SHA);
        {
            let mut st = mock.state.lock().unwrap();
            st.tree = (403, serde_json::json!({"message": "rate limited"}));
        }
        let g = gateway_with_mock(":memory:", &mock, None);
        // On-demand audit reports the failure honestly.
        let v = g.run_entrypoint_audit(audit_params(None), NOW);
        assert_eq!(v["code"], "entrypoint_audit_unavailable", "{v}");
        // Commit token still issues (warn-only), with the warning
        // returned and audit-logged. Unlike CI status, an unknown
        // orphan state is not a safety boundary.
        let id = confirmed(&g);
        let v = g.request_token(commit_params(&id), NOW);
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        assert!(
            v["warnings"].to_string().contains("entrypoint audit"),
            "{v}"
        );
        assert!(audit_count(&g, "check_entrypoint_audit", "UNAVAILABLE") >= 1);
    }

    #[test]
    fn entrypoint_audit_session_target_wins() {
        let mock = mock_github(SHA);
        set_tree(&mock, &["tests/orphan.test.mjs"], &[]);
        let g = gateway_with_mock(":memory:", &mock, None);
        let v = g.declare(
            SessionDeclareParams {
                goal: "audit target binding".into(),
                scope_paths: vec!["src".into()],
                forbidden: vec![],
                base_sha: SHA.into(),
                github_owner: Some("ThunderstrikerAsterism".into()),
                github_repo: Some("7f3c9a82e6d14b50".into()),
                github_branch: Some("main".into()),
            },
            NOW,
        );
        let id = v["session_id"].as_str().unwrap().to_string();
        let mut p = audit_params(Some(&id));
        p.owner = Some("someone".into());
        p.repo = Some("clean-repo".into());
        let v = g.run_entrypoint_audit(p, NOW);
        assert_eq!(v["target"], "ThunderstrikerAsterism/7f3c9a82e6d14b50@main", "{v}");
        assert_eq!(v["orphan_count"], 1, "{v}");
    }

    // ---- 0.6.0: gateway-side policy-premise scan (audit proposal 3) ----

    #[test]
    fn policy_scan_rejects_missing_ref_despite_caller_existing_paths() {
        // The bypass the audit flagged: the caller claims the
        // retired path exists. The gateway tree scan decides.
        let mock = mock_github(SHA);
        set_tree(
            &mock,
            &["AGENTS.md", "egui-app/src/main.rs", "src/main.rs"],
            &[],
        );
        let g = gateway_with_mock(":memory:", &mock, None);
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.policy_refs = vec!["src/App.tsx".into(), "egui-app/src/main.rs".into()];
        p.existing_paths = vec!["src/App.tsx".into(), "egui-app/src/main.rs".into()];
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "policy_premise_mismatch", "{v}");
        assert_eq!(v["source"], "gateway_api");
        assert_eq!(v["missing_refs"][0], "src/App.tsx");
        assert_eq!(v["missing_refs"].as_array().unwrap().len(), 1);
        // The gateway fetched the tree itself, unauthenticated
        // (public repository).
        assert!(mock.state.lock().unwrap().requests.iter().any(|(m, path, auth, _)|
            m == "GET" && path.contains("/git/trees/main") && auth.is_empty()));
    }

    #[test]
    fn policy_scan_passes_existing_file_and_directory_refs() {
        // Scan wins in the other direction too: the caller reports
        // nothing existing, but the tree has the cited file and
        // directories (slash and no-slash directory references).
        let mock = mock_github(SHA);
        set_tree(
            &mock,
            &["AGENTS.md", "egui-app/src/main.rs", "docs/guide.md", "src/main.rs"],
            &[],
        );
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.policy_refs = vec![
            "AGENTS.md".into(),
            "egui-app/".into(),
            "egui-app/src".into(),
            "docs/**".into(),
            "./".into(),
        ];
        p.existing_paths = vec![];
        let v = g.request_token(p, NOW);
        assert_eq!(v["verdict"], "ISSUED", "{v}");
        // Credential never reaches the audit log.
        let inner = g.inner.lock().unwrap();
        let mut stmt = inner
            .db
            .prepare("SELECT COALESCE(detail_json,'') FROM audit_log")
            .unwrap();
        let rows: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(rows.iter().all(|r| !r.contains("ghp_test_secret")));
    }

    #[test]
    fn policy_scan_distinguishes_directory_and_file_refs() {
        let mock = mock_github(SHA);
        set_tree(&mock, &["AGENTS.md", "docs/guide.md", "src/main.rs"], &[]);
        let g = gateway_with_mock(":memory:", &mock, None);
        let id = confirmed(&g);
        // Directory reference to a file: type mismatch is missing.
        let mut p = commit_params(&id);
        p.policy_refs = vec!["AGENTS.md/".into()];
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "policy_premise_mismatch", "{v}");
        assert_eq!(v["missing_refs"][0], "AGENTS.md");
        // Parent directory existing does not make a cited file exist.
        let mut p = commit_params(&id);
        p.policy_refs = vec!["docs/missing.md".into(), "docs/guide.md".into()];
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "policy_premise_mismatch", "{v}");
        assert_eq!(v["missing_refs"][0], "docs/missing.md");
        assert_eq!(v["missing_refs"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn policy_scan_lookup_failure_is_fail_closed_only_with_refs() {
        let mock = mock_github(SHA);
        {
            let mut st = mock.state.lock().unwrap();
            st.tree = (403, serde_json::json!({"message": "rate limited"}));
        }
        let g = gateway_with_mock(":memory:", &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        // Citing a premise the gateway cannot verify: refused, even
        // though the caller claims the path exists.
        let mut p = commit_params(&id);
        p.policy_refs = vec!["AGENTS.md".into()];
        p.existing_paths = vec!["AGENTS.md".into()];
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "policy_premise_unavailable", "{v}");
        assert!(v["lookup_error"].as_str().unwrap().contains("403"), "{v}");
        // No policy_refs: this check does not block the commit
        // (the entrypoint audit only warns on the same outage).
        let v = g.request_token(commit_params(&id), NOW);
        assert_eq!(v["verdict"], "ISSUED", "{v}");
    }

    #[test]
    fn policy_scan_without_target_and_truncated_tree_are_unavailable() {
        // No target anywhere + cited refs: fail-closed, not a pass.
        let mock = mock_github(SHA);
        set_tree(&mock, &["AGENTS.md", "src/main.rs"], &[]);
        let g = Gateway::open_with_config(
            ":memory:",
            GithubConfig {
                token: None,
                api_base: mock.base.clone(),
                ci_target: None,
                ci_mode: CiCheckMode::Auto,
            },
        )
        .unwrap();
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.policy_refs = vec!["AGENTS.md".into()];
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "policy_premise_unavailable", "{v}");
        assert_eq!(v["lookup_error"], "no_target");
        // Naming the target in the token request resolves it.
        let mut p = commit_params(&id);
        p.policy_refs = vec!["AGENTS.md".into()];
        p.ci_owner = Some("ThunderstrikerAsterism".into());
        p.ci_repo = Some("ai-gateway".into());
        assert_eq!(g.request_token(p, NOW)["verdict"], "ISSUED");

        // Truncated tree: an unverified path is "unknown", not a
        // proven mismatch.
        let mock = mock_github(SHA);
        {
            let mut st = mock.state.lock().unwrap();
            st.tree = (
                200,
                serde_json::json!({
                    "sha": "tree-truncated", "truncated": true,
                    "tree": [{"path": "AGENTS.md", "type": "blob"}],
                }),
            );
        }
        let g = gateway_with_mock(":memory:", &mock, None);
        let id = confirmed(&g);
        let mut p = commit_params(&id);
        p.policy_refs = vec!["src/App.tsx".into()];
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "policy_premise_unavailable", "{v}");
        assert_eq!(v["lookup_error"], "tree_truncated");
        assert_eq!(v["unverified_refs"][0], "src/App.tsx");
        // A cited path present even in the truncated tree passes.
        let mut p = commit_params(&id);
        p.policy_refs = vec!["AGENTS.md".into()];
        assert_eq!(g.request_token(p, NOW)["verdict"], "ISSUED");
    }

    #[test]
    fn policy_scan_session_target_wins_over_token_request_target() {
        // A session bound to one repository cannot be redirected to
        // another at token time to make a premise resolve.
        let mock = mock_github(SHA);
        set_tree(&mock, &["AGENTS.md", "src/main.rs"], &[]);
        let g = gateway_with_mock(":memory:", &mock, None);
        let v = g.declare(
            SessionDeclareParams {
                goal: "policy target binding".into(),
                scope_paths: vec!["src".into()],
                forbidden: vec![],
                base_sha: SHA.into(),
                github_owner: Some("ThunderstrikerAsterism".into()),
                github_repo: Some("7f3c9a82e6d14b50".into()),
                github_branch: Some("main".into()),
            },
            NOW,
        );
        let id = v["session_id"].as_str().unwrap().to_string();
        let v = g.confirm(
            InstructionConfirmParams {
                session_id: id.clone(),
                restated_constraints: "승인 없는 폐기 금지, 증거는 SHA에 묶는다".into(),
            },
            NOW,
        );
        assert_eq!(v["verdict"], "CONFIRMED", "{v}");
        let mut p = commit_params(&id);
        p.policy_refs = vec!["src/App.tsx".into()];
        p.ci_owner = Some("someone".into());
        p.ci_repo = Some("other-repo".into());
        let v = g.request_token(p, NOW);
        assert_eq!(v["code"], "policy_premise_mismatch", "{v}");
        assert_eq!(
            v["lookup_target"],
            "ThunderstrikerAsterism/7f3c9a82e6d14b50@main"
        );
    }
    // ---- Open items: evidence source location registration
    // (audit proposal 4, pattern 14) ----

    fn register_params(session: &str, item_id: &str, locations: Vec<&str>) -> OpenItemRegisterParams {
        OpenItemRegisterParams {
            session_id: session.into(),
            item_id: item_id.into(),
            title: "정기 수집 관측".into(),
            status: None,
            evidence_locations: locations.iter().map(|s| s.to_string()).collect(),
            decision_criteria: "외부 스케줄러 실행 기록 확인".into(),
            base_sha: SHA.into(),
            owner: Some("ThunderstrikerAsterism".into()),
            repo: Some("ai-gateway".into()),
            note: None,
        }
    }

    #[test]
    fn open_item_registration_requires_followable_evidence_location() {
        let g = gateway();
        let id = confirmed(&g);
        // No location at all: the exact pattern-14 failure.
        let v = g.register_open_item(register_params(&id, "ADDR-01F", vec![]), NOW);
        assert_eq!(v["code"], "evidence_location_required", "{v}");
        // Vague locations a future session cannot follow.
        for vague in ["어딘가", "문서 참조", "repo:", "repo:../escape", "https://nodot", "issue:42"] {
            let v = g.register_open_item(register_params(&id, "ADDR-01F", vec![vague]), NOW);
            assert_eq!(v["code"], "evidence_location_required", "{vague}: {v}");
        }
        // Credential-bearing locations are never stored.
        let v = g.register_open_item(
            register_params(&id, "ADDR-01F", vec!["url:https://example.com/x?token=abc"]),
            NOW,
        );
        assert_eq!(v["code"], "evidence_location_required", "{v}");
        // Nothing was registered by the refusals.
        let v = g.list_open_items(OpenItemListParams::default(), NOW);
        assert_eq!(v["count"], 0, "{v}");
        assert_eq!(audit_count(&g, "open_item_register", "REJECTED"), 8);
    }

    #[test]
    fn open_item_register_and_list_round_trip() {
        let g = gateway();
        let id = confirmed(&g);
        let v = g.register_open_item(
            register_params(&id, "ADDR-01F", vec![
                "repo:docs/address-sync.md",
                "https://example.com/scheduler/runs",
                "local:C:\\Users\\kine0\\scheduler.log",
                "issue:ThunderstrikerAsterism/ai-gateway#42",
            ]),
            NOW,
        );
        assert_eq!(v["verdict"], "REGISTERED", "{v}");
        assert_eq!(v["item"]["status"], "OPEN");
        assert_eq!(v["item"]["stale"], false);
        let locs = v["item"]["evidence_locations"].as_array().unwrap();
        assert_eq!(locs.len(), 4, "{v}");
        assert!(locs.iter().any(|l| l == "url:https://example.com/scheduler/runs"));
        // Duplicate registration is refused; update is the path.
        let v = g.register_open_item(
            register_params(&id, "ADDR-01F", vec!["repo:docs/x.md"]), NOW);
        assert_eq!(v["code"], "open_item_exists", "{v}");
        let v = g.list_open_items(OpenItemListParams::default(), NOW);
        assert_eq!(v["count"], 1, "{v}");
        assert_eq!(v["stale_count"], 0);
        let status = g.status();
        assert_eq!(status["open_items"]["active"], 1, "{status}");
        assert_eq!(status["tools"].as_array().unwrap().len(), 14);
    }

    #[test]
    fn open_item_update_requires_evidence_refresh() {
        let g = gateway();
        let id = confirmed(&g);
        let v = g.register_open_item(
            register_params(&id, "i09", vec!["local:/home/user/security-approval.pdf"]),
            NOW,
        );
        assert_eq!(v["verdict"], "REGISTERED", "{v}");
        // Status change without fresh evidence location: refused.
        let v = g.update_open_item(
            OpenItemUpdateParams {
                session_id: id.clone(), item_id: "i09".into(),
                status: "RESOLVED".into(), evidence_locations: vec![],
                base_sha: SHA.into(), ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["code"], "evidence_location_required", "{v}");
        // Unknown item: refused.
        let v = g.update_open_item(
            OpenItemUpdateParams {
                session_id: id.clone(), item_id: "nope".into(),
                status: "OPEN".into(),
                evidence_locations: vec!["repo:docs/x.md".into()],
                base_sha: SHA.into(), ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["code"], "unknown_open_item", "{v}");
        // With a fresh location the update lands and locations merge.
        let v = g.update_open_item(
            OpenItemUpdateParams {
                session_id: id.clone(), item_id: "i09".into(),
                status: "BLOCKED".into(),
                evidence_locations: vec!["repo:docs/security-v0.8.0-release-gate.md".into()],
                base_sha: SHA.into(), ..Default::default()
            },
            NOW + 60,
        );
        assert_eq!(v["verdict"], "UPDATED", "{v}");
        assert_eq!(v["item"]["status"], "BLOCKED");
        assert_eq!(v["item"]["evidence_locations"].as_array().unwrap().len(), 2);
        assert_eq!(v["item"]["last_reviewed_at"], NOW + 60);
    }

    #[test]
    fn session_close_gates_only_stale_open_items() {
        let g = gateway();
        let id = confirmed(&g);
        let v = g.register_open_item(
            register_params(&id, "ADDR-01F", vec!["repo:docs/address-sync.md"]),
            NOW,
        );
        assert_eq!(v["verdict"], "REGISTERED", "{v}");
        // Fresh registered item: closing is not blocked.
        let v = g.exec_session_close(
            SessionCloseParams {
                session_id: id.clone(),
                summary: "작업 완료".into(),
                evidence_refs: vec![format!("cargo test PASS on {SHA}")],
                evidence_sha: Some(SHA.into()),
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["verdict"], "CLOSED", "{v}");
        // 31 days later the item is stale: a new session cannot close
        // without re-review or an acknowledgement naming the item.
        let later = NOW + 31 * 24 * 60 * 60;
        let v = g.list_open_items(OpenItemListParams::default(), later);
        assert_eq!(v["stale_count"], 1, "{v}");
        let declared = g.declare(
            SessionDeclareParams {
                goal: "later".into(),
                scope_paths: vec!["src".into()],
                forbidden: vec![],
                base_sha: SHA.into(),
                ..Default::default()
            },
            later,
        );
        let id2 = declared["session_id"].as_str().unwrap().to_string();
        let v = g.confirm(
            InstructionConfirmParams {
                session_id: id2.clone(),
                restated_constraints: "승인 없는 폐기 금지, 증거는 SHA에 묶는다".into(),
            },
            later,
        );
        assert_eq!(v["verdict"], "CONFIRMED", "{v}");
        let close = |ack: Option<&str>| {
            g.exec_session_close(
                SessionCloseParams {
                    session_id: id2.clone(),
                    summary: "작업 완료".into(),
                    evidence_refs: vec![format!("cargo test PASS on {SHA}")],
                    evidence_sha: Some(SHA.into()),
                    open_items_ack: ack.map(|a| a.to_string()),
                    ..Default::default()
                },
                later,
            )
        };
        let v = close(None);
        assert_eq!(v["code"], "open_items_unacknowledged", "{v}");
        assert_eq!(v["open_items_needing_review"][0], "ADDR-01F");
        // Vague acknowledgement does not pass.
        let v = close(Some("인지하고 있음"));
        assert_eq!(v["code"], "open_items_unacknowledged", "{v}");
        // Naming the item does.
        let v = close(Some("ADDR-01F 정기 수집 관측이 여전히 미해결임을 인지함"));
        assert_eq!(v["verdict"], "CLOSED", "{v}");
    }

    #[test]
    fn issue_close_resolves_registered_open_item_with_location() {
        let db = temp_db();
        let mock = mock_github(SHA);
        let g = gateway_with_mock(&db, &mock, Some("ghp_test_secret"));
        let id = confirmed(&g);
        let v = g.register_open_item(
            register_params(&id, "issue-42", vec![
                "issue:ThunderstrikerAsterism/ai-gateway#42",
            ]),
            NOW,
        );
        assert_eq!(v["verdict"], "REGISTERED", "{v}");
        // Approved issue_close token.
        let v = request(&g, &id, "issue_close", vec!["src"]);
        assert_eq!(v["code"], "approval_required", "{v}");
        let approval_id = v["approval_id"].as_str().unwrap().to_string();
        cli_approve_confirmed(&db, &approval_id, NOW, &approval_confirmation_phrase(&approval_id)).unwrap();
        let issued = g.request_token(
            TokenRequestParams {
                session_id: id.clone(),
                action: "issue_close".into(),
                paths: vec!["src".into()],
                reason: "close".into(),
                base_sha: SHA.into(),
                approval_id: Some(approval_id),
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(issued["verdict"], "ISSUED", "{issued}");
        let token = issued["token"].as_str().unwrap().to_string();
        let close = |location: Option<&str>| {
            g.exec_github_issue_close(
                GithubIssueCloseParams {
                    session_id: id.clone(),
                    token: token.clone(),
                    owner: "ThunderstrikerAsterism".into(),
                    repo: "ai-gateway".into(),
                    issue_number: 42,
                    evidence: Some(format!("실화면 검증 PASS on {SHA}")),
                    evidence_sha: Some(SHA.into()),
                    base_sha: SHA.into(),
                    idempotency_key: Some("close-open-item-42".into()),
                    evidence_location: location.map(|l| l.to_string()),
                    ..Default::default()
                },
                NOW,
            )
        };
        // Registered active item + no evidence location: refused
        // before the token burn, issue untouched.
        let v = close(None);
        assert_eq!(v["code"], "open_item_evidence_required", "{v}");
        assert_eq!(v["open_item_id"], "issue-42");
        assert_eq!(v["token_burned"], false);
        assert!(mock.state.lock().unwrap().requests.is_empty());
        // With the location: closes and resolves the item.
        let v = close(Some("repo:docs/ui-visual-verification/audits/kakao.json"));
        assert_eq!(v["verdict"], "EXECUTED", "{v}");
        assert_eq!(v["open_item_resolved"], "issue-42");
        let v = g.list_open_items(OpenItemListParams::default(), NOW);
        assert_eq!(v["count"], 0, "{v}");
        let v = g.list_open_items(
            OpenItemListParams { include_resolved: true, ..Default::default() },
            NOW,
        );
        assert_eq!(v["items"][0]["status"], "RESOLVED", "{v}");
        let locs = v["items"][0]["evidence_locations"].as_array().unwrap();
        assert!(locs.iter().any(|l| l == "repo:docs/ui-visual-verification/audits/kakao.json"));
        let _ = std::fs::remove_file(&db);
    }

    // ---- Aggregation rules (audit proposal 6, pattern 15) ----

    fn register_with_status(g: &Gateway, session: &str, item_id: &str, status: &str) {
        let mut p = register_params(session, item_id, vec!["repo:docs/x.md"]);
        p.status = Some(status.into());
        let v = g.register_open_item(p, NOW);
        assert_eq!(v["verdict"], "REGISTERED", "{v}");
    }

    #[test]
    fn aggregation_counts_only_resolved_as_resolved() {
        let g = gateway();
        let id = confirmed(&g);
        // The 별무리 disposition shape: mostly SUPERSEDED, few RESOLVED.
        register_with_status(&g, &id, "a-open", "OPEN");
        register_with_status(&g, &id, "b-blocked", "BLOCKED");
        register_with_status(&g, &id, "c-unverified", "NOT_VERIFIED");
        register_with_status(&g, &id, "d-resolved", "RESOLVED");
        register_with_status(&g, &id, "e-superseded", "SUPERSEDED");
        register_with_status(&g, &id, "f-superseded", "SUPERSEDED");
        register_with_status(&g, &id, "g-review", "REVIEW_ONLY");
        let v = g.run_aggregation_report(AggregationReportParams::default(), NOW);
        assert_eq!(v["verdict"], "REPORTED", "{v}");
        assert_eq!(v["rule_version"], 1);
        assert_eq!(v["total"], 7);
        assert_eq!(v["resolved"], 1, "SUPERSEDED/REVIEW_ONLY must not inflate: {v}");
        assert_eq!(v["active_unresolved"], 3);
        assert_eq!(v["excluded_not_resolved"], 3);
        assert_eq!(v["unclassified"], 0);
        assert_eq!(v["not_resolved"], 6);
        assert_eq!(v["by_status"]["SUPERSEDED"], 2);
        assert_eq!(v["by_status"]["REVIEW_ONLY"], 1);
        assert_eq!(v["rule"]["classes"]["SUPERSEDED"], "excluded_not_resolved");
        // gateway_status carries the same fixed-rule aggregate.
        let status = g.status();
        assert_eq!(status["aggregation"]["resolved"], 1, "{status}");
        assert_eq!(status["aggregation"]["rule_version"], 1);
    }

    #[test]
    fn aggregation_claim_mismatch_is_refused() {
        let g = gateway();
        let id = confirmed(&g);
        register_with_status(&g, &id, "d-resolved", "RESOLVED");
        register_with_status(&g, &id, "e-superseded", "SUPERSEDED");
        register_with_status(&g, &id, "g-review", "REVIEW_ONLY");
        // Claiming all three as resolved (the inflation move): refused.
        let v = g.run_aggregation_report(
            AggregationReportParams { claimed_resolved: Some(3), ..Default::default() },
            NOW,
        );
        assert_eq!(v["verdict"], "REJECTED", "{v}");
        assert_eq!(v["code"], "aggregation_claim_mismatch");
        assert_eq!(v["mismatches"][0]["field"], "claimed_resolved");
        assert_eq!(v["mismatches"][0]["claimed"], 3);
        assert_eq!(v["mismatches"][0]["actual"], 1);
        assert_eq!(v["resolved"], 1);
        assert_eq!(audit_count(&g, "aggregation_report", "REJECTED"), 1);
        // An honest claim under the current version passes.
        let v = g.run_aggregation_report(
            AggregationReportParams {
                claimed_resolved: Some(1),
                claimed_total: Some(3),
                claimed_active_unresolved: Some(0),
                claimed_rule_version: Some(1),
                ..Default::default()
            },
            NOW,
        );
        assert_eq!(v["verdict"], "REPORTED", "{v}");
        // A claim from another rule version is not comparable: refused.
        let v = g.run_aggregation_report(
            AggregationReportParams { claimed_rule_version: Some(99), ..Default::default() },
            NOW,
        );
        assert_eq!(v["code"], "aggregation_claim_mismatch", "{v}");
    }

    #[test]
    fn aggregation_rule_change_is_cli_only_and_bumps_version() {
        // No MCP tool changes aggregation rules.
        let g = gateway();
        let tools = g.status()["tools"].as_array().unwrap().clone();
        assert!(tools.iter().any(|t| t == "aggregation_report"));
        assert!(!tools.iter().any(|t| t.as_str().unwrap().contains("rule")));
        // The CLI op is a mutating rule-edit (TTY gate applies).
        let v = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            cli_mutation_command(&v(&["rule-edit", "set-aggregation-class", "SUPERSEDED", "resolved"])),
            Some("rule-edit")
        );
        assert_eq!(
            rule_edit_confirmation_phrase(&v(&["set-aggregation-class", "SUPERSEDED", "resolved"])),
            Some("SUPERSEDED resolved".to_string())
        );
        // Wrong confirmation phrase: refused, rule unchanged.
        let db = std::env::temp_dir()
            .join(format!("ai-gateway-agg-test-{}.db", std::process::id()))
            .to_string_lossy()
            .to_string();
        let _ = std::fs::remove_file(&db);
        let args = v(&["set-aggregation-class", "SUPERSEDED", "resolved"]);
        assert!(cli_rule_edit_confirmed(&db, &args, NOW, Some("wrong")).is_err());
        let g2 = Gateway::open(&db).unwrap();
        let report = g2.run_aggregation_report(AggregationReportParams::default(), NOW);
        assert_eq!(report["rule_version"], 1, "{report}");
        assert_eq!(report["rule"]["classes"]["SUPERSEDED"], "excluded_not_resolved");
        // Correct phrase: class changes, version bumps, audit-logged.
        let out = cli_rule_edit_confirmed(&db, &args, NOW, Some("SUPERSEDED resolved")).unwrap();
        assert!(out.contains("rule_version is now 2"), "{out}");
        let g3 = Gateway::open(&db).unwrap();
        let report = g3.run_aggregation_report(AggregationReportParams::default(), NOW);
        assert_eq!(report["rule_version"], 2, "{report}");
        assert_eq!(report["rule"]["classes"]["SUPERSEDED"], "resolved");
        // Invalid status/class are refused without a version bump.
        let bad = v(&["set-aggregation-class", "NOPE", "resolved"]);
        assert!(cli_rule_edit_confirmed(&db, &bad, NOW, Some("NOPE resolved")).is_err());
        let bad = v(&["set-aggregation-class", "OPEN", "done"]);
        assert!(cli_rule_edit_confirmed(&db, &bad, NOW, Some("OPEN done")).is_err());
        let report = g3.run_aggregation_report(AggregationReportParams::default(), NOW);
        assert_eq!(report["rule_version"], 2, "{report}");
        let _ = std::fs::remove_file(&db);
    }
}
