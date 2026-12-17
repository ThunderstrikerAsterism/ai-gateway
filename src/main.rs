//! AI orchestration gateway — M2: pre-commit checks + user approval CLI.
//!
//! Design: ai-orchestration-design.md sections 7 and 9.
//! M0 gave session declaration + instruction confirmation. M1 added
//! per-action single-use write tokens and a SQLite audit log. M2 adds:
//! - Five mechanical pre-checks on `commit` token requests (design 9.4):
//!   forbidden terms (rules table), deletion/move detection, evidence
//!   inheritance phrases, policy-premise path comparison, and
//!   consecutive-CI-failure acknowledgement.
//! - A user-only approval channel: approval-required requests create a
//!   pending approval in the database and are refused with its id; only
//!   the local CLI (`ai-gateway approve <id>`) can approve it. The MCP
//!   tool surface exposes no approve/rule-edit tool, so the AI cannot
//!   approve itself or weaken the rules.
//! - `ai-gateway rule-edit` CLI: forbidden-term rules change only here,
//!   and every change lands in the audit log.
//! - Audit-log write failure is fail-closed: if a verdict cannot be
//!   recorded, the request is refused and no state changes.
//!
//! Live sessions/tokens are in-memory: a gateway restart invalidates them
//! (fail-closed). The database is the durable audit/approval/rules record.
//! All state transitions run under one lock, so parallel MCP requests
//! cannot interleave a check with the mutation it guards.

use std::collections::HashMap;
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

/// A pending approval request lives this long; once approved, the
/// approval itself must be used within APPROVED_TTL_SECONDS.
const APPROVAL_REQUEST_TTL_SECONDS: i64 = 1800;
const APPROVED_TTL_SECONDS: i64 = 600;

#[derive(Debug, Clone)]
struct Session {
    goal: String,
    scope_paths: Vec<String>,
    forbidden: Vec<String>,
    base_sha: String,
    confirmed: bool,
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
}

struct Inner {
    sessions: HashMap<String, Session>,
    /// Keyed by SHA-256 hex of the token plaintext.
    tokens: HashMap<String, TokenRecord>,
    db: Connection,
    db_label: String,
    next_session: u64,
    next_token: u64,
}

#[derive(Clone)]
struct Gateway {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct SessionDeclareParams {
    /// What this work session is trying to achieve.
    goal: String,
    /// Paths this session is allowed to touch.
    scope_paths: Vec<String>,
    /// Paths or actions this session must not touch.
    forbidden: Vec<String>,
    /// Base commit SHA the session starts from (latest main HEAD).
    base_sha: String,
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
    /// Commit message (commit action): input to the M2 pre-checks.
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
    #[serde(default)]
    policy_refs: Vec<String>,
    /// Paths that actually exist in the repository (pre-check 4 input;
    /// a live repository scan is a later milestone).
    #[serde(default)]
    existing_paths: Vec<String>,
    /// How many times the same CI step has failed consecutively (pre-check 5).
    #[serde(default)]
    ci_consecutive_failures: Option<i64>,
    /// Name of the repeatedly failing CI step (pre-check 5).
    #[serde(default)]
    ci_failure_step: Option<String>,
    /// Explicit acknowledgement of the consecutive CI failure; must name
    /// the step and state it is recognized (pre-check 5).
    #[serde(default)]
    ci_failure_ack: Option<String>,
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
            used_at INTEGER);",
    )?;
    for term in DEFAULT_FORBIDDEN_TERMS {
        db.execute(
            "INSERT OR IGNORE INTO rules (kind, pattern, severity, enabled, created_at, updated_at)
             VALUES ('forbidden_term', ?1, 'block', 1, ?2, ?2)",
            params![term, now_unix()],
        )?;
    }
    Ok(db)
}

impl Gateway {
    fn open(db_path: &str) -> anyhow::Result<Self> {
        let db = open_db(db_path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                sessions: HashMap::new(),
                tokens: HashMap::new(),
                db,
                db_label: db_path.to_string(),
                next_session: 0,
                next_token: 0,
            })),
        })
    }

    fn status(&self) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        let confirmed = inner.sessions.values().filter(|s| s.confirmed).count();
        let tokens_used = inner.tokens.values().filter(|t| t.used).count();
        let audit_events: i64 = inner
            .db
            .query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))
            .unwrap_or(-1);
        let rules_enabled: i64 = inner
            .db
            .query_row("SELECT COUNT(*) FROM rules WHERE enabled = 1", [], |r| r.get(0))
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
            "milestone": "M2",
            "tools": ["gateway_status", "session_declare", "instruction_confirm",
                      "token_request", "token_consume"],
            "prechecks": ["forbidden_term", "deletion_or_move", "evidence_inheritance",
                          "policy_premise", "ci_consecutive_failure"],
            "approval_required_actions": APPROVAL_REQUIRED_ACTIONS,
            "approval_channel": "local CLI only (ai-gateway approve <approval_id>); no MCP approve tool",
            "rules_enabled": rules_enabled,
            "approvals_pending": approvals_pending,
            "sessions_declared": inner.sessions.len(),
            "sessions_confirmed": confirmed,
            "tokens_issued": inner.tokens.len(),
            "tokens_used": tokens_used,
            "tokens_active": inner.tokens.len() - tokens_used,
            "audit_db": inner.db_label,
            "audit_events": audit_events,
        })
    }

    fn declare(&self, p: SessionDeclareParams, now: i64) -> serde_json::Value {
        let mut inner = self.inner.lock().unwrap();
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
        inner.next_session += 1;
        let id = format!("sess-{}", inner.next_session);
        let forbidden: Vec<String> =
            p.forbidden.iter().filter_map(|s| normalize_path(s)).collect();
        let session = Session {
            goal: p.goal,
            scope_paths: scope,
            forbidden,
            base_sha: p.base_sha,
            confirmed: false,
        };
        if inner.db.execute(
            "INSERT INTO sessions (id, goal, scope_paths, forbidden, base_sha, state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'DECLARED', ?6)",
            params![
                id,
                session.goal,
                serde_json::json!(session.scope_paths).to_string(),
                serde_json::json!(session.forbidden).to_string(),
                session.base_sha,
                now
            ],
        ).is_err() {
            return Inner::audit_unavailable();
        }
        if inner.audit(
            now, Some(&id), "session_declare", None, "DECLARED", "", None,
            &serde_json::json!({"goal": session.goal, "scope_paths": session.scope_paths,
                                 "forbidden": session.forbidden, "base_sha": session.base_sha}),
        ).is_err() {
            let _ = inner.db.execute("DELETE FROM sessions WHERE id = ?1", params![id]);
            return Inner::audit_unavailable();
        }
        inner.sessions.insert(id.clone(), session);
        serde_json::json!({
            "verdict": "DECLARED",
            "session_id": id,
            "core_constraints": CORE_CONSTRAINTS,
            "next": "instruction_confirm으로 핵심 제약을 되풀이해 확인해야 토큰 발급 단계로 넘어간다",
        })
    }

    fn confirm(&self, p: InstructionConfirmParams, now: i64) -> serde_json::Value {
        let mut inner = self.inner.lock().unwrap();
        let Some(session) = inner.sessions.get(&p.session_id).cloned() else {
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
        if inner.audit(
            now, Some(&p.session_id), "instruction_confirm", None, "CONFIRMED", "", None,
            &serde_json::json!({"goal": session.goal}),
        ).is_err() {
            return Inner::audit_unavailable();
        }
        if let Some(s) = inner.sessions.get_mut(&p.session_id) {
            s.confirmed = true;
        }
        let _ = inner.db.execute(
            "UPDATE sessions SET state = 'CONFIRMED' WHERE id = ?1",
            params![p.session_id],
        );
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

    fn request_token(&self, p: TokenRequestParams, now: i64) -> serde_json::Value {
        let mut inner = self.inner.lock().unwrap();

        if !ACTIONS.contains(&p.action.as_str()) {
            return inner.reject_token_request(
                now, &p, "unknown_action",
                "action must be one of file_write, commit, issue_comment, issue_close, policy_change",
            );
        }
        let Some(session) = inner.sessions.get(&p.session_id).cloned() else {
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
            // 4. Policy premise: referenced paths must exist. Input is
            // the caller-supplied existing-path list; a live repository
            // scan is a later milestone.
            if !p.policy_refs.is_empty() {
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
                        serde_json::json!({"check": "policy_premise", "missing_refs": missing}),
                    );
                }
            }
            // 5. Consecutive CI failure must be explicitly acknowledged.
            if p.ci_consecutive_failures.unwrap_or(0) >= 2 {
                let step = p.ci_failure_step.clone().unwrap_or_default();
                let ack = p.ci_failure_ack.clone().unwrap_or_default();
                let ack_lower = ack.to_lowercase();
                let names_step = step.is_empty() || ack_lower.contains(&step.to_lowercase());
                let recognizes = ack.contains("인지")
                    || ack.contains("확인")
                    || ack_lower.contains("acknowledge")
                    || ack_lower.contains("aware");
                if !(names_step && recognizes) {
                    return inner.reject_token_request_detail(
                        now, &p, "ci_failure_unacknowledged",
                        "the same CI step has failed consecutively; acknowledge the \
                         failing step explicitly before a new commit token",
                        serde_json::json!({
                            "check": "ci_consecutive_failure",
                            "step": step,
                            "consecutive_failures": p.ci_consecutive_failures,
                        }),
                    );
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
        inner.next_token += 1;
        let token_id = format!("tok-{}", inner.next_token);
        let expires_at = now + ttl;
        let record = TokenRecord {
            id: token_id.clone(),
            session_id: p.session_id.clone(),
            action: p.action.clone(),
            paths: paths.clone(),
            base_sha: p.base_sha.clone(),
            expires_at,
            used: false,
        };
        if inner
            .db
            .execute(
                "INSERT INTO tokens (id, session_id, action, paths, base_sha, token_hash, expires_at, used_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8)",
                params![
                    token_id,
                    p.session_id,
                    p.action,
                    serde_json::json!(paths).to_string(),
                    p.base_sha,
                    token_hash,
                    expires_at,
                    now
                ],
            )
            .is_err()
        {
            return Inner::audit_unavailable();
        }
        if inner
            .audit(
                now, Some(&p.session_id), "token_request", Some(&p.action), "ISSUED", "",
                Some(&token_id),
                &serde_json::json!({"paths": paths, "base_sha": p.base_sha,
                                     "expires_at": expires_at, "reason": p.reason,
                                     "approval_id": approved_id}),
            )
            .is_err()
        {
            // Fail-closed: an unrecorded issuance does not happen, and
            // the approval is not burned.
            let _ = inner
                .db
                .execute("DELETE FROM tokens WHERE id = ?1", params![token_id]);
            return Inner::audit_unavailable();
        }
        if let Some(id) = &approved_id {
            let _ = inner.db.execute(
                "UPDATE approvals SET status = 'used', used_at = ?1 WHERE id = ?2",
                params![now, id],
            );
        }
        inner.tokens.insert(token_hash, record);
        serde_json::json!({
            "verdict": "ISSUED",
            "token_id": token_id,
            "token": token_plain,
            "action": p.action,
            "paths": paths,
            "base_sha": p.base_sha,
            "expires_at": expires_at,
            "next": "쓰기 시점에 token_consume으로 검증·소진한다. 토큰은 1회용이다",
        })
    }

    fn consume_token(&self, p: TokenConsumeParams, now: i64) -> serde_json::Value {
        let mut inner = self.inner.lock().unwrap();
        let token_hash = sha256_hex(p.token.as_bytes());
        let Some(record) = inner.tokens.get(&token_hash).cloned() else {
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
        // All checks passed under the lock. Record first (fail-closed:
        // an unrecorded consumption does not burn the token), then burn.
        if inner
            .audit(
                now, Some(&p.session_id), "token_consume", Some(&p.action), "CONSUMED", "",
                Some(&record.id),
                &serde_json::json!({"paths": p.paths, "base_sha": p.base_sha}),
            )
            .is_err()
        {
            return Inner::audit_unavailable();
        }
        if let Some(t) = inner.tokens.get_mut(&token_hash) {
            t.used = true;
        }
        let _ = inner.db.execute(
            "UPDATE tokens SET used_at = ?1 WHERE id = ?2",
            params![now, record.id],
        );
        serde_json::json!({
            "verdict": "CONSUMED",
            "token_id": record.id,
            "action": record.action,
            "paths": p.paths,
            "base_sha": record.base_sha,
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

    #[tool(description = "Request a single-use write token for one action (file_write, commit, issue_comment, issue_close, policy_change) bound to paths and base_sha. Requires a confirmed session. Commit requests run five pre-checks (forbidden terms, deletion/move, evidence inheritance, policy premise, consecutive CI failure). issue_close, policy_change, and deletion/move writes need a user approval_id from the local CLI.")]
    fn token_request(&self, Parameters(p): Parameters<TokenRequestParams>) -> String {
        self.request_token(p, now_unix()).to_string()
    }

    #[tool(description = "Verify and burn a token at write time. Reuse, expiry, out-of-scope paths, action/session mismatch, and base SHA changes are refused.")]
    fn token_consume(&self, Parameters(p): Parameters<TokenConsumeParams>) -> String {
        self.consume_token(p, now_unix()).to_string()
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

/// Approve one pending approval request. Returns a human summary.
fn cli_approve(db_path: &str, approval_id: &str, now: i64) -> anyhow::Result<String> {
    let mut db = open_db(db_path)?;
    let row: Option<(String, String, String, i64)> = db
        .query_row(
            "SELECT status, action, detail_json, expires_at FROM approvals WHERE id = ?1",
            params![approval_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some((status, action, detail_json, expires_at)) = row else {
        anyhow::bail!("unknown approval_id: {approval_id}");
    };
    if status != "pending" {
        anyhow::bail!("approval {approval_id} is not pending (status: {status})");
    }
    if now > expires_at {
        anyhow::bail!("approval {approval_id} has expired; ask the AI to request again");
    }
    let tx = db.transaction()?;
    tx.execute(
        "UPDATE approvals SET status = 'approved', approved_at = ?1, expires_at = ?2 WHERE id = ?3",
        params![now, now + APPROVED_TTL_SECONDS, approval_id],
    )?;
    cli_audit(
        &tx,
        "user_approve",
        "APPROVED",
        "",
        &serde_json::json!({"approval_id": approval_id, "action": action,
                             "detail": serde_json::from_str::<serde_json::Value>(&detail_json)
                                 .unwrap_or(serde_json::Value::Null)}),
    )?;
    tx.commit()?;
    Ok(format!(
        "approved {approval_id} ({action}); the AI may retry token_request with this \
         approval_id within {} seconds. Detail: {detail_json}",
        APPROVED_TTL_SECONDS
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

fn cli_rule_edit(db_path: &str, args: &[String], now: i64) -> anyhow::Result<String> {
    let mut db = open_db(db_path)?;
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
        Some("add") => {
            let pattern = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: rule-edit add <pattern>"))?;
            let tx = db.transaction()?;
            tx.execute(
                "INSERT INTO rules (kind, pattern, severity, enabled, created_at, updated_at)
                 VALUES ('forbidden_term', ?1, 'block', 1, ?2, ?2)
                 ON CONFLICT(kind, pattern) DO UPDATE SET enabled = 1, updated_at = ?2",
                params![pattern, now],
            )?;
            cli_audit(
                &tx,
                "rule_edit",
                "CHANGED",
                "",
                &serde_json::json!({"op": "add", "kind": "forbidden_term", "pattern": pattern}),
            )?;
            tx.commit()?;
            Ok(format!("forbidden_term enabled: {pattern:?}"))
        }
        Some(op @ ("disable" | "enable")) => {
            let id: i64 = args
                .get(1)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| anyhow::anyhow!("usage: rule-edit {op} <rule_id>"))?;
            let tx = db.transaction()?;
            let changed = tx.execute(
                "UPDATE rules SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
                params![if op == "enable" { 1 } else { 0 }, now, id],
            )?;
            if changed == 0 {
                anyhow::bail!("unknown rule id: {id}");
            }
            cli_audit(
                &tx,
                "rule_edit",
                "CHANGED",
                "",
                &serde_json::json!({"op": op, "rule_id": id}),
            )?;
            tx.commit()?;
            Ok(format!("rule {id} {op}d"))
        }
        Some(other) => anyhow::bail!(
            "unknown rule-edit command: {other} (list | add <pattern> | disable <id> | enable <id>)"
        ),
    }
}

const CLI_USAGE: &str = "usage:
  ai-gateway [--db <path>]                 run the stdio MCP server
  ai-gateway approve <approval_id> [--db <path>]
  ai-gateway approvals [--db <path>]       list pending/approved approvals
  ai-gateway rule-edit list|add <pattern>|disable <id>|enable <id> [--db <path>]
The database path defaults to $AI_GATEWAY_DB or ./ai-gateway.db.
approve and rule-edit are user-only: they are not MCP tools.";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("approve") => {
            let id = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: ai-gateway approve <approval_id>"))?;
            println!("{}", cli_approve(&cli_db_path(&args), id, now_unix())?);
            return Ok(());
        }
        Some("approvals") => {
            println!("{}", cli_approvals(&cli_db_path(&args))?);
            return Ok(());
        }
        Some("rule-edit") => {
            println!(
                "{}",
                cli_rule_edit(&cli_db_path(&args), &args[1..], now_unix())?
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
    eprintln!("ai-gateway M2 starting (stdio), audit db: {db_path}");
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
        Gateway::open(":memory:").unwrap()
    }

    fn declare(g: &Gateway) -> String {
        let v = g.declare(
            SessionDeclareParams {
                goal: "M1 test".into(),
                scope_paths: vec!["src".into(), "README.md".into()],
                forbidden: vec!["src/secret".into()],
                base_sha: SHA.into(),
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
        let g = Gateway::open(&db).unwrap();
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
        let msg = cli_approve(&db, &approval_id, NOW).unwrap();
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

    #[test]
    fn rules_change_only_via_cli_and_are_audited() {
        let db = temp_db();
        let g = Gateway::open(&db).unwrap();
        let id = confirmed(&g);
        // No MCP tool exposes approve/rule-edit.
        let tools = g.status()["tools"].to_string();
        assert!(!tools.contains("approve") && !tools.contains("rule"), "{tools}");
        // User adds a term via CLI; the running gateway picks it up.
        cli_rule_edit(&db, &["add".into(), "구명칭X".into()], NOW).unwrap();
        let mut p = commit_params(&id);
        p.commit_message = Some("fix: 구명칭X 정리".into());
        assert_eq!(g.request_token(p, NOW)["code"], "forbidden_term");
        // User disables it via CLI; the same commit now passes.
        let list = cli_rule_edit(&db, &["list".into()], NOW).unwrap();
        let rule_id = list
            .lines()
            .find(|l| l.contains("구명칭X"))
            .and_then(|l| l.split_whitespace().next())
            .unwrap()
            .to_string();
        cli_rule_edit(&db, &["disable".into(), rule_id], NOW).unwrap();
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
            },
            NOW,
        );
        assert_eq!(v["code"], "audit_log_unavailable", "{v}");
        assert_eq!(g.status()["sessions_declared"], 1);
    }

}
