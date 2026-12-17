//! AI orchestration gateway — M1: per-action write tokens + SQLite audit log.
//!
//! Design: ai-orchestration-design.md sections 7 and 9.
//! M0 gave session declaration + instruction confirmation. M1 adds:
//! - `token_request`: issue a single-use, short-lived token bound to a
//!   confirmed session, an action kind, allowed paths, and a base SHA.
//!   Actions that need user approval (issue_close, policy_change, and any
//!   request flagged as including deletion) are refused with
//!   `approval_required` — there is no approval channel yet, and the AI
//!   cannot approve itself by setting a flag.
//! - `token_consume`: verify and burn a token at write time. Reuse,
//!   expiry, out-of-scope paths, action/session mismatch, and a changed
//!   base SHA are all refused.
//! - SQLite audit log (path from `AI_GATEWAY_DB`, default `ai-gateway.db`):
//!   every declaration, confirmation, issuance, refusal, and consumption
//!   is recorded. Token plaintext is never stored; only its SHA-256 hash.
//!
//! Live sessions/tokens are in-memory: a gateway restart invalidates them
//! (fail-closed). The database is the durable audit record.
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

/// Actions that require user approval and therefore cannot be issued a
/// token in M1, which has no approval channel yet (design 7.3, 9.2).
const APPROVAL_REQUIRED_ACTIONS: &[&str] = &["issue_close", "policy_change"];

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

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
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
    /// Such writes need user approval and are refused in M1.
    #[serde(default)]
    includes_deletion: bool,
    /// Token lifetime in seconds (default 600, max 600).
    #[serde(default)]
    ttl_seconds: Option<i64>,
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

impl Inner {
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
    ) {
        // Audit failure must not silently pass a write, but it also must
        // not crash the gateway mid-request; surface it on stderr. The
        // in-memory verdict still stands. (M2: fail-closed on audit error.)
        if let Err(e) = self.db.execute(
            "INSERT INTO audit_log (created_at, session_id, event, action, verdict, reason, token_id, detail_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![now, session_id, event, action, verdict, reason, token_id, detail.to_string()],
        ) {
            eprintln!("ai-gateway: audit log write failed: {e}");
        }
    }

    fn reject_token_request(
        &self,
        now: i64,
        p: &TokenRequestParams,
        code: &str,
        reason: &str,
    ) -> serde_json::Value {
        self.audit(
            now,
            Some(&p.session_id),
            "token_request",
            Some(&p.action),
            "REJECTED",
            reason,
            None,
            &serde_json::json!({"code": code, "paths": p.paths, "base_sha": p.base_sha,
                                 "includes_deletion": p.includes_deletion, "reason": p.reason}),
        );
        serde_json::json!({"verdict": "REJECTED", "code": code, "reason": reason})
    }

    fn reject_token_consume(
        &self,
        now: i64,
        p: &TokenConsumeParams,
        code: &str,
        reason: &str,
        token_id: Option<&str>,
    ) -> serde_json::Value {
        self.audit(
            now,
            Some(&p.session_id),
            "token_consume",
            Some(&p.action),
            "REJECTED",
            reason,
            token_id,
            &serde_json::json!({"code": code, "paths": p.paths, "base_sha": p.base_sha}),
        );
        serde_json::json!({"verdict": "REJECTED", "code": code, "reason": reason})
    }
}

impl Gateway {
    fn open(db_path: &str) -> anyhow::Result<Self> {
        let db = if db_path == ":memory:" {
            Connection::open_in_memory()?
        } else {
            Connection::open(db_path)?
        };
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
                reason TEXT, token_id TEXT, detail_json TEXT);",
        )?;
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
        serde_json::json!({
            "gateway": "ai-gateway",
            "version": env!("CARGO_PKG_VERSION"),
            "milestone": "M1",
            "tools": ["gateway_status", "session_declare", "instruction_confirm",
                      "token_request", "token_consume"],
            "approval_required_actions": APPROVAL_REQUIRED_ACTIONS,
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
            inner.audit(
                now, None, "session_declare", None, "REJECTED",
                "goal, scope_paths, base_sha are all required", None,
                &serde_json::json!({"goal": p.goal}),
            );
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
        let _ = inner.db.execute(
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
        );
        inner.audit(
            now, Some(&id), "session_declare", None, "DECLARED", "", None,
            &serde_json::json!({"goal": session.goal, "scope_paths": session.scope_paths,
                                 "forbidden": session.forbidden, "base_sha": session.base_sha}),
        );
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
            inner.audit(
                now, Some(&p.session_id), "instruction_confirm", None, "REJECTED",
                "unknown session_id", None, &serde_json::json!({}),
            );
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
            inner.audit(
                now, Some(&p.session_id), "instruction_confirm", None, "REJECTED",
                "restated constraints must cover the approval rule and the evidence/SHA rule",
                None, &serde_json::json!({}),
            );
            return serde_json::json!({
                "verdict": "REJECTED",
                "reason": "restated constraints must cover the approval rule (승인) and the evidence/SHA rule",
                "core_constraints": CORE_CONSTRAINTS,
            });
        }
        if let Some(s) = inner.sessions.get_mut(&p.session_id) {
            s.confirmed = true;
        }
        let _ = inner.db.execute(
            "UPDATE sessions SET state = 'CONFIRMED' WHERE id = ?1",
            params![p.session_id],
        );
        inner.audit(
            now, Some(&p.session_id), "instruction_confirm", None, "CONFIRMED", "", None,
            &serde_json::json!({"goal": session.goal}),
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
        // Approval-required actions are refused outright in M1: there is
        // no approval channel, and no flag the AI can set to self-approve.
        if APPROVAL_REQUIRED_ACTIONS.contains(&p.action.as_str()) || p.includes_deletion {
            return inner.reject_token_request(
                now, &p, "approval_required",
                "this action needs user approval (issue_close, policy_change, or deletion); \
                 no approval channel exists yet, so no token is issued",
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
        let _ = inner.db.execute(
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
        );
        inner.audit(
            now, Some(&p.session_id), "token_request", Some(&p.action), "ISSUED", "",
            Some(&token_id),
            &serde_json::json!({"paths": paths, "base_sha": p.base_sha,
                                 "expires_at": expires_at, "reason": p.reason}),
        );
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
        // All checks passed under the lock: burn the token atomically.
        if let Some(t) = inner.tokens.get_mut(&token_hash) {
            t.used = true;
        }
        let _ = inner.db.execute(
            "UPDATE tokens SET used_at = ?1 WHERE id = ?2",
            params![now, record.id],
        );
        inner.audit(
            now, Some(&p.session_id), "token_consume", Some(&p.action), "CONSUMED", "",
            Some(&record.id),
            &serde_json::json!({"paths": p.paths, "base_sha": p.base_sha}),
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

    #[tool(description = "Request a single-use write token for one action (file_write, commit, issue_comment, issue_close, policy_change) bound to paths and base_sha. Requires a confirmed session. issue_close, policy_change, and deletion-including writes are refused as approval_required.")]
    fn token_request(&self, Parameters(p): Parameters<TokenRequestParams>) -> String {
        self.request_token(p, now_unix()).to_string()
    }

    #[tool(description = "Verify and burn a token at write time. Reuse, expiry, out-of-scope paths, action/session mismatch, and base SHA changes are refused.")]
    fn token_consume(&self, Parameters(p): Parameters<TokenConsumeParams>) -> String {
        self.consume_token(p, now_unix()).to_string()
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // stdio transport: stdout is the JSON-RPC channel, so log to stderr only.
    let db_path = std::env::var("AI_GATEWAY_DB").unwrap_or_else(|_| "ai-gateway.db".to_string());
    eprintln!("ai-gateway M1 starting (stdio), audit db: {db_path}");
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
}
