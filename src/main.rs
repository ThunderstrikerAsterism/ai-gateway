//! AI orchestration gateway — M0 skeleton.
//!
//! Design: ~/workspace/goals/ai/files/ai-orchestration-design.md (section 9)
//! M0 scope: MCP server over stdio, `gateway_status` + `session_declare`
//! (+ a minimal `instruction_confirm`). No write tools yet: without a
//! declared, confirmed session every later write action will be refused.
//! State is in-memory only; SQLite audit log arrives in M1.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rmcp::{handler::server::wrapper::Parameters, schemars, tool, tool_router, ServiceExt, transport::stdio};

/// Core constraints injected on every session declaration (design 7.2).
/// M1 replaces this constant with instruction fragments loaded from the
/// target repository, hashed so a changed instruction invalidates tokens.
const CORE_CONSTRAINTS: &[&str] = &[
    "선언한 범위(scope_paths) 밖의 경로는 쓰지 않는다",
    "구조·데이터·호환 경로 폐기, 정책 변경, 이슈 종결은 사용자 승인 없이는 하지 않는다",
    "증거는 SHA에 묶는다. 이전 커밋의 PASS를 최신 상태로 승계하지 않는다",
    "완료 선언에는 같은 SHA의 증거가 필요하다. 증거 없으면 NOT_VERIFIED로 남긴다",
    "기준 SHA가 바뀌면 세션을 다시 선언한다",
];

#[derive(Debug, Clone)]
struct Session {
    goal: String,
    scope_paths: Vec<String>,
    forbidden: Vec<String>,
    base_sha: String,
    confirmed: bool,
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

#[derive(Clone, Default)]
struct Gateway {
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    next_id: Arc<AtomicU64>,
}

#[tool_router(server_handler)]
impl Gateway {
    #[tool(description = "Gateway version, milestone, and live session count. Read-only, no token needed.")]
    fn gateway_status(&self) -> String {
        let sessions = self.sessions.lock().unwrap();
        let confirmed = sessions.values().filter(|s| s.confirmed).count();
        serde_json::json!({
            "gateway": "ai-gateway",
            "version": env!("CARGO_PKG_VERSION"),
            "milestone": "M0",
            "write_tools": "none yet (M1 adds token issuance; undeclared writes stay impossible)",
            "sessions_declared": sessions.len(),
            "sessions_confirmed": confirmed,
        })
        .to_string()
    }

    #[tool(description = "Declare a work session before any write action. Returns a session_id and the core constraints that must be confirmed via instruction_confirm.")]
    fn session_declare(&self, Parameters(p): Parameters<SessionDeclareParams>) -> String {
        if p.goal.trim().is_empty() || p.scope_paths.is_empty() || p.base_sha.trim().is_empty() {
            return serde_json::json!({
                "verdict": "REJECTED",
                "reason": "goal, scope_paths, base_sha are all required; an undeclared session is read-only",
            })
            .to_string();
        }
        let id = format!("sess-{}", self.next_id.fetch_add(1, Ordering::SeqCst) + 1);
        self.sessions.lock().unwrap().insert(
            id.clone(),
            Session {
                goal: p.goal,
                scope_paths: p.scope_paths,
                forbidden: p.forbidden,
                base_sha: p.base_sha,
                confirmed: false,
            },
        );
        serde_json::json!({
            "verdict": "DECLARED",
            "session_id": id,
            "core_constraints": CORE_CONSTRAINTS,
            "next": "instruction_confirm으로 핵심 제약을 되풀이해 확인해야 토큰 발급 단계로 넘어간다",
        })
        .to_string()
    }

    #[tool(description = "Confirm the injected core constraints by restating them. M0 checks that the approval and evidence rules are present; M1 compares against the hashed instruction fragments.")]
    fn instruction_confirm(&self, Parameters(p): Parameters<InstructionConfirmParams>) -> String {
        let mut sessions = self.sessions.lock().unwrap();
        let Some(session) = sessions.get_mut(&p.session_id) else {
            return serde_json::json!({
                "verdict": "REJECTED",
                "reason": "unknown session_id; declare a session first",
            })
            .to_string();
        };
        // Minimal M0 gate: the two rules whose violation caused the most
        // 별무리 incidents (unapproved removal, evidence inheritance)
        // must be restated. Full fragment comparison lands in M1.
        let restated = &p.restated_constraints;
        let mentions_approval = restated.contains("승인");
        let mentions_evidence = restated.contains("증거") || restated.contains("SHA");
        if !(mentions_approval && mentions_evidence) {
            return serde_json::json!({
                "verdict": "REJECTED",
                "reason": "restated constraints must cover the approval rule (승인) and the evidence/SHA rule",
                "core_constraints": CORE_CONSTRAINTS,
            })
            .to_string();
        }
        session.confirmed = true;
        serde_json::json!({
            "verdict": "CONFIRMED",
            "session_id": p.session_id,
            "goal": session.goal,
            "scope_paths": session.scope_paths,
            "forbidden": session.forbidden,
            "base_sha": session.base_sha,
            "next": "M1에서 이 세션에 행동별 쓰기 토큰이 발급된다",
        })
        .to_string()
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // stdio transport: stdout is the JSON-RPC channel, so log to stderr only.
    eprintln!("ai-gateway M0 starting (stdio)");
    let service = Gateway::default().serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}
