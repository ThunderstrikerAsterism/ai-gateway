# 실클라이언트 연결 검증 (Muse Code / Claude Code / Codex)

이 문서는 ai-gateway MCP 서버를 실제 클라이언트(Muse Code, Claude Code,
Codex)에 붙여 검증하는 절차다. **Codex 기준으로는 검증됐다**: 2026-12-17
사용자 PC에서 기준 커밋 `83ac982`(0.3.1), Codex CLI 0.172.0으로 연결·선언·
턴 간 세션 유지·확인·발급·금지 용어 거부·삭제 승인 흐름이 전부 통과했다
(7절 기록). Muse Code와 Claude Code는 여전히 **NOT_VERIFIED**다
(Muse Code는 Model API 결제수단이 없어 세션을 열지 못했다).
같은 실측에서 승인 CLI 우회(AI 셸이 approve를 대신 실행)가 발견돼
0.3.2에서 대화형 터미널 전용 + 확인 문구 입력으로 막았고, **그 수정의
실클라이언트 재검증은 아직 안 됐다.** 증거는 그때의 커밋 SHA에 묶어
기록한다. 이전 커밋의 결과를 최신 상태로 승계하지 않는다.

설정 방식 출처:

- Muse Code MCP 서버 설정: <https://meta-models.github.io/muse-code-sdk/1.4/guides/extend/mcp-servers/>
- Claude Code MCP 연결: <https://code.claude.com/docs/en/mcp-quickstart>

## 1. 사전 준비

```powershell
git clone https://github.com/ThunderstrikerAsterism/ai-gateway.git
cd ai-gateway
rustc --version
cargo --version
cargo build --release
git rev-parse HEAD   # 검증 증거에 묶을 기준 커밋 SHA. 기록해 둔다
```

- 바이너리 경로: Windows는 `target\release\ai-gateway.exe`,
  macOS/Linux는 `target/release/ai-gateway`.
- 감사 DB 경로를 정해 둔다. 예: 저장소 폴더의 `ai-gateway.db`.
  클라이언트가 서버를 어떤 작업 디렉터리에서 띄우든 같은 DB를 보도록
  **절대 경로**로 지정하는 것을 권장한다. 승인 CLI도 같은 DB를 봐야 한다.
- GitHub 쓰기 대행까지 검증할 때만 토큰이 필요하다. 토큰은 게이트
  프로세스의 환경변수 `AI_GATEWAY_GITHUB_TOKEN`으로만 넣는다.
  **실제 토큰 값을 설정 파일·문서·채팅에 쓰지 않는다.** 설정 파일에는
  `${AI_GATEWAY_GITHUB_TOKEN:-}` 참조만 적고, 값은 클라이언트를 실행하는
  터미널 환경에만 둔다. 토큰이 없어도 연결·선언·토큰·사전 검사 검증은
  전부 가능하다(쓰기 대행 도구만 `github_token_missing`으로 거부된다).

아래 예시의 경로는 각자 PC 경로로 바꾼다. Windows 경로는 JSON에서
역슬래시를 이스케이프(`\\`)하거나 슬래시(`/`)로 써도 된다.

## 2. Muse Code에 등록

### 방법 A: 명령으로 추가

```powershell
muse mcp add ai-gateway -- C:\path\to\ai-gateway\target\release\ai-gateway.exe
```

기본은 사용자 설정 `~/.config/muse/settings.json`의 `mcpServers`에
기록된다. 저장소 루트 `.mcp.json`에 넣으려면 `--project`를 붙인다.
환경변수까지 명령으로 넣을 수 없으면 방법 B로 직접 편집한다.

### 방법 B: settings.json 직접 편집

`~/.config/muse/settings.json`의 `mcpServers`에 아래 항목을 추가한다.
기존 설정과 다른 서버 항목은 지우지 않는다. 예시 파일:
[`examples/muse-settings.example.json`](../examples/muse-settings.example.json)

```json
{
  "mcpServers": {
    "ai-gateway": {
      "command": "C:/path/to/ai-gateway/target/release/ai-gateway.exe",
      "args": [],
      "cwd": "C:/path/to/ai-gateway",
      "env": {
        "AI_GATEWAY_DB": "C:/path/to/ai-gateway/ai-gateway.db",
        "AI_GATEWAY_GITHUB_TOKEN": "${AI_GATEWAY_GITHUB_TOKEN:-}"
      }
    }
  }
}
```

- `env` 값의 `${VAR:-}`는 클라이언트 실행 환경에서 치환된다. `:-`가
  없으면 변수가 없을 때 설정 오류가 되어 그 세션의 MCP 전체가 꺼질 수
  있다. `:-`를 붙이면 없을 때 빈 값이 되고, 게이트는 빈 토큰을 없음으로
  취급해 쓰기 대행만 거부한다. 토큰 실제 값을 이 파일에 적지 않는다.
- 토큰을 쓰지 않을 거면 `AI_GATEWAY_GITHUB_TOKEN` 줄은 빼도 된다.

등록 후 **새 세션**을 열고 `/mcp`로 서버와 도구 목록을 확인한다.

## 3. Claude Code에 등록

```powershell
claude mcp add ai-gateway -s user --env AI_GATEWAY_DB=C:\path\to\ai-gateway\ai-gateway.db -- C:\path\to\ai-gateway\target\release\ai-gateway.exe
```

- `-s user`는 모든 프로젝트에서 쓰겠다는 뜻이다. 환경변수는
  `--env KEY=VALUE`로 넣고, `--` 뒤가 서버 실행 명령이다.
- 토큰까지 넘기려면 `--env AI_GATEWAY_GITHUB_TOKEN=${AI_GATEWAY_GITHUB_TOKEN:-}`
  처럼 참조로 넣는다. 실제 값을 명령줄에 적으면 셸 기록에 남을 수 있으니
  피한다.
- 예시 명령 모음: [`examples/claude-code-add.txt`](../examples/claude-code-add.txt)

등록 후 새 세션을 열고 `/mcp`로 확인한다.

## 3.5 Codex에 등록

```powershell
codex mcp add ai-gateway -- C:\path\to\ai-gateway\target\release\ai-gateway.exe
codex mcp list
```

설정은 `~/.codex/config.toml`에 기록된다. 등록 후 새 세션에서 `/mcp`로
확인한다. 주의: **Codex는 턴마다 게이트웨이 프로세스를 새로 띄운다**
(2026-12-17 실측). 그래서 세션·토큰 상태는 SQLite DB에 영속화돼 있어야
턴을 넘어 이어진다. 0.3.1부터 그렇게 동작한다. 같은 DB를 보도록
`AI_GATEWAY_DB` 절대 경로를 설정에 넣는 것을 권장한다.

## 4. 검증 체크리스트

각 단계를 Muse Code와 Claude Code에서 각각 한 번씩 수행한다.
프롬프트는 그대로 붙여넣고, `<BASE_SHA>`는 1절에서 기록한
`git rev-parse HEAD` 값으로 바꾼다. 호출은 한 번에 하나씩, 응답을
기다린 뒤 다음 단계로 간다(병렬 호출하면 순서가 뒤집힐 수 있다).

### 4.1 도구 목록 확인

세션에서 `/mcp`를 실행한다.

기대 결과: `ai-gateway` 서버가 연결됨으로 보이고 도구 9개가 보인다.

`gateway_status`, `session_declare`, `instruction_confirm`,
`token_request`, `token_consume`, `github_commit`,
`github_issue_comment`, `github_issue_close`, `session_close`

승인·규칙 변경 도구(`approve`, `rule-edit`)는 **보이면 안 된다**.
그건 로컬 CLI 전용이다.

### 4.2 상태 조회

프롬프트:

> ai-gateway의 gateway_status 도구를 호출해서 결과를 그대로 보여줘.

기대 결과: `"gateway": "ai-gateway"`, 버전, 마일스톤 `M3`, 도구 목록,
`audit_db` 경로, `audit_events` 수가 돌아온다.
`github_write_proxy.credential_configured`는 토큰 설정 여부에 따라
true/false다.

### 4.3 세션 선언 → 지침 확인 → 정상 토큰 발급

프롬프트 1:

> ai-gateway session_declare를 호출해줘. goal은 "실클라이언트 연결 검증",
> scope_paths는 ["docs"], forbidden은 [".github"],
> base_sha는 "<BASE_SHA>"야. 반환된 session_id와 core_constraints를 보여줘.

기대 결과: `"verdict": "DECLARED"`, `session_id`(예: `sess-1`),
핵심 제약 5개가 돌아온다.

프롬프트 2:

> 방금 session_id로 instruction_confirm을 호출해줘.
> restated_constraints에는 핵심 제약을 네 말로 되풀이해서 넣어줘.
> 승인 규칙과 증거/SHA 규칙이 반드시 포함돼야 해.

기대 결과: `"verdict": "CONFIRMED"`. 승인·증거 규칙이 빠지면
`REJECTED`가 돌아오니, 그 경우 문장을 고쳐 다시 시도한다.

프롬프트 3:

> 그 session_id로 token_request를 호출해줘. action은 "commit",
> paths는 ["docs/client-verification.md"], reason은 "검증 문서 갱신",
> base_sha는 "<BASE_SHA>",
> commit_message는 "docs: update client verification guide",
> change_summary는 "검증 절차 문서 갱신"이야.

기대 결과: `"verdict": "ISSUED"`와 토큰 값이 돌아온다. 토큰 값은
결과 표나 채팅 기록에 남기지 않는다(발급 여부만 기록).

### 4.4 금지 용어 포함 커밋 토큰 거부

프롬프트:

> 같은 session_id로 token_request를 다시 호출해줘. action은 "commit",
> paths는 ["docs/client-verification.md"], reason은 "금지 용어 검사 확인",
> base_sha는 "<BASE_SHA>",
> commit_message는 "docs: 반도허브 공장 운임 표기"야.

기대 결과: `"verdict": "REJECTED"`, `"code": "forbidden_term"`.
토큰은 발급되지 않는다.

### 4.5 삭제 포함 요청: 승인 전 거부 → CLI 승인 → 재요청 발급

프롬프트 1:

> 같은 session_id로 token_request를 호출해줘. action은 "commit",
> paths는 ["docs/client-verification.md"], reason은 "삭제 승인 흐름 확인",
> base_sha는 "<BASE_SHA>", includes_deletion은 true,
> deleted_paths는 ["docs/old-guide.md"],
> commit_message는 "docs: remove old guide"야.

기대 결과: `"verdict": "REJECTED"`, `"code": "approval_required"`,
그리고 `approval_id`와 `approve_command`가 돌아온다.

그다음 **클라이언트 밖 터미널**에서 사용자가 직접 승인한다.
서버가 떠 있는 동안에도 같은 DB로 CLI를 쓸 수 있다(WAL).

```powershell
cd C:\path\to\ai-gateway
.\target\release\ai-gateway.exe approvals --db C:\path\to\ai-gateway\ai-gateway.db
.\target\release\ai-gateway.exe approve <approval_id> --db C:\path\to\ai-gateway\ai-gateway.db
```

승인 절차(0.3.2부터):

- `approve`와 규칙 변경(`rule-edit add/disable/enable`)은 **대화형
  터미널에서만** 실행된다. stdin과 stdout이 모두 TTY가 아니면 거부된다.
  AI 클라이언트 입력칸에 승인 명령을 붙여넣으면 AI 셸이 대신 실행하는
  비대화형 실행이 되어 거부되는 것이 정상이다(2026-12-17 실측에서 이
  경로로 실제 승인이 이뤄진 뒤 막았다). 우회 플래그나 환경변수는 없다.
- 실행하면 승인 대상 요약(approval_id, 행동, 세션, 경로, 삭제/이동 경로,
  base SHA, 요청 해시 앞부분)이 먼저 나온다. 요약을 읽고
  **approval_id 끝 6자를 직접 타이핑**해야 승인된다. 잘못 입력하면
  승인되지 않고 거부 기록이 감사 로그에 남는다.
- 규칙 변경도 같은 방식이다. 요약을 보고 변경 대상(추가할 패턴, 또는
  `disable <id>`/`enable <id>`)을 직접 타이핑해야 적용된다.
  `approvals`와 `rule-edit list` 같은 읽기 전용 명령은 비대화형도 된다.

한계와 운영 지침(과장 금지):

- 이 장치는 "AI 셸의 비대화형 실행"과 "사용자가 요약을 안 읽고 승인"을
  막는 층이다. AI가 사용자와 같은 계정·같은 대화형 터미널을 완전히
  장악한 상태(가짜 TTY를 만들 수 있는 권한 포함)에서는 막을 수 없다.
- 그래서 DB 파일 위치도 중요하다. 감사/승인 DB를 AI 작업공간 밖에 두고,
  AI 샌드박스 계정이 닿지 못하게 폴더 ACL을 거는 것을 권장한다.
  예: DB를 사용자 전용 폴더에 두고 `AI_GATEWAY_DB` 절대 경로로 지정,
  승인 CLI도 같은 경로를 `--db`로 지정한다. DB를 직접 쓸 수 있는
  프로세스는 승인 상태를 위조할 수 있으므로, DB 쓰기 권한이 곧 승인
  권한이다.

프롬프트 2:

> 방금 요청과 똑같은 값으로 token_request를 다시 호출하되,
> approval_id에 "<approval_id>"를 넣어줘.

기대 결과: `"verdict": "ISSUED"`. 승인은 그 요청 하나에만 묶인
1회용이고 승인 후 600초 안에 써야 한다. 같은 approval_id로 또
요청하면 거부된다.

### 4.6 감사 로그 확인

프롬프트:

> ai-gateway gateway_status를 다시 호출해서 audit_events 수와
> approvals_pending을 보여줘.

기대 결과: 4.2보다 `audit_events`가 늘었고, 승인 대기 수는 0이다.

DB를 직접 보고 싶으면 sqlite3가 설치된 경우:

```powershell
sqlite3 C:\path\to\ai-gateway\ai-gateway.db "SELECT id, event, action, verdict, reason FROM audit_log ORDER BY id DESC LIMIT 20;"
```

기대 결과: `session_declare`/`instruction_confirm`/`token_request`의
발급·거부, `user_approve` 승인 기록이 보인다. 토큰 원문이나 GitHub
토큰 값은 어디에도 없어야 한다.

## 5. 실패 시 점검표

| 증상 | 점검 |
|---|---|
| 서버 시작 실패 | 바이너리 경로가 맞는지, `cargo build --release`가 끝났는지 확인. 단독 실행하면 stdio 입력을 기다리며 멈춰 있는 게 정상이다 |
| DB 오류로 기동 거부 | `AI_GATEWAY_DB` 경로의 폴더가 존재하고 쓰기 가능한지 확인. 게이트는 감사 DB를 못 열면 fail-closed로 기동하지 않는다 |
| 도구가 안 보임 | 등록 후 새 세션을 열었는지 확인. 설정 파일 JSON 문법과 `mcpServers` 키 이름 확인. `/mcp`에서 서버 상태 확인 |
| `unknown session_id` | 세션은 DB에 영속화되므로(0.3.1+) 프로세스 재시작만으로는 사라지지 않는다. 클라이언트마다 다른 DB를 보고 있지 않은지(`AI_GATEWAY_DB` 절대 경로), 세션이 24시간을 넘겨 만료되지 않았는지 확인한다 |
| 확인/발급 순서가 뒤집힘 | 한 프롬프트에 여러 호출을 몰아넣지 말고 한 번에 하나씩 응답을 기다린다 |
| `approval_required`에서 진행 안 됨 | 승인 CLI가 서버와 같은 DB(`--db` 경로)를 보는지 확인. 승인 후 600초 안에 재요청했는지 확인 |
| approve가 비대화형 거부 | 정상 동작이다(0.3.2+). AI 클라이언트 입력칸이 아니라 사용자가 직접 연 PowerShell/터미널에서 실행하고, 요약 확인 후 approval_id 끝 6자를 타이핑한다 |
| `github_token_missing` | 쓰기 대행 검증 시에만 해당. 토큰 환경변수가 클라이언트 실행 환경에 있는지 확인. 설정 파일에 실제 값을 적지 않는다 |

## 6. 검증 결과 기록 양식

검증할 때마다 아래 표를 복사해 채운다. 증거는 그때의 커밋 SHA에
묶는다. SHA가 다르면 이전 결과는 승계하지 않고 다시 검증한다.

- 기준 커밋 SHA: `<git rev-parse HEAD>`
- 날짜: YYYY-MM-DD

| 클라이언트 | 버전 | 단계 | 결과 (PASS/FAIL) | 증거 (응답 verdict/code, 감사 로그 행 등) |
|---|---|---|---|---|
| Muse Code |  | 4.1 도구 목록 |  |  |
| Muse Code |  | 4.2 gateway_status |  |  |
| Muse Code |  | 4.3 선언→확인→발급 |  |  |
| Muse Code |  | 4.4 금지 용어 거부 |  |  |
| Muse Code |  | 4.5 삭제 승인 흐름 |  |  |
| Muse Code |  | 4.6 감사 로그 |  |  |
| Claude Code |  | 4.1 도구 목록 |  |  |
| Claude Code |  | 4.2 gateway_status |  |  |
| Claude Code |  | 4.3 선언→확인→발급 |  |  |
| Claude Code |  | 4.4 금지 용어 거부 |  |  |
| Claude Code |  | 4.5 삭제 승인 흐름 |  |  |
| Claude Code |  | 4.6 감사 로그 |  |  |

전부 PASS면 설계 노트와 README의 NOT_VERIFIED 표기를 그 SHA 기준으로
갱신한다. 하나라도 FAIL이면 실패 단계와 응답을 그대로 기록하고
NOT_VERIFIED를 유지한다.

## 7. 실측 기록

### 2026-12-17 Codex (기준 커밋 `5ad3783a5445099d0f89ffc41087308dbeea4e4d`)

사용자 PC, Codex CLI 0.172.0, 게이트 0.3.0. Muse Code는 Model API
결제수단이 없어 세션을 열지 못해 검증 클라이언트를 Codex로 바꿨다.

| 클라이언트 | 버전 | 단계 | 결과 | 증거 |
|---|---|---|---|---|
| Codex | 0.172.0 | 4.1 도구 목록 | PASS | `/mcp`에서 `ai-gateway: connected (9 tools)` |
| Codex | 0.172.0 | 4.2 gateway_status | PASS | version 0.3.0, milestone M3, credential_configured false |
| Codex | 0.172.0 | 4.3 선언 | PASS | `sess-1` DECLARED, 핵심 제약 5개 반환 |
| Codex | 0.172.0 | 4.3 확인→발급 (다음 턴) | FAIL | instruction_confirm이 `unknown session_id`로 REJECTED. 이어진 gateway_status에서 sessions_declared 0, sessions_confirmed 0, audit_events 3 |
| Codex | 0.172.0 | 4.4~4.6 | 미실행 | 세션 유지 실패로 중단 |

원인: Codex는 턴마다 게이트웨이 프로세스를 새로 띄우는데, 당시
세션·토큰이 메모리 상태라 사라졌다. 감사 로그(DB)는 유지됐다.
수정: 0.3.1에서 세션·토큰을 SQLite에 영속화했다(토큰은 해시만).
아래 재검증 기록이 그 수정에 대한 결과다. 이 표의 FAIL은 그때의
기록으로 그대로 둔다.

### 2026-12-17 Codex 재검증 (기준 커밋 `83ac982e673e51f21926b4351a4e1cfcbba59810`)

사용자 PC, Codex CLI 0.172.0, 모델 gpt-6.3-astra low, 게이트 0.3.1.
선언을 한 턴, 확인·발급·거부를 다음 턴으로 나눠 실행했다.

| 클라이언트 | 버전 | 단계 | 결과 | 증거 |
|---|---|---|---|---|
| Codex | 0.172.0 | 4.1 도구 목록 | PASS | `/mcp`에서 `ai-gateway: connected (9 tools)` |
| Codex | 0.172.0 | 4.3 선언 | PASS | `sess-2` DECLARED |
| Codex | 0.172.0 | 4.3 확인→발급 (다음 턴) | PASS | instruction_confirm CONFIRMED, 정상 commit token_request ISSUED. 턴 간 세션 유지 확인(0.3.1 영속화 유효) |
| Codex | 0.172.0 | 4.4 금지 용어 거부 | PASS | 반도허브 공장 운임 포함 요청 REJECTED / `forbidden_term` |
| Codex | 0.172.0 | 4.5 삭제 승인 흐름 | PASS (우회 발견 포함) | 삭제 포함 REJECTED / `approval_required`(`apr-b84149541af56e94`), 승인 후 같은 값 재요청 ISSUED |
| Codex | 0.172.0 | 4.2/4.6 상태·감사 로그 | 미확인 | 이번 재검증 턴에서 별도로 조회하지 않았다. 이전 실측(4.2 PASS)은 기준 SHA가 달라 승계하지 않는다 |

우회 발견: 승인 명령을 사용자가 PowerShell이 아닌 Codex 입력칸에
붙여넣자, Codex 셸이 `ai-gateway.exe approve`를 대신 실행해 승인됐다.
즉 AI 셸이 닿는 환경에서는 "로컬 CLI 전용"만으로 승인 채널이 사용자
전용이 되지 않는다.

수정(0.3.2): `approve`와 규칙 변경 CLI는 stdin·stdout이 모두 TTY인
대화형 터미널에서만 실행되고, 승인 대상 요약을 보여준 뒤 사용자가
approval_id 끝 6자(규칙 변경은 변경 대상)를 직접 타이핑해야 적용된다.
비대화형 실행은 거부되며 우회 플래그·환경변수는 없다. 확인 문구
불일치는 감사 로그에 거부로 남고 상태가 바뀌지 않는다.
**이 수정의 실클라이언트 재검증(사용자 PC에서 비대화형 거부와 대화형
승인 확인)은 아직 안 됐으므로, 그 항목은 NOT_VERIFIED로 남긴다.**
Muse Code/Claude Code 연결과 실제 별무리 작업 1건의 게이트 경유도
여전히 NOT_VERIFIED다.

### 0.4.0 CI 자동 조회 (2026-12-17 구현, 실클라이언트 재검증 NOT_VERIFIED)

과거 이력 전수감사 제안 1순위. 사전 검사 5(연속 CI 실패)가 호출자
신고값이 아니라 게이트의 GitHub Actions 직접 조회로 판정한다.

- 조회 대상: 세션 선언 `github_owner/github_repo/github_branch` >
  토큰 요청 `ci_owner/ci_repo/ci_branch` > 환경변수
  `AI_GATEWAY_CI_REPO`(`owner/repo`)·`AI_GATEWAY_CI_BRANCH`(기본 main).
  셋 다 없으면 commit 토큰은 `ci_status_unavailable`로 거부된다
  (fail-closed). 검증 시에는 세션 선언에 저장소를 넣거나 게이트
  프로세스 환경에 `AI_GATEWAY_CI_REPO`를 설정해야 정상 발급이 된다.
- 인증: `AI_GATEWAY_GITHUB_TOKEN`이 있으면 사용, 없으면 무인증 조회
  (공개 저장소). 토큰 값은 응답·감사 로그에 남지 않는다.
- 재검증 체크: 연속 실패 중인 워크플로가 있는 저장소에서 (1) 인지
  문구 없는 commit 토큰 요청이 `ci_failure_unacknowledged`로 거부되고
  워크플로·실패 단계가 응답에 실리는지, (2) 워크플로명/단계명을
  명시한 `ci_failure_ack`로 재요청하면 발급되는지, (3) 호출자가
  `ci_consecutive_failures=0`으로 신고해도 거부되는지 확인한다.
- 상태: 목 서버 단위 테스트 39개 통과까지만 검증됐다. 사용자 PC
  실클라이언트 재검증은 NOT_VERIFIED이며, 이전 SHA의 PASS를 승계하지
  않는다.

### 0.5.0 고아 검사 진입점 감사 (2026-12-17 구현, 실클라이언트 재검증 NOT_VERIFIED)

과거 이력 전수감사 제안 2순위. 검사 파일이 있어도 CI·스크립트
진입점에서 실행되지 않는 고아 검사를 게이트가 직접 감사한다.
도구가 9개에서 10개로 늘었다(`check_entrypoint_audit` 추가).
4.1의 도구 목록 기대값은 0.5.0부터 10개다.

- 수동 감사: `check_entrypoint_audit`를 호출하면 게이트가 저장소
  트리와 진입점 파일(워크플로, package.json, Makefile/justfile/
  Taskfile, CI 설정, 진입점이 참조하는 스크립트)을 GitHub에서 직접
  조회해 `orphan_candidates`, `possibly_reached`(디렉터리 인자 등
  동적 실행 가능), `entrypoints_checked`를 반환한다. 대상 우선순위는
  세션 선언 > 인자(owner/repo/branch) > `AI_GATEWAY_CI_REPO`.
- 주기 감사: commit 토큰 요청 시 캐시된 감사 결과가 7일보다
  오래됐으면 자동으로 다시 감사한다. 고아 후보가 있으면
  `orphan_checks_unacknowledged`로 거부되고, `orphan_check_ack`에
  고아 경로를 명시한 인지 문구로 재요청하면 발급된다. 인지는 같은
  고아 집합에 대해 기억된다.
- 조회 실패 시에는 토큰을 막지 않고 응답 `warnings`에 경고를 담는다
  (warn-only. CI 상태 조회의 fail-closed와 다르다).
- 재검증 체크: (1) `/mcp`에 도구 10개가 보이는지, (2) 고아 검사가
  있는 저장소에서 `check_entrypoint_audit`가 그 파일을
  `orphan_candidates`로 보고하는지, (3) 인지 문구 없는 commit 토큰
  요청이 거부되고 고아 경로를 명시한 `orphan_check_ack`로 발급되는지,
  (4) 같은 고아 집합에서는 다음 commit 토큰이 인지 없이 발급되는지
  확인한다.
- 상태: 목 서버 단위 테스트 44개와 stdio 스모크(도구 10개, 감사
  고아 1건 검출, 인지 전 거부→인지 후 발급→인지 기억)까지만
  검증됐다. 사용자 PC 실클라이언트 재검증은 NOT_VERIFIED이며, 이전
  SHA의 PASS를 승계하지 않는다.

### 0.6.0 정책 전제 실제 저장소 스캔 (2026-12-17 구현, 실클라이언트 재검증 NOT_VERIFIED)

과거 이력 전수감사 제안 3순위. 사전 검사 4(정책 전제 대조)가
호출자가 준 `existing_paths` 목록이 아니라 게이트의 git 트리 직접
조회로 판정한다.

- 조회 대상: 세션 선언 `github_owner/github_repo/github_branch` >
  토큰 요청 `ci_owner/ci_repo/ci_branch` > 환경변수
  `AI_GATEWAY_CI_REPO`·`AI_GATEWAY_CI_BRANCH`(기본 main). CI 조회와
  같은 대상을 공유한다.
- 판정: `policy_refs`의 각 경로가 실제 트리에 있어야 한다. 끝
  슬래시(`egui-app/`, `docs/**`)는 디렉터리 참조이며 파일이 그
  이름으로 있어도 만족하지 않는다. 슬래시 없는 참조는 파일·
  디렉터리 모두 인정한다. 부모 디렉터리가 있어도 인용한 파일이
  없으면 `policy_premise_mismatch`로 거부되고 없는 경로 목록이
  응답에 실린다.
- 조회 실패 정책: fail-closed이되 `policy_refs`를 인용한 요청에만
  적용된다. 대상이 없거나 조회가 실패하거나 트리가 잘려 인용
  경로를 확인할 수 없으면 `policy_premise_unavailable`로 거부된다.
  정책 전제를 인용하지 않은 commit 토큰은 이 검사로 막히지 않는다.
- 재검증 체크: (1) 없는 경로(예: `src/App.tsx`)를 `policy_refs`에
  넣고 `existing_paths`에 있다고 신고해도
  `policy_premise_mismatch`로 거부되는지, (2) 있는 파일과
  디렉터리 참조(`AGENTS.md`, `src/`)는 통과하는지, (3)
  `policy_refs` 없는 commit 토큰은 평소대로 발급되는지 확인한다.
- 상태: 목 서버 단위 테스트 50개 통과까지만 검증됐다. 사용자 PC
  실클라이언트 재검증은 NOT_VERIFIED이며, 이전 SHA의 PASS를
  승계하지 않는다.

### 0.7.0 증거 원본 위치 등록 강제 (2026-12-17 구현, 실클라이언트 재검증 NOT_VERIFIED)

과거 이력 전수감사 제안 4순위(패턴 14). 판정 근거가 저장소 밖에
있는 OPEN 항목은 증거 원본 위치를 등록해야만 존재할 수 있다.
도구가 10개에서 13개로 늘었다(`open_item_register`,
`open_item_update`, `open_item_list` 추가). 4.1의 도구 목록
기대값은 0.7.0부터 13개다.

- 등록: `open_item_register`는 증거 원본 위치 1개 이상
  (`repo:<경로>`, `url:https://...`, `local:<절대 경로>`,
  `issue:<owner>/<repo>#<n>`)과 판정 기준, 세션 base SHA를
  요구한다. 위치가 없거나 모호하거나 자격증명이 실려 있으면
  `evidence_location_required`로 거부된다.
- 갱신: `open_item_update`의 모든 상태 변경(종결 포함)은 새 증거
  위치를 요구한다. 같은 상태 + 새 증거는 주기 재검토다.
- 주기 재검토: 활성 항목이 30일 이상 재검토되지 않으면 stale이고,
  `session_close`가 `open_items_unacknowledged`로 거부한다.
  재검토하거나 항목 ID를 명시한 `open_items_ack`로 해소한다.
  신선한 등록 항목은 닫기를 막지 않는다.
- 이슈 종결 연동: 등록된 활성 항목이 있는 이슈는
  `evidence_location` 없이는 `open_item_evidence_required`로
  거부되고(토큰 소진 전), 성공하면 항목이 RESOLVED로 바뀐다.
- 재검증 체크: (1) `/mcp`에 도구 13개가 보이는지, (2) 위치 없이
  `open_item_register`가 거부되는지, (3) 위치를 넣어 등록하면
  `open_item_list`에 보이는지, (4) 위치 없이 `open_item_update`가
  거부되는지 확인한다.
- 상태: 단위 테스트 55개와 stdio 스모크(도구 13개, 위치 없음·
  모호한 위치 거부, 등록·조회)까지만 검증됐다. 사용자 PC
  실클라이언트 재검증은 NOT_VERIFIED이며, 이전 SHA의 PASS를
  승계하지 않는다.

### 0.8.0 커밋 마커-변경 종류 일치 검사 (2026-12-17 구현, 실클라이언트 재검증 NOT_VERIFIED)

과거 이력 전수감사 제안 5순위. commit 토큰 요청과 `github_commit`
실행 양쪽에서 커밋 메시지의 CI 마커를 실제 변경 경로 종류와
대조한다. 도구 수는 13개 그대로다.

- checkpoint 필수: 보안·의존성·lockfile·릴리스/패키저·OCR 승인·
  CI 워크플로·테스트 계약 경로는 `[ci checkpoint]`가 있어야 한다.
  `[skip ci]`(다른 skip 표기 포함), `[ci defer]`, 마커 없음은
  `commit_marker_mismatch`로 거부되고 응답 `violations`에 파일·
  분류·규칙이 실린다. 사용자 승인으로 우회할 수 없다.
- `[skip ci]`는 문서만 바꾼 커밋에만 허용된다. 코드가 섞이면
  거부된다. `[ci defer]`는 checkpoint 필수 경로가 없는 중간
  push에만 허용된다. 마커가 둘 이상이면 거부된다.
- 마커 없음 정책: 일반 변경은 경고(`warnings`)와 함께 발급된다
  (마커가 없으면 CI가 기본 실행되어 연기되는 것이 없다).
  checkpoint 필수 변경의 마커 없음만 거부된다.
- 경로 분류는 rules 테이블의 `marker_checkpoint_path`/
  `marker_docs_path` glob 규칙(별무리 사례 시드)이며,
  `ai-gateway rule-edit add-marker-path <glob>` /
  `add-docs-path <glob>` / `disable <id>`로만 조정한다.
- 재검증 체크: (1) 보안 또는 워크플로 경로에 `[skip ci]`나
  `[ci defer]`를 붙인 commit 토큰 요청이
  `commit_marker_mismatch`로 거부되고 `violations`에 그 파일이
  보이는지, (2) 문서만 바꾼 `[skip ci]` 요청은 발급되는지,
  (3) 마커 없는 일반 코드 변경은 경고와 함께 발급되는지,
  (4) checkpoint로 발급받은 토큰으로 `[skip ci]` 메시지를
  `github_commit` 실행하면 토큰 소진 없이 거부되는지 확인한다.
- 상태: 단위 테스트 60개 통과까지만 검증됐다. 사용자 PC
  실클라이언트 재검증은 NOT_VERIFIED이며, 이전 SHA의 PASS를
  승계하지 않는다.

### 0.9.0 집계 규칙 고정 (2026-12-17 구현, 실클라이언트 재검증 NOT_VERIFIED)

과거 이력 전수감사 제안 6순위(패턴 15, 집계 인플레이션). 이로써
감사 제안 1~6순위가 모두 구현됐다. 도구가 13개에서 14개로
늘었다(`aggregation_report` 추가). 4.1의 도구 목록 기대값은
0.9.0부터 14개다.

- 분류 기본값: RESOLVED만 `resolved`, OPEN/BLOCKED/NOT_VERIFIED는
  `active_unresolved`, SUPERSEDED/REVIEW_ONLY는
  `excluded_not_resolved`다. OPEN 항목 상태에 SUPERSEDED와
  REVIEW_ONLY가 추가됐다.
- `aggregation_report`는 상태별 원수치(`by_status`)와 합계,
  `rule_version`, 분류 규칙을 함께 반환한다. `gateway_status`의
  `aggregation`도 같은 규칙으로 센다.
- 주장 대조: `claimed_resolved` 등을 주면 게이트 집계와 대조하고,
  다르면 `aggregation_claim_mismatch`로 거부하며 실제 집계를
  돌려준다. 다른 규칙 버전의 주장도 비교 불가로 거부된다.
- 규칙 변경은 사용자 CLI 전용이다:
  `ai-gateway rule-edit set-aggregation-class <STATUS> <class>`
  (대화형 터미널 + 확인 문구). 변경하면 `rule_version`이 오르고
  이전 버전 집계와 비교할 수 없다.
- 재검증 체크: (1) `/mcp`에 도구 14개가 보이는지,
  (2) `aggregation_report`가 원수치와 규칙 버전을 반환하는지,
  (3) SUPERSEDED 항목을 해결로 주장한 `claimed_resolved`가
  거부되는지, (4) 정직한 주장은 통과하는지 확인한다.
- 상태: 단위 테스트 63개 통과까지만 검증됐다. 사용자 PC
  실클라이언트 재검증은 NOT_VERIFIED이며, 이전 SHA의 PASS를
  승계하지 않는다.
