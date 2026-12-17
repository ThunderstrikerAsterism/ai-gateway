# ai-gateway (M2)

AI 오케스트레이션 게이트웨이. 설계 원본은 설계 노트 7절·9절
(`ai-orchestration-design.md`, 저장소 밖 로컬 목표 폴더에 있음).

사용자-AI-GitHub 사이에 MCP 통로를 두고, 절차(세션 선언 → 지침 확인 → 행동별 토큰)를
통과하지 못하면 쓰기 행동 자체를 시도할 수 없게 만드는 것이 목표다.

## 도구 (MCP, AI가 호출하는 표면)

- `gateway_status` — 버전·마일스톤·세션/토큰 수·규칙 수·승인 대기 수·감사 로그 행 수
- `session_declare(goal, scope_paths, forbidden, base_sha)` — 세션 선언, 핵심 제약 5개 주입
- `instruction_confirm(session_id, restated_constraints)` — 승인 규칙과 증거/SHA 규칙을
  되풀이해야 CONFIRMED. 확인된 세션만 토큰을 받을 수 있다
- `token_request(session_id, action, paths, reason, base_sha, ...)` — 행동별 1회용 토큰
  발급. action: `file_write` / `commit` / `issue_comment` / `issue_close` /
  `policy_change`. commit 요청은 아래 사전 검사 5종을 거친다
- `token_consume(session_id, token, action, paths, base_sha)` — 쓰기 시점 검증 후 소진

승인과 규칙 변경은 MCP 도구가 아니다. 아래 로컬 CLI로만 가능하다.

## 사전 검사 5종 (M2, commit 토큰 발급 전)

검사 입력은 `token_request`의 `commit_message` / `change_summary` / `paths` /
`deleted_paths` / `renamed_paths` / `policy_refs` / `existing_paths` /
`ci_consecutive_failures` / `ci_failure_step` / `ci_failure_ack`다.

1. **금지 용어** (`forbidden_term`) — 커밋 텍스트를 rules 테이블의 금지 용어와 대조.
   기본값은 별무리 사례(반도허브, BANDO-HUB, BANDO HUB, 공장 운임, 출고 운임).
   목록 변경은 `rule-edit` CLI로만 가능하고 감사 로그에 남는다
2. **삭제·이동 감지** (`approval_required`) — `includes_deletion` 또는
   `deleted_paths`/`renamed_paths`가 있으면 사용자 승인 없이는 거부
3. **증거 승계 문구** (`evidence_inheritance`) — 이전 커밋·다른 SHA의 PASS를
   현행으로 인용하는 문구 차단. 현 base SHA에 묶인 PASS는 통과
4. **정책 전제 대조** (`policy_premise_mismatch`) — `policy_refs`가
   `existing_paths`에 실제로 있는지 대조. 지금은 호출자가 준 목록 기준이며,
   실제 저장소 스캔 연동은 후속이다
5. **연속 CI 실패 확인** (`ci_failure_unacknowledged`) — 같은 단계 2회 이상
   연속 실패면, 단계명을 명시한 인지 확인 문구 없이는 거부

강한 검사(1·3·4·5)는 승인 게이트보다 먼저 실행된다. 사용자 승인이 금지 용어나
증거 승계를 덮어주지는 않는다.

## 사용자 승인 채널 (로컬 CLI)

승인 필요 행동(`issue_close`, `policy_change`, 삭제·이동 포함)은 거부되면서
`approval_id`를 반환한다. 사용자가 터미널에서 승인하면 AI가 그 id로 재요청해
토큰을 받는다. 승인은 요청 범위(세션·행동·경로·base SHA·삭제 여부·커밋 메시지)
해시에 묶이고, 1회용이며, 승인 후 600초 안에 써야 한다. 승인 기록은 감사 로그에 남는다.

```
ai-gateway approvals                 # 대기/승인된 요청 목록
ai-gateway approve <approval_id>     # 승인
ai-gateway rule-edit list            # 금지 용어 규칙 목록
ai-gateway rule-edit add <pattern>   # 금지 용어 추가
ai-gateway rule-edit disable <id>    # 규칙 비활성화
ai-gateway rule-edit enable <id>     # 규칙 활성화
```

DB 경로는 `--db <path>` 또는 환경변수 `AI_GATEWAY_DB`, 기본값은 작업 디렉터리의
`ai-gateway.db`. 서버가 떠 있는 동안에도 CLI를 쓸 수 있다(WAL).

## M1에서 이어지는 규칙

- 토큰은 확인된 세션에만 발급된다. 선언 없음/미확인 세션은 거부
- 토큰은 허용 경로(선언 범위 안, 금지 범위 밖), base SHA, 만료(기본·최대 600초)에
  묶인다. 범위 밖 경로, base SHA 불일치, 만료, 재사용, 행동/세션 불일치는 전부 거부
- 토큰 값은 32바이트 난수(hex 64자). 저장·기록되는 것은 SHA-256 해시뿐이다
- SQLite 감사 로그: 선언/확인/발급/거부/소진/승인/규칙 변경을 전부 기록한다.
  감사 DB를 열 수 없으면 기동하지 않고, 감사 기록에 실패하면 판정 자체를
  거부한다(fail-closed, 상태 변경 없음)
- 살아 있는 세션/토큰은 메모리 상태다. 게이트웨이가 재시작하면 무효가 된다.
  승인·규칙·감사 로그는 DB에 남는다
- 모든 상태 전이는 하나의 락 아래에서 일어나므로 병렬 MCP 요청이 검사를
  우회할 수 없다

검증: `cargo build` 경고 0, `cargo test` 17개 통과(M1 거부 케이스 + 별무리 사례
픽스처 5종 차단 + 정상 커밋 통과 + CLI 승인 흐름 + 규칙 변경 권한 분리 +
감사 실패 fail-closed), stdio JSON-RPC 스모크에서 정상 커밋 발급 → 금지 용어 거부 →
삭제 승인 전 거부 → CLI 승인 → 발급과 감사 로그 7행을 확인.
Muse/Muse 실클라이언트 연결은 아직 미검증(NOT_VERIFIED).

## 실행

```
cargo run
# 감사 DB 경로 지정: AI_GATEWAY_DB=/path/to/audit.db cargo run
```

stdio MCP 서버라 단독 실행하면 클라이언트 입력을 기다린다. MCP 클라이언트 설정에
이 바이너리를 stdio 서버로 등록해 붙인다.

## 다음 (M3)

- GitHub 쓰기 대행: 커밋 푸시·이슈 코멘트·종결을 게이트 경유로만 실행
- 정책 전제 대조의 실제 저장소 스캔 연동, 지침 조각 해시 묶기
- 실클라이언트(Muse/Muse) 연결 검증
