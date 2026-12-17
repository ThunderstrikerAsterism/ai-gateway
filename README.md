# ai-gateway (M1)

AI 오케스트레이션 게이트웨이. 설계 원본은 설계 노트 7절·9절
(`ai-orchestration-design.md`, 저장소 밖 로컬 목표 폴더에 있음).

사용자-AI-GitHub 사이에 MCP 통로를 두고, 절차(세션 선언 → 지침 확인 → 행동별 토큰)를
통과하지 못하면 쓰기 행동 자체를 시도할 수 없게 만드는 것이 목표다.

## 도구

- `gateway_status` — 버전·마일스톤·세션/토큰 수·감사 로그 행 수 (읽기 전용)
- `session_declare(goal, scope_paths, forbidden, base_sha)` — 세션 선언, 핵심 제약 5개 주입
- `instruction_confirm(session_id, restated_constraints)` — 승인 규칙과 증거/SHA 규칙을
  되풀이해야 CONFIRMED. 확인된 세션만 토큰을 받을 수 있다
- `token_request(session_id, action, paths, reason, base_sha, includes_deletion?, ttl_seconds?)`
  — 행동별 1회용 토큰 발급. action: `file_write` / `commit` / `issue_comment` /
  `issue_close` / `policy_change`
- `token_consume(session_id, token, action, paths, base_sha)` — 쓰기 시점 검증 후 소진

## M1 규칙 (2026-12-17 구현·검증)

- 토큰은 확인된 세션에만 발급된다. 선언 없음/미확인 세션은 거부
- `issue_close`, `policy_change`, 삭제·이동 포함(`includes_deletion`) 요청은
  `approval_required`로 거부된다. 승인 채널이 아직 없고, AI가 플래그로 스스로
  승인할 수 있는 경로는 없다
- 토큰은 허용 경로(선언 범위 안, 금지 범위 밖), base SHA, 만료(기본·최대 600초)에
  묶인다. 범위 밖 경로, base SHA 불일치, 만료, 재사용, 행동/세션 불일치는 전부 거부
- 토큰 값은 32바이트 난수(hex 64자). 저장·기록되는 것은 SHA-256 해시뿐이다
- SQLite 감사 로그: 선언/확인/발급/거부/소진을 전부 기록한다. 경로는 환경변수
  `AI_GATEWAY_DB`, 기본값은 작업 디렉터리의 `ai-gateway.db`. 감사 DB를 열 수 없으면
  게이트웨이는 기동하지 않는다(fail-closed)
- 살아 있는 세션/토큰은 메모리 상태다. 게이트웨이가 재시작하면 무효가 된다
  (fail-closed). DB는 감사 기록으로 남는다
- 모든 상태 전이는 하나의 락 아래에서 일어나므로 병렬 MCP 요청이 검사를
  우회할 수 없다. 그래도 실제 클라이언트처럼 응답을 기다리며 순차 호출하는
  것이 전제다

검증: `cargo build` 경고 0, `cargo test` 9개 통과(미확인 세션, 승인 필요 행동,
범위 밖/금지 경로, 만료, 재사용, base SHA 불일치, 행동/세션 불일치, 토큰 원문
미기록), stdio JSON-RPC 스모크에서 선언→(미확인 토큰 거부)→확인→
(승인 필요 거부)→발급→소진→재사용 거부와 감사 로그 7행을 확인.
Muse/Muse 실클라이언트 연결은 아직 미검증(NOT_VERIFIED).

## 실행

```
cargo run
# 감사 DB 경로 지정: AI_GATEWAY_DB=/path/to/audit.db cargo run
```

stdio MCP 서버라 단독 실행하면 클라이언트 입력을 기다린다. MCP 클라이언트 설정에
이 바이너리를 stdio 서버로 등록해 붙인다.

## 다음 (M2)

- 커밋 전 사전 검사 5종 (금지 용어, 삭제·이동 감지, 증거 승계 문구,
  정책 전제 대조, 연속 CI 실패 확인) + 별무리 사례 픽스처
- 사용자 승인 채널 (로컬 CLI `approve`) — 승인 필요 행동의 토큰 발급 경로
- 지침 조각을 대상 저장소에서 읽어 해시로 묶고, 지침 변경 시 토큰 무효화
- 실제 GitHub 쓰기 대행은 M3
