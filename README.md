# ai-gateway (M0)

AI 오케스트레이션 게이트웨이의 최소 뼈대. 설계 원본은 `../ai-orchestration-design.md` 9절.

사용자-AI-GitHub 사이에 MCP 통로를 두고, 절차(세션 선언 → 지침 확인 → 행동별 토큰)를
통과하지 못하면 쓰기 행동 자체를 시도할 수 없게 만드는 것이 목표다.

## M0 범위 (2026-12-17 구현·검증)

- Rust + 공식 MCP SDK `rmcp` 3.x, stdio 전송
- 도구 3개: `gateway_status`, `session_declare`, `instruction_confirm`
- 세션 선언 시 핵심 제약 5개를 주입하고, 승인 규칙과 증거/SHA 규칙을 되풀이해야 CONFIRMED
- 쓰기 도구는 아직 없음. 상태는 메모리뿐 (SQLite 감사 로그는 M1)

검증: `cargo build` 성공(경고 0), stdio JSON-RPC 스모크에서
initialize → session_declare(DECLARED) → instruction_confirm(CONFIRMED) →
gateway_status(declared 1, confirmed 1) 확인. Muse/Muse 실클라이언트
연결은 아직 미검증(NOT_VERIFIED).

주의: 요청을 파이프로 한꺼번에 보내면 병렬 처리되어 confirm이 declare보다 먼저
도착할 수 있다. 실제 MCP 클라이언트처럼 응답을 기다리며 순차 호출해야 한다.

## 실행

```
cargo run
```

stdio MCP 서버라 단독 실행하면 클라이언트 입력을 기다린다. MCP 클라이언트 설정에
이 바이너리를 stdio 서버로 등록해 붙인다.

## 다음 (M1)

- 행동별 쓰기 토큰 발급/거부/만료/범위 검증
- SQLite 감사 로그 (발급·거부·실행 전부 기록)
- 지침 조각을 대상 저장소에서 읽어 해시로 묶고, 지침 변경 시 토큰 무효화
