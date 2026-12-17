# ai-gateway (M3, 0.9.0)

AI 오케스트레이션 게이트웨이. 설계 원본은 설계 노트 7절·9절
(`ai-orchestration-design.md`, 저장소 밖 로컬 목표 폴더에 있음).

사용자-AI-GitHub 사이에 MCP 통로를 두고, 절차(세션 선언 → 지침 확인 → 행동별 토큰)를
통과하지 못하면 쓰기 행동 자체를 시도할 수 없게 만드는 것이 목표다.

## 도구 (MCP, AI가 호출하는 표면)

- `gateway_status` — 버전·마일스톤·세션/토큰 수·규칙 수·승인 대기 수·감사 로그 행 수
- `session_declare(goal, scope_paths, forbidden, base_sha, github_owner?, github_repo?, github_branch?)`
  — 세션 선언, 핵심 제약 5개 주입. github_*를 주면 CI 조회 대상이 세션에
  묶여 토큰 요청에서 다른 저장소로 바꿀 수 없다
- `instruction_confirm(session_id, restated_constraints)` — 승인 규칙과 증거/SHA 규칙을
  되풀이해야 CONFIRMED. 확인된 세션만 토큰을 받을 수 있다
- `token_request(session_id, action, paths, reason, base_sha, ...)` — 행동별 1회용 토큰
  발급. action: `file_write` / `commit` / `issue_comment` / `issue_close` /
  `policy_change`. commit 요청은 아래 사전 검사를 거친다
- `token_consume(session_id, token, action, paths, base_sha)` — 쓰기 시점 검증 후 소진
- `check_entrypoint_audit(session_id?, owner?, repo?, branch?)` — 검사 파일
  도달 가능성 감사(0.5.0). 게이트가 저장소 트리와 진입점 파일(워크플로,
  package.json, Makefile/justfile/Taskfile, CI 설정, 진입점이 참조하는
  스크립트)을 GitHub에서 직접 조회해, 어디서도 실행되지 않는 검사 파일
  (고아 검사) 후보를 보고한다. 대상 우선순위는 CI 조회와 같다(세션 선언
  > 인자 > `AI_GATEWAY_CI_REPO`)
- `open_item_register(session_id, item_id, title, status?, evidence_locations, decision_criteria, base_sha, owner?, repo?, note?)`
  — OPEN 항목 등록(0.7.0). 증거 원본 위치가 필수 필드다(아래 절)
- `open_item_update(session_id, item_id, status, evidence_locations, base_sha, decision_criteria?, note?)`
  — 상태 변경. 종결 포함 모든 갱신에 증거 위치 새로고침이 필요하다
- `open_item_list(status?, owner?, repo?, include_resolved?)` — 등록 항목
  조회(읽기 전용). 오래된 순, `stale` 표시 포함
- `aggregation_report(owner?, repo?, claimed_resolved?, claimed_total?,
  claimed_active_unresolved?, claimed_rule_version?)` — 고정된 집계
  규칙으로 상태별 원수치와 합계를 반환한다(0.9.0, 아래 절). 주장
  수치를 주면 게이트 집계와 대조해 불일치를 거부한다
- `github_commit(session_id, token, owner, repo, branch, message, files, deleted_paths, base_sha, idempotency_key?)`
  — commit 토큰 소진 + 실행 페이로드에 대한 강한 사전 검사 재실행 + 원격 브랜치
  HEAD가 base_sha와 같은지 확인한 뒤에야 GitHub Git Data API로
  blob/tree/commit을 만들고 ref를 옮긴다. 삭제 커밋은 사용자 승인을 받아
  발급된 토큰으로만 실행된다
- `github_issue_comment(session_id, token, owner, repo, issue_number, body, base_sha, idempotency_key?)`
  — issue_comment 토큰 소진 후 코멘트 게시
- `github_issue_close(session_id, token, owner, repo, issue_number, evidence, evidence_sha, base_sha, idempotency_key?, open_item_id?, evidence_location?)`
  — issue_close 토큰(발급에 사용자 승인 필요) + base SHA에 묶인 증거
  (`evidence_sha == base_sha`)가 있어야 실행된다. 증거 없는 종결은 거부되며,
  증거는 종결 전에 코멘트로 남는다. 등록된 활성 OPEN 항목이 있는 이슈는
  `evidence_location`(종결 증거가 있는 곳)도 필요하고, 성공하면 항목이
  RESOLVED로 바뀐다
- `session_close(session_id, summary, evidence_refs, evidence_sha, open_items_ack?)` — 증거를
  base SHA에 묶어 DB에 저장하고 세션을 닫는다. 닫힌 세션은 토큰을 받을 수 없다.
  30일 이상 재검토되지 않은 등록 OPEN 항목은 재검토하거나
  `open_items_ack`에 항목 ID를 명시해 인지해야 닫힌다

승인과 규칙 변경은 MCP 도구가 아니다. 아래 로컬 CLI로만 가능하다.

## 사전 검사 (commit 토큰 발급 전)

검사 입력은 `token_request`의 `commit_message` / `change_summary` / `paths` /
`deleted_paths` / `renamed_paths` / `policy_refs` / `ci_failure_ack`다.
`existing_paths`와 `ci_consecutive_failures` / `ci_failure_step`는 이제
판정에 쓰이지 않고 감사 맥락으로만 기록된다(아래 4·5번).

1. **금지 용어** (`forbidden_term`) — 커밋 텍스트를 rules 테이블의 금지 용어와 대조.
   기본값은 별무리 사례(반도허브, BANDO-HUB, BANDO HUB, 공장 운임, 출고 운임).
   목록 변경은 `rule-edit` CLI로만 가능하고 감사 로그에 남는다
2. **삭제·이동 감지** (`approval_required`) — `includes_deletion` 또는
   `deleted_paths`/`renamed_paths`가 있으면 사용자 승인 없이는 거부
3. **증거 승계 문구** (`evidence_inheritance`) — 이전 커밋·다른 SHA의 PASS를
   현행으로 인용하는 문구 차단. 현 base SHA에 묶인 PASS는 통과
4. **정책 전제 대조** (`policy_premise_mismatch`, 0.6.0부터 게이트가
   직접 스캔) — 게이트가 GitHub git 트리(recursive)를 직접 조회해
   `policy_refs`가 실제 저장소에 있는지 대조한다. 호출자가 준
   `existing_paths`는 신뢰하지 않으며, 신고와 스캔이 다르면 스캔이
   우선한다(있다고 신고한 경로가 없으면 거부, 없다고 신고해도 실제로
   있으면 통과). 끝 슬래시(`egui-app/`, `docs/**`)는 디렉터리 참조로,
   파일이 그 이름으로 있어도 만족하지 않는다. 슬래시 없는 참조는
   파일·디렉터리 모두 인정한다. 부모 디렉터리가 있어도 인용한 파일이
   없으면 불일치다(`docs/` 존재, `docs/guide.md` 부재). 조회 대상
   우선순위는 5번과 같다(세션 선언 > 토큰 요청 `ci_owner/ci_repo` >
   `AI_GATEWAY_CI_REPO`). 조회 실패 정책은 fail-closed이되 범위를
   한정한다: `policy_refs`를 인용한 요청만, 대상이 없거나 조회가
   실패하거나 트리가 잘려(truncated) 인용 경로를 확인할 수 없으면
   `policy_premise_unavailable`로 거부한다. 정책 전제를 인용하지 않은
   일반 커밋은 이 검사로 막히지 않는다. 근거: 확인할 수 없는 전제를
   통과시키면 폐기된 트리를 전제로 한 의무가 몇 주씩 살아남고, 해소
   비용은 저장소 선언·환경변수 설정·재시도로 싸다
5. **연속 CI 실패 확인** (`ci_failure_unacknowledged`, 0.4.0부터 게이트가
   직접 조회) — 게이트가 GitHub Actions 실행 이력을 직접 조회해 워크플로별
   연속 실패를 판정한다. 호출자가 실패 횟수를 누락하거나 0으로 신고해도
   우회되지 않고, 호출자 신고와 조회 결과가 다르면 조회 결과가 우선한다.
   조회 대상 우선순위: 세션 선언의 `github_owner/github_repo/github_branch`
   > 토큰 요청의 `ci_owner/ci_repo/ci_branch` > 환경변수
   `AI_GATEWAY_CI_REPO`(`owner/repo`)·`AI_GATEWAY_CI_BRANCH`(기본 main).
   판정: 브랜치의 최근 완료 실행(최신순)에서 워크플로별로
   failure/timed_out/startup_failure가 연속 2회 이상이면(cancelled/
   skipped/neutral은 투명하게 건너뛰고 success가 연속을 끊는다), 그
   워크플로명 또는 실패 단계명(최신 실패 실행의 jobs에서 조회)을 명시한
   인지 확인 문구 없이는 거부한다. 인증은 `AI_GATEWAY_GITHUB_TOKEN`이
   있으면 쓰고 없으면 무인증으로 조회한다(공개 저장소). 조회 대상이
   없거나 조회가 실패하면 `ci_status_unavailable`로 거부한다
   (fail-closed: 상태를 모르는 채 통과시키면 연속 실패 방치라는 원래
   구멍이 다시 열리고, 해소 비용은 저장소 선언·환경변수 설정·재시도로
   싸다. commit 토큰만 막히고 이미 발급된 토큰은 취소되지 않는다).
   토큰 값은 응답·감사 로그에 남지 않는다

6. **커밋 마커-변경 종류 일치** (`commit_marker_mismatch`, 0.8.0,
   감사 보고서 제안 5순위) — 커밋 메시지의 CI 마커를 실제 변경
   경로(`paths`+`deleted_paths`+`renamed_paths`) 종류와 대조한다.
   호출자가 신고한 변경 종류는 신뢰하지 않는다. 보안·의존성·
   lockfile·릴리스/패키저·OCR 승인·CI 워크플로·테스트 계약 경로는
   `[ci checkpoint]`가 필수다. `[skip ci]`(GitHub의 `[ci skip]` 등
   다른 표기 포함), `[ci defer]`, 마커 없음은 전부 거부되고, 어떤
   파일이 어떤 분류 규칙에 걸렸는지 응답 `violations`에 실린다.
   `[skip ci]`는 문서만 바꾼 커밋에만 허용된다. `[ci defer]`는
   중간 push용으로 checkpoint 필수 경로가 없을 때만 허용된다.
   마커가 둘 이상이면 모호하므로 거부한다. 마커 없음 정책: 일반
   변경은 경고(`warnings`)와 함께 발급한다. 마커가 없으면 CI가
   기본 실행되어 연기되는 것이 없고, 토큰 요청 시점에 메시지가
   아직 없는 클라이언트를 전부 막으면 과도하기 때문이다(감사
   수치: 마커 도입 후 준수율 91.4%). 단 checkpoint 필수 변경의
   마커 없음은 거부한다. 그 변경에서는 마커가 기록된 검증
   경계이기 때문이다. 경로 분류는 rules 테이블의
   `marker_checkpoint_path`/`marker_docs_path` glob 규칙(별무리
   사례 시드)으로 조정할 수 있고, 변경은 `rule-edit` CLI로만
   가능하다. checkpoint 규칙이 문서 규칙보다 우선한다
   (`docs/security-*.md`는 문서여도 checkpoint 필수).
   `github_commit` 실행 시점에도 실제 파일 목록으로 재검사하며,
   승인받아 발급된 토큰으로도 우회할 수 없다(토큰은 소진되지
   않는다)

강한 검사(1·3·4·5·6)는 승인 게이트보다 먼저 실행된다. 사용자 승인이 금지
용어나 증거 승계, 마커 불일치를 덮어주지는 않는다.

## 고아 검사 진입점 감사 (0.5.0, 감사 보고서 제안 2순위)

검사 파일이 저장소에 있어도 CI·스크립트 진입점에서 실행되지 않으면
고아 상태로 방치된다(별무리 ledger 테스트 2개 사례). 게이트가 직접
판정한다. 호출자가 준 파일 목록은 신뢰하지 않는다.

- 검사 파일 판정: `tests/`·`test/`·`__tests__/`·`spec/` 아래 코드 파일,
  `*.test.*`·`*.spec.*`·`*_test.*`·`test_*` 등 이름 패턴. 픽스처·헬퍼·
  데이터 파일(conftest, fixtures/, 스냅샷 등)은 제외한다
- 도달 판정: 진입점 본문에 경로/파일명이 직접 참조되거나, 진입점의
  glob 패턴(`tests/*.test.mjs` 등)에 맞거나, 실행되는 테스트 러너가
  자동 발견하는 경우(cargo test의 crate `tests/*.rs`, go test의
  `*_test.go`, 파일 인자 없는 pytest/node --test/vitest/jest의 기본
  발견 범위, Maven/Gradle의 `src/test`, dotnet test). 특정 파일을
  명시한 러너 명령(`node --test tests/ui.test.mjs`)은 그 파일만
  도달한 것으로 본다. 이 구분이 없으면 별무리 ledger 테스트를 놓친다
- 디렉터리가 통째로 인자로 넘어가는 경우(`node scripts/run.mjs tests/`)는
  동적 실행 가능성을 배제할 수 없어 고아가 아닌 `possibly_reached`로
  따로 보고한다. 진입점 파일을 읽지 못한 경우 그 목록을 보고하고,
  그 상태의 고아 후보는 commit 토큰을 막지 않는다(오탐 방지)
- 주기 감사: commit 토큰 요청 시 대상 저장소의 캐시된 감사 결과가
  7일보다 오래됐으면 게이트가 자동으로 다시 감사한다. 고아 후보가
  있으면 `orphan_check_ack`에 고아 경로를 명시한 인지 문구가 있어야
  발급되고(`orphan_checks_unacknowledged`), 인지는 같은 고아 집합에
  대해 기억되어 매 커밋마다 다시 요구하지 않는다. 고아 집합이
  바뀌면 다시 묻는다
- 조회 실패 정책은 CI 상태 검사와 달리 warn-only다. 고아 검사는
  위생 신호이지 안전 경계가 아니므로, 감사를 못 돌리면 토큰은
  발급하되 경고를 응답(`warnings`)에 담고 감사 로그에 남긴다
- `check_entrypoint_audit` 도구로 언제든 수동 감사를 돌릴 수 있고,
  결과는 DB(`entrypoint_audits`)와 감사 로그에 남는다

## 증거 원본 위치 등록 강제 (0.7.0, 감사 보고서 제안 4순위)

판정 근거가 저장소 밖에 있는 항목(외부 스케줄러 관측 ADDR-01F, 보안
승인 원본 i09/i10, 실기기 검증)은 위치가 등록되지 않으면 종결도
이관도 못 한 채 OPEN으로 쌓인다(감사 패턴 14). 게이트가 등록 시점에
위치를 필수 필드로 강제한다.

- 등록: `open_item_register`는 항목 ID(예: `ADDR-01F`, `i09`,
  `issue-42`), 제목, 상태(OPEN/BLOCKED/NOT_VERIFIED/RESOLVED/SUPERSEDED/REVIEW_ONLY),
  증거 원본 위치 1개 이상, 판정 기준, base SHA(세션 선언과 일치)를
  요구한다. 대상 저장소는 인자 > 세션 선언 > `AI_GATEWAY_CI_REPO` >
  전역 순으로 정해진다. 같은 ID 재등록은 거부하고 갱신을 안내한다
- 위치 형식: 기계적으로 따라갈 수 있는 것만 받는다.
  `repo:<저장소 상대 경로>`, `url:https://...`(맨 https URL도 가능),
  `local:<절대 경로>`(맨 절대 경로·Windows `C:\...`도 가능),
  `issue:<owner>/<repo>#<n>` 또는 `issue:#<n>`. "어딘가" 같은 모호한
  위치와 자격증명이 실린 위치(`token=` 등)는 거부한다. 자격증명은
  증거 위치로 저장하지 않는다
- 갱신: `open_item_update`의 모든 상태 변경(종결 포함)은 새 증거
  위치 1개 이상을 요구하고 기존 위치와 합친다. 같은 상태를 새
  증거로 다시 제출하면 주기 재검토로 쳐서 오래됨(stale)이 풀린다
- 주기 재검토 강제: 활성 항목이 30일 이상 재검토되지 않으면
  stale이다. `session_close`는 stale이거나 위치 없는 항목이 있을 때
  `open_items_unacknowledged`로 거부하고 항목 목록을 돌려준다.
  항목 ID를 명시한 `open_items_ack` 인지나 재검토로 해소된다.
  신선하게 등록된 항목은 작업을 막지 않는다. 등록 자체가 원하는
  상태이기 때문이다
- 이슈 종결 연동: 등록된 활성 항목이 있는 이슈(`open_item_id` 지정
  또는 `issue:` 위치 일치)를 닫으려면 `evidence_location`이 필요하고
  (`open_item_evidence_required`, 토큰 소진 전 거부), 종결에 성공하면
  항목이 그 위치와 함께 RESOLVED로 바뀐다
- 데이터는 SQLite `open_items` 테이블과 감사 로그에 남는다.
  `open_item_list`로 조회하고 `gateway_status`가 활성/stale 수를 센다

## 집계 규칙 고정 (0.9.0, 감사 보고서 제안 6순위)

상태별 집계 방식이 그때그때 달라지면 숫자가 부풀려진다. 별무리
disposition 87건 중 RESOLVED는 4건뿐인데, 규칙을 명시하지 않으면
"87건 정리"로 읽힌다(감사 패턴 15, 집계 인플레이션). 게이트가
상태 분류를 규칙으로 고정하고, 집계는 항상 상태별 원수치와 규칙
버전과 함께 반환한다.

- 분류 기본값: RESOLVED만 `resolved`(해결로 셀 수 있음),
  OPEN/BLOCKED/NOT_VERIFIED는 `active_unresolved`,
  SUPERSEDED/REVIEW_ONLY는 `excluded_not_resolved`(보고하되 해결
  건수에 넣지 않음). 규칙이 없거나 비활성화된 상태는 미분류로,
  전체와 미해결에는 세지만 해결로는 절대 세지 않는다
- `aggregation_report`는 `by_status` 원수치, `total`, `resolved`,
  `active_unresolved`, `excluded_not_resolved`, `unclassified`,
  `not_resolved`, `rule_version`과 분류 규칙 자체를 함께 반환한다.
  `gateway_status`의 `aggregation`도 같은 규칙으로 센다
- 주장 대조: `claimed_resolved`/`claimed_total`/
  `claimed_active_unresolved`/`claimed_rule_version` 중 하나라도
  게이트 집계와 다르면 `aggregation_claim_mismatch`로 거부하고
  `mismatches`(주장값 vs 실제값)와 실제 집계를 돌려주며 감사
  로그에 남긴다. SUPERSEDED를 해결로 주장하는 집계는 통과하지
  못한다
- 규칙 변경은 사용자 CLI 전용이다:
  `ai-gateway rule-edit set-aggregation-class <STATUS> <class>`
  (대화형 터미널 + "<STATUS> <class>" 확인 문구). 분류 규칙을
  disable/enable해도 마찬가지다. 변경하면 `rule_version`이 오르고
  감사 로그에 남으며, 이전 버전 집계와는 비교할 수 없음을 응답
  규칙에 명시한다. MCP 도구로는 바꿀 수 없다

이로써 과거 이력 전수감사 제안 1~6순위(CI 상태 자동 조회, 검사
실행 진입점 감사, 정책 전제 실제 스캔, 증거 원본 위치 등록 강제,
커밋 마커-변경 종류 일치, 집계 규칙 고정)가 모두 구현됐다.

## 사용자 승인 채널 (로컬 CLI)

승인 필요 행동(`issue_close`, `policy_change`, 삭제·이동 포함)은 거부되면서
`approval_id`를 반환한다. 사용자가 터미널에서 승인하면 AI가 그 id로 재요청해
토큰을 받는다. 승인은 요청 범위(세션·행동·경로·base SHA·삭제 여부·커밋 메시지)
해시에 묶이고, 1회용이며, 승인 후 600초 안에 써야 한다. 승인 기록은 감사 로그에 남는다.

```
ai-gateway approvals                 # 대기/승인된 요청 목록 (읽기 전용)
ai-gateway approve <approval_id>     # 승인 (대화형 터미널 + 확인 문구 입력)
ai-gateway rule-edit list            # 금지 용어 규칙 목록 (읽기 전용)
ai-gateway rule-edit add <pattern>   # 금지 용어 추가 (대화형 + 확인 문구)
ai-gateway rule-edit add-marker-path <glob>  # [ci checkpoint] 필수 경로 규칙 추가
ai-gateway rule-edit add-docs-path <glob>    # 문서 경로 규칙 추가 ([skip ci] 허용)
ai-gateway rule-edit set-aggregation-class <STATUS> <class>  # 집계 분류 변경 (버전 상승)
ai-gateway rule-edit disable <id>    # 규칙 비활성화 (대화형 + 확인 문구)
ai-gateway rule-edit enable <id>     # 규칙 활성화 (대화형 + 확인 문구)
```

DB 경로는 `--db <path>` 또는 환경변수 `AI_GATEWAY_DB`, 기본값은 작업 디렉터리의
`ai-gateway.db`. 서버가 떠 있는 동안에도 CLI를 쓸 수 있다(WAL).

승인·규칙 변경은 **대화형 터미널 전용**이다(0.3.2부터). 2026-12-17
실측에서 승인 명령을 AI 클라이언트 입력칸에 붙여넣자 AI 셸이
`approve`를 대신 실행해 승인되는 우회가 확인됐다. 그래서 stdin과
stdout이 모두 TTY가 아니면 거부하고, 대화형이어도 승인 대상 요약을
보여준 뒤 사용자가 approval_id 끝 6자(규칙 변경은 변경 대상)를 직접
타이핑해야 적용된다. 잘못 입력하면 승인되지 않고 거부 기록이 감사
로그에 남는다. 우회 플래그나 환경변수는 없다.

한계: 이 장치는 AI 셸의 비대화형 실행을 막는 층이다. AI가 사용자와
같은 계정·같은 대화형 터미널을 완전히 장악하면(가짜 TTY 포함) 막을
수 없다. DB를 AI 작업공간 밖에 두고 AI 샌드박스 계정이 닿지 못하게
폴더 ACL을 거는 운영을 권장한다. DB를 직접 쓸 수 있는 프로세스는
승인 상태를 위조할 수 있으므로, DB 쓰기 권한이 곧 승인 권한이다.

## M1에서 이어지는 규칙

- 토큰은 확인된 세션에만 발급된다. 선언 없음/미확인 세션은 거부
- 토큰은 허용 경로(선언 범위 안, 금지 범위 밖), base SHA, 만료(기본·최대 600초)에
  묶인다. 범위 밖 경로, base SHA 불일치, 만료, 재사용, 행동/세션 불일치는 전부 거부
- 토큰 값은 32바이트 난수(hex 64자). 저장·기록되는 것은 SHA-256 해시뿐이다
- SQLite 감사 로그: 선언/확인/발급/거부/소진/승인/규칙 변경을 전부 기록한다.
  감사 DB를 열 수 없으면 기동하지 않고, 감사 기록에 실패하면 판정 자체를
  거부한다(fail-closed, 상태 변경 없음)
- 세션/토큰은 SQLite DB에 영속화된다(토큰은 해시만). Codex처럼 턴마다
  게이트 프로세스를 새로 띄우는 클라이언트에서도 선언→확인→발급→소진이
  이어진다. 세션은 선언 후 24시간이 지나면 만료되어 재선언해야 하고,
  만료된 토큰/세션은 삭제하지 않고 거부만 한다(감사 추적 유지)
- 세션/토큰 ID는 DB 카운터로 발급되어 재시작 후에도 충돌하지 않는다.
  승인 소진과 토큰 소진은 조건부 UPDATE 트랜잭션이라, 같은 DB를 보는
  게이트 프로세스가 여럿이어도 토큰 1회 사용이 깨지지 않는다

검증: `cargo build` 경고 0, `cargo test` 63개 통과(M1/M2/M3 케이스 +
재시작 후 세션·토큰 유지, 만료 거부, 동시 프로세스 토큰 1회 사용,
구 스키마 DB 마이그레이션, 빈 GitHub 토큰=없음 취급, 비대화형
approve/rule-edit 거부, 확인 문구 불일치 시 미승인, 0.4.0 CI 자동 조회:
연속 실패 감지 거부·단계명/워크플로명 인지 후 발급, 호출자가 0으로
숨겨도 감지, 조회가 초록이면 호출자 신고보다 우선, 조회 실패·대상
없음 시 `ci_status_unavailable` fail-closed, 세션 대상이 토큰 요청
대상을 이김, 0.5.0 고아 검사 감사: 참조된 검사 옆 고아 검출, glob·
러너 자동 발견 도달, 디렉터리 인자 possibly_reached, 고아 인지
게이트와 인지 기억, 조회 실패 시 warn-only 발급, 세션 대상 우선,
0.6.0 정책 전제 스캔: 호출자가 있다고 신고해도 실제 트리에 없으면
거부, 파일·디렉터리 참조 통과, 디렉터리/파일 참조 구분, 조회 실패
시 인용 요청만 fail-closed, 대상 없음·잘린 트리 시
`policy_premise_unavailable`, 세션 대상 우선, 0.7.0 증거 원본 위치
등록: 위치 없음·모호한 위치·자격증명 위치 등록 거부, 등록·조회,
갱신 시 위치 새로고침 요구, stale 항목만 session_close 게이트,
등록 항목 있는 이슈 종결 시 위치 요구와 RESOLVED 전이, 0.8.0 커밋
마커 검사: 보안 파일+[skip ci]·워크플로+[ci defer]·lockfile/테스트
계약+마커 없음 거부와 violations 명시, 승인으로 우회 불가, 문서만+
[skip ci] 통과, 코드+[skip ci] 거부, 코드+[ci defer]/[ci checkpoint]
통과, 마커 충돌 거부, 마커 없는 일반 변경은 경고 후 발급, 분류
규칙 CLI 조정, github_commit 실행 단계 재검사, 0.9.0 집계 규칙
고정: SUPERSEDED/REVIEW_ONLY가 해결로 세어지지 않음, 주장 수치
불일치 거부와 감사 기록, 규칙 변경 CLI 전용·확인 문구·버전 상승).
목 GitHub 서버 기반이다. 실클라이언트에서 0.4.0 CI 조회와 0.5.0
고아 검사 감사, 0.6.0 정책 전제 스캔, 0.7.0 증거 원본 위치 등록,
0.8.0 커밋 마커 검사, 0.9.0 집계 규칙 고정이 동작하는지는 아직
NOT_VERIFIED다.
실클라이언트: 2026-12-17 Codex 0.172.0 재검증(기준 `83ac982`, 0.3.1)에서
연결 9도구, 선언(sess-2), 다음 턴 확인 CONFIRMED·정상 발급 ISSUED,
금지 용어 거부, 삭제 승인 전 거부→승인 후 발급까지 PASS였고 턴 간
세션 유지가 확인됐다. 같은 실측에서 승인 CLI 우회(AI 셸 대신 실행)가
발견돼 0.3.2에서 대화형 전용+확인 문구로 막았다. 그 수정의
실클라이언트 재검증, Muse Code/Claude Code 연결, 실제 별무리 작업
1건의 게이트 경유는 아직 미검증(NOT_VERIFIED)이다. 기록은
docs/client-verification.md 7절 참고. 실제 대행은 아래 자격증명 설정
후에만 가능하다.

## GitHub 자격증명 (M3, 사용자 설정)

쓰기 대행은 게이트 프로세스만 보유한 GitHub 토큰으로 실행된다. 토큰은
환경변수 `AI_GATEWAY_GITHUB_TOKEN`으로만 읽는다. MCP 도구 인자로 받거나
채팅으로 보내는 경로는 없으며, 토큰 값은 응답·감사 로그에 남지 않는다.
토큰이 없으면 쓰기 도구는 `github_token_missing`으로 거부하고 게이트 토큰도
소진하지 않는다(fail-closed).

사용자 PC에서 설정하는 방법:

1. GitHub에서 대상 저장소에 쓰기 권한이 있는 토큰을 만든다
   (fine-grained PAT 권장: 해당 저장소만, Contents/Issues 쓰기).
2. 게이트를 실행하는 환경에만 환경변수로 넣는다. 예(PowerShell):
   `$env:AI_GATEWAY_GITHUB_TOKEN = "<토큰>"` 후 같은 세션에서 게이트 실행.
   MCP 클라이언트 설정에 넣을 때도 그 설정 파일은 로컬에만 두고 공유하지 않는다.
3. 토큰을 채팅·이슈·커밋에 붙여넣지 않는다. 노출되면 즉시 폐기·재발급한다.

API 베이스는 `AI_GATEWAY_GITHUB_API_BASE`로 바꿀 수 있다(기본
`https://api.github.com`). 테스트의 목 서버 연결에 쓴다.

실행 순서와 실패 규칙:

- 자격증명 없음, 사전 검사 실패, 원격 HEAD 불일치, 증거 없음처럼 쓰기 전에
  판정 가능한 거부는 토큰을 소진하지 않는다.
- 토큰을 소진한 뒤 API 호출이 실패하면 토큰은 소진된 채로 남는다(결과가
  모호할 수 있으므로). 재시도에는 새 토큰이 필요하다.
- `idempotency_key`를 주면 완료된 실행은 재실행 없이 저장된 결과를
  돌려준다. 같은 키에 다른 페이로드는 거부된다. 실패한 실행은 새 토큰으로
  같은 키 재시도가 가능하고, 이미 게시된 증거 코멘트는 다시 게시하지 않는다.
- 모든 대행 시도(성공/거부/실패/재실행)는 감사 로그에 남는다. 본문·파일
  내용은 해시만 기록한다.

## 실행

```
cargo run
# 감사 DB 경로 지정: AI_GATEWAY_DB=/path/to/audit.db cargo run
# GitHub 대행 활성화: AI_GATEWAY_GITHUB_TOKEN 환경변수를 게이트 프로세스에 설정
```

stdio MCP 서버라 단독 실행하면 클라이언트 입력을 기다린다. MCP 클라이언트 설정에
이 바이너리를 stdio 서버로 등록해 붙인다. Muse Code/Claude Code 등록
명령과 설정 예시는 [docs/client-verification.md](docs/client-verification.md) 참고.

## 다음 (M4)

- 실제 별무리 작업 1건을 게이트 경유로 완료해 수용 기준 검증
  (사용자 PC에 토큰 설정 후)
- 2주 실사용 측정: 거부 횟수·사유 분포, 우회 시도, 불편 지점 보고
- 지침 조각 해시 묶기
- 0.3.2 승인 채널 수정 실클라이언트 재검증 (비대화형 거부 + 대화형
  승인 확인), 0.4.0 CI 자동 조회 실클라이언트 재검증(세션에
  github_owner/github_repo 선언 또는 AI_GATEWAY_CI_REPO 설정 후
  연속 실패 저장소에서 거부·인지 후 발급 확인), Muse Code/Claude
  Code 연결 검증 (절차·실측 기록은 docs/client-verification.md)
- 0.5.0 고아 검사 감사 실클라이언트 재검증 (도구 10개 확인,
  check_entrypoint_audit 실행, 고아 있는 저장소에서 commit 토큰
  거부·인지 후 발급 확인), 0.6.0 정책 전제 스캔 실클라이언트
  재검증 (없는 경로를 policy_refs에 넣고 existing_paths로 있다고
  신고해도 거부되는지, 있는 파일·디렉터리 참조는 통과하는지 확인),
  0.7.0 증거 원본 위치 등록 실클라이언트 재검증 (도구 13개 확인,
  위치 없는 등록 거부, 위치 등록 후 조회, 등록 항목 있는 이슈
  종결 시 evidence_location 요구 확인), 0.8.0 커밋 마커 검사
  실클라이언트 재검증 (보안/워크플로 경로+[skip ci]/[ci defer] 거부,
  문서만+[skip ci] 발급, 마커 없는 일반 변경 경고 후 발급 확인),
  0.9.0 집계 규칙 고정 실클라이언트 재검증 (도구 14개 확인,
  aggregation_report 원수치·규칙 버전 확인, SUPERSEDED를 해결로
  주장하면 거부되는지 확인)
