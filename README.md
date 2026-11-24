# privacygate

PrivacyGate 공통 보안 모듈(Python 패키지)과 전체 실행 환경 (가상 결혼정보회사 '이음').

```
privacygate/
├─ src/privacygate/     공통 보안 패키지 (internal-api, transfer-api 가 설치해서 사용)
├─ tests/               패키지 단위 시험 + 실행 환경 시험(망 분리, 스키마, 비밀값 제외)
├─ compose.yaml         전체 서비스 실행 (../matchmaking-internal, ../matchmaking-external 함께 빌드)
├─ .env.example         환경변수 목록 (.env 는 Git 제외)
└─ infra/
   ├─ db/business/      matchmaking_business 스키마·앱 계정·합성 시험 데이터 (business-db)
   ├─ db/transfer/      matchmaking_transfer 스키마·앱 계정 (transfer-db)
   ├─ keycloak/         realm matchmaking (client, 역할, 시험 계정)
   ├─ wazuh/            탐지 규칙 초안
   ├─ scripts/          init-env.sh (.env·증빙 키 생성)
   └─ secrets/          증빙 암호화 키 (Git 제외)
```

## 실행

세 레포를 같은 상위 폴더에 clone 한 뒤 이 폴더에서:

```bash
./infra/scripts/init-env.sh
docker compose up -d --build                     # 내부만 (keycloak, internal-web, internal-api, business-db)
# docker compose --profile external up -d --build  # 외부·중계까지 (../matchmaking-external 필요)
```

| 주소 | 용도 |
| --- | --- |
| https://localhost:8080 | 직원 화면 |
| https://localhost:8081 | Keycloak (관리 콘솔 `/admin`, 계정 infra_admin) |
| https://localhost:8090 | 회원 화면 |

HTTPS 인증서는 `init-env.sh` 가 만든다. [mkcert](https://github.com/FiloSottile/mkcert) 가 설치돼 있으면(`mkcert -install` 한 번) 브라우저 경고가 없고, 없으면 자체 서명이라 처음 한 번 '계속 진행'이 필요하다.

시험 계정 `counselor_a`, `counselor_b`, `data_admin`(총관리자), `approver`, `member_b` — 비밀번호는 `.env` 의 `KC_TEST_PASSWORD`.

합성 회원 추가: `./infra/scripts/add-member.sh 5` — 회원 코드는 자동 발급, 담당 상담 직원은 DB 트리거가 무작위로 배정한다 (시드 회원 20명은 counselor_a·counselor_b 에 10명씩 고정 배정).

코드 규칙 (관리자 화면·감사 로그 전용, 회원 화면에는 표시하지 않음)
- 직원: `<A~Z>-<역할><2자리>` — 역할 C=상담, D=총관리자(data_admin), P=승인 (예: `A-C01`, `A-D01`, `A-P01`)
- 회원: `<A~Z>-<3자리>` — `A-001` … `A-999` 다음 `B-001` (DB 가 자동 발급)

회원 탈퇴: 직원·총관리자 처리 또는 회원 본인 신청 → 7일 유예 후 회원 정보 삭제. 삭제 시 그 회원의 Keycloak 세션을 끊고,
`MEMBER_NOTICE_DAYS`(기본 30일) 동안은 로그인하면 "탈퇴된 계정" 안내만 보이며, 그 뒤 Keycloak 계정도 지운다
(전용 client `internal-admin`, `.env` 의 `INTERNAL_ADMIN_CLIENT_SECRET`).

증빙 자동 검사: `doc-inspector` 컨테이너(로컬 Tesseract OCR·규칙 탐지·마스킹, internal-api 하고만 연결)가 제출된 서류를 검사합니다.
시험용 합성 서류 6종(신분증·혼인관계·소득·부동산·학력·재직) + 프로필 사진 만들기:
`./infra/scripts/make-sample-evidence.sh A-003` → `./samples/` (Git 제외). 외부 화면 "증빙 관리"에서 종류를 골라 제출합니다.
자동 검사 시험: `docker compose exec -T doc-inspector python - < ../matchmaking-internal/tests/test_doc_inspector.py`

권한 동작 시험 (내부 스택 실행 중, 시드 데이터 상태):
`docker compose exec -T internal-api python - < ../matchmaking-internal/tests/test_permissions.py`

시험 데이터를 처음 상태로 되돌리기 (업무 DB·중계 DB·Keycloak·증빙 저장소 모두 초기화): `docker compose ... down -v` 후 다시 `up -d --build`
서비스 이미지에는 이 레포의 `pyproject.toml`·`README.md`·`src/` 만 복사된다 (`.env`·`infra/` 는 들어가지 않음).

## 패키지

| 모듈 | 내용 |
| --- | --- |
| `privacygate.policy` | 역할 코드(`counselor`, `data_admin`, `approver`, `member`), 기본 거부, 신청자≠승인자, 토큰 realm 역할 해석 |
| `privacygate.session_rules` | 세션 유휴·최대 만료, CSRF 토큰·Origin 검사 |
| `privacygate.tokens` | 무작위 토큰, PKCE(S256), 세션 ID 해시 |
| `privacygate.audit` | 감사 기록: 허용 필드만, 한 줄 한 건 JSON (`trace_id` 포함) |
| `privacygate.errors` | 공통 오류 코드·응답 형식 (`AUTH_REQUIRED`, `ACCESS_DENIED`, `APPROVAL_MISMATCH` …) |
| `privacygate.transfer_rules` | 제공 판단: 수신자·승인 상태·만료·동의·파일 버전·해시·검사 결과 (공격 ② 차단) |
| `privacygate.web` | FastAPI 연동: trace_id, 오류 처리, 역할·서비스 토큰 가드, 권한 선언 누락 검사 |

## 사용

로컬 개발·시험:

```bash
pip install -e ".[web]"
python -m unittest discover -s tests -v   # 실행 환경 시험은 PyYAML 필요
```

## 원칙

- 판단 근거(reason)는 응답에 넣지 않고 감사 로그에만 남긴다.
- 감사 로그에는 정해진 필드만 들어간다. 이름·연락처·파일 내용·비밀번호·세션 값은 넣을 수 없다.
- 이 레포를 고치면 내부·외부 담당 모두 PR 리뷰한다.
- `.env`, `infra/secrets/` 는 절대 커밋하지 않는다. 커밋 전 `git status` 확인.

## 서비스 간 mTLS + 호출자 고정 (선택)
"인증서가 유효하면 누구든 연결"이 아니라 **정해진 호출자만** 연결한다.
- TLS 단계: CA 3개 — `server-ca`(서버 인증서), `client-ca-internal-api`(internal-web·transfer-api 만 서명), `client-ca-transfer-api`(internal-api·external-api 만 서명). 서버마다 자기 클라이언트 CA 만 믿으므로 external-api 인증서로 internal-api 에 붙거나, 서버 인증서를 클라이언트로 쓰면 핸드셰이크에서 끊긴다. 서버 인증서 SAN 은 서비스 이름뿐(localhost 없음).
- 앱 단계: 같은 CA 안의 두 호출자는 인증서 CN 으로 경로를 나눈다 (`privacygate/mtls_server.py`, `MTLS_PEER_POLICY`). transfer-api: `/api/internal/*` ← external-api 만, 나머지 ← internal-api 만. internal-api: `/api/internal/*` ← transfer-api 만, 나머지 ← internal-web 만. 어긋나면 403 + 감사(`mtls_peer_not_allowed`, Wazuh 100178).
- 그 위에 서비스 토큰(Keycloak client credentials) 검사가 그대로 이어진다.
```bash
./infra/scripts/mtls-certs.sh          # 인증서 생성 (infra/secrets/mtls, Git 제외). 구성 변경·교체: mtls-certs.sh rotate
./infra/scripts/mtls-certs.sh enable   # 보조 스크립트가 compose.mtls.yaml 을 함께 쓰도록 표시
# composeArgs 끝에 -f ../privacygate/compose.mtls.yaml 추가 → up -d --build internal-api transfer-api external-api
./infra/scripts/mtls-check.sh          # 정상 호출자 통과 / 인증서 없음·평문·위조 CA·서버 인증서·다른 서비스 인증서·남의 경로 → 차단
```
끄기: composeArgs 에서 빼고 `mtls-certs.sh disable` → `up -d`.

## 감사 로그 무결성 (해시 체인 + 앵커)
- 파일: 각 줄 `seq·prev_hash·hash`(SHA-256 체인), 0640. DB `audit_log`: 수정·삭제·TRUNCATE 트리거 차단. 같은 줄이 Wazuh 로도 실시간 수집된다.
- 앵커: 키 없는 체인은 "고친 뒤 뒤 해시 전부 재계산"하면 다시 맞으므로, `audit-verify.sh` 가 검사할 때마다 파일별 마지막 (seq, hash) 를 DB `audit_anchors`(추가만 가능, 소유자도 수정·삭제 불가)에 남기고 다음 검사에서 대조한다 → 재계산·잘라내기·통째 교체 탐지 (Wazuh 100162).
- Compose의 `audit-verifier`가 내부 API를 10분마다 검사한다. `--profile external`에서는 `audit-verifier-external`도 실행되어 중계·외부 API를 검사한다. 수동 검사는 `./infra/scripts/audit-verify.sh`, 사본 실습은 `./infra/scripts/audit-tamper-lab.sh`.
- 정당한 초기화 표시(운영자만): `INSERT INTO audit_anchor_resets(file, reason) VALUES ('transfer-api.json', '사유');` (db_owner)

## 2차 보강 공격 시험 (방어별 A~F)
`infra/scripts/hardening/` — 토큰 재사용·동의 철회 후 접근·파일 변조·유효하지 않은 서비스 인증서·감사 로그 위조·기존 ①② 를 각각 공격하고 **차단·탐지·대응·복구**를 증거로 남긴다. 매트릭스와 절차는 [hardening/README.md](infra/scripts/hardening/README.md).
baseline(취약 비교 버전)은 인터넷에 공개하지 않는다: `run-mode.sh baseline` 은 Funnel 공개 중이면 거부, `funnel.sh up` 은 baseline 서비스가 있으면 거부. baseline 시연은 `funnel.sh lab`(tailnet 전용).

## 최종 보안 비교 시연

`infra/scripts/compare/` — baseline·enforce 에 같은 요청(공격 ①②)을 보내고 응답·실제 파일·감사 로그·Wazuh 경보를 `evidence/` 에 모아 비교 보고서를 만든다. 절차는 [compare/README.md](infra/scripts/compare/README.md).
