# PrivacyGate | 개인정보 접근·반출 통제

가상의 결혼정보 서비스에서 회원의 개인정보 제공 동의와 직원의 승인 절차를 분리하고, 승인된 자료를 지정된 수신자에게 전달하는 팀 프로젝트입니다. 프로젝트 검증에는 합성 데이터를 사용했습니다.

## 프로젝트 개요

회원이 매칭과 공개 항목을 선택하면, 담당 직원이 자료 발송을 요청하고 승인 담당자가 수신자와 제공 범위를 검토합니다. 회원이 자료를 내려받을 때 **Transfer API**가 동의 상태, 승인 범위, 수신자, 파일 식별자·버전·해시와 만료를 다시 확인합니다. 일회용 토큰과 다운로드 제한은 해당 정책을 활성화한 환경에서 적용합니다.

## 시스템 구성

```mermaid
flowchart LR
  M["회원"] --> EW["External Web"]
  EW --> EA["External API"]
  EA --> T["Transfer API"]
  T --> TD["반출 DB / 검증된 파일"]
  S["직원 / 승인 담당자"] --> IW["Internal Web"]
  IW --> IA["Internal API"]
  IA --> DB["업무 DB / 증빙 저장소"]
  IA --> D["증빙 검사 서비스 / OCR"]
  IA --> T
  K["Keycloak / OIDC"] -.-> IA
  K -.-> EA
  K -.-> T
  IA -. "감사 로그" .-> W["감사 검증기 / Wazuh"]
  T -. "감사 로그" .-> W
```

## 인프라와 보안 통제

| 계층 | 구성 |
| --- | --- |
| 네트워크 경계 | Docker Compose에서 회원, 직원, 업무 DB, 반출 DB, 증빙 검사에 필요한 서비스별 네트워크를 분리했습니다. 외부 API의 파일 제공은 Transfer API를 경유합니다. |
| 배포 | 팀 시연은 단일 호스트에 Docker Compose로 배포했습니다. 회원 화면과 제한된 로그인 경로는 Tailscale Funnel로 제공하고, 직원 화면과 관리·관제 기능은 Tailnet으로 제한했습니다. 이 저장소의 기본 실행 절차는 로컬 Compose 기준입니다. |
| 인증·서비스 식별 | Keycloak OIDC와 역할 기반 권한 검사를 사용합니다. 서비스 간 TLS 인증과 호출자 식별은 선택적 mTLS 오버레이로 구성합니다. |
| 저장·감사 | PostgreSQL의 업무 데이터와 반출 데이터를 분리합니다. 요청 추적 ID와 감사 로그 해시 체인, DB 앵커를 사용하고 Wazuh 탐지 규칙으로 보안 사건을 관제했습니다. |
| 대응 | 보고서에는 계정 임시 잠금, 다운로드 토큰 폐기, 파일 격리 및 관리자 복구 흐름을 검증한 결과가 포함되어 있습니다. |

## 검증 결과

팀 최종보고서 초안에는 외부 노출 점검 **10개 항목 통과**, 승인 자료 정상 제공, 동의 철회 후 제공 거부, 파일 무결성 확인, 감사 로그 위변조 탐지가 기록되어 있습니다. 상세 기대 동작은 [검증 기준](docs/verification.md)에 정리했습니다.

## 저장소 구성

- [공통 보안 모듈](privacygate) · 정책, 세션, 토큰, 감사, PostgreSQL 스키마와 Compose 기본 구성
- [내부 서비스](matchmaking-internal) · 직원 화면, 업무 API, 증빙 검사
- [외부 서비스](matchmaking-external) · 회원 화면, 외부 API, 반출 중계 API와 Compose 오버레이

팀 원본: [공통 보안 모듈](https://github.com/privacygate-matchmaking/privacygate), [내부 서비스](https://github.com/privacygate-matchmaking/matchmaking-internal), [외부 서비스](https://github.com/privacygate-matchmaking/matchmaking-external)

## 로컬 실행

Docker Compose v2, Python 3.11 이상, Bash, OpenSSL이 필요합니다. 아래 명령은 저장소 루트에서 실행합니다. Windows에서는 Bash 터미널을 사용합니다.

```bash
(cd privacygate && bash infra/scripts/init-env.sh)
(cd matchmaking-external && python scripts/initialize.py)

docker compose --project-directory privacygate \
  --env-file privacygate/.env \
  --env-file matchmaking-external/.local/internal-admin.env \
  -f privacygate/compose.yaml \
  -f matchmaking-external/compose.external.yaml \
  --profile external config --quiet
```

구성 검사가 끝나면 위 명령의 `config --quiet`를 `up -d --build`로 바꿉니다. 직원 화면의 기본 주소는 `https://localhost:8080`, 회원 화면은 `https://localhost:8090`입니다. 생성된 `.env`, 키 파일과 로컬 DB 백업은 각 구성 폴더의 Git 제외 규칙을 따릅니다.
