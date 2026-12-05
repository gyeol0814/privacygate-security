<h1 align="center">🛡️ PrivacyGate | 개인정보 보안 모듈</h1>

<p align="center"><strong>가상 결혼정보 서비스의 개인정보 접근과 파일 반출을 통제하는 팀 프로젝트</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi" alt="FastAPI" />
  <img src="https://img.shields.io/badge/PostgreSQL-Database-4169E1?logo=postgresql" alt="PostgreSQL" />
  <img src="https://img.shields.io/badge/Keycloak-OIDC-4D4D4D?logo=keycloak" alt="Keycloak" />
</p>

> 팀 원본 · [공통 보안 모듈](https://github.com/privacygate-matchmaking/privacygate) · [내부 서비스](https://github.com/privacygate-matchmaking/matchmaking-internal) · [외부 서비스](https://github.com/privacygate-matchmaking/matchmaking-external)

## 📋 프로젝트 개요

직원과 회원의 서비스 영역을 나누고, 승인된 자료를 지정된 수신자에게만 전달하는 시스템입니다. 개발 및 검증에는 프로젝트의 합성 샘플을 사용합니다.

## ✨ 주요 기능

| 영역 | 보안 통제 |
| --- | --- |
| 인증·권한 | Keycloak 기반 사용자 인증, 역할에 따른 직원 기능 제한, 세션과 CSRF 검증 |
| 파일 제공 | 승인 상태, 수신자, 동의, 만료, 검사 결과, 파일 버전·해시 확인 |
| 감사·대응 | 접근 및 반출 이력 기록, 로그 무결성 확인, 보안 사건 처리와 Wazuh 탐지 규칙 |

## 🏗️ 시스템 아키텍처

```text
직원 → Internal Web → Internal API → 업무 DB / 증빙 검사
회원 → External Web → External API → Transfer API → 반출 DB
                       Keycloak 인증 · 공통 PrivacyGate 정책
```

## 📁 프로젝트 구조

- [`privacygate/`](privacygate) · 공통 Python 보안 패키지, DB 스키마, Keycloak·Wazuh 설정, Compose 기본 구성
- [`matchmaking-internal/`](matchmaking-internal) · 직원 화면, 업무 API, 증빙 검사 서비스
- [`matchmaking-external/`](matchmaking-external) · 회원 화면, 외부 API, 파일 반출 중계, Compose 오버레이
- [`docs/verification.md`](docs/verification.md) · 실행 구성과 보안 검증 기준

## 🚀 Quick Start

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

## 🔒 보안 검증

이 구성에서 권한·반출 검사는 항상 적용됩니다. [검증 기준](docs/verification.md)에서 승인 파일의 정상 전달, 권한 외 요청의 거부, 감사 기록을 점검할 수 있습니다.
