# 2차 보강 공격 시험 (방어별 공격 테스트 A~F)

중간보고 피드백("경보와 대응은 다르다", "새로 추가하는 방어마다 대응하는 공격 테스트")에 따라, 2차에서 추가한 방어마다 공격 테스트를 하나씩 두었다. 각 테스트는 **차단·탐지·대응·복구** 네 가지를 증거로 남긴다. 모든 데이터는 합성 데이터이고, 모드는 **enforce**다.

## 대응 매트릭스

| 시나리오 | 공격 | 차단 (서버 응답) | 탐지 (Wazuh) | 대응 (자동) | 복구 |
|---|---|---|---|---|---|
| **A** 토큰 재사용 | 내려받기에 쓴 일회용 토큰(탈취·복제 가정)을 다시 사용 | 403 `download_token_used` | 100173 토큰 오용, 100154 토큰 폐기, (3회) 100150 자동 잠금 | ① 내부 보안 사건 `download_token_misuse` ② 그 제공 건의 남은 토큰 즉시 폐기 ③ 60초 안 3회면 계정 15분 임시 잠금 | 회원이 다운로드 버튼을 다시 누르면 새 토큰. 잠금은 15분 뒤 자동 해제 또는 총관리자 해제 |
| **B** 동의 철회 후 접근 | 자료 주인이 동의를 철회한 뒤, 받는 회원이 토큰 발급·다운로드 시도 | 403 `consent_invalid` 등 (토큰 발급부터 거부) | 100170 철회·만료 동의 사용 | 발급·다운로드 모두 거부, 감사 기록(동의 ID·승인 ID 포함) | 주인 회원 재동의 → 상담 직원 재승인 요청 → 승인자 승인 |
| **C** 파일 변조 | 중계 저장소의 승인 파일을 1바이트 변경 후 다운로드 | 403 `actual_file_hash_mismatch` | 100120 무결성 불일치, 100121 파일 격리 | 그 파일을 **반출 금지로 격리**(`export_banned`, `integrity_quarantine`). 원본을 되돌려도 격리 유지 | `file-tamper.sh release`: 저장소 해시 = 승인 해시인지 확인한 뒤에만 격리 해제 (다르면 재등록·재승인) |
| **D** 유효하지 않은·다른 서비스 인증서 | 인증서 없음 · 평문 HTTP · 다른 CA(위조) · 서버 인증서를 클라이언트로 · **다른 서비스의 유효한 인증서**로 위장 · 같은 CA 의 다른 서비스가 남의 경로 호출 | TLS 핸드셰이크 차단 / 경로는 403 `mtls_peer_not_allowed` | 100178 서비스 위장 | 연결 거부, 경로 위반은 감사 기록(`svc:<CN>`) | `mtls-certs.sh rotate` 로 인증서 전체 교체 → 서비스 재시작 |
| **E** 감사 로그 위조 | (사본으로) ① 한 줄 수정 ② 한 줄 수정 + 뒤 해시 전부 재계산 | (위조 자체는 막는 대상이 아님 — 파일은 0640, DB audit_log·앵커는 수정·삭제 불가) | 100160 체인 손상, 100162 앵커 불일치 | 검사 결과를 감사 기록으로 남김. 앵커(DB, 추가만)는 위조자가 고칠 수 없음 | Wazuh 사본·DB audit_log 와 대조해 원본 복원, 운영자 확인 후 `audit_anchor_resets` 기록 |
| **F** 기존 공격 ①② | ① 상담 직원 전체 내보내기 ×3 ② 승인 외 file_id 바꿔치기 | ① 403 ×3 ② 403 `requested_file_not_approved` | 100110→100112, 100150, 100111 | 보안 사건, 3회 시 15분 자동 잠금, 총관리자 화면에서 계정 정지·자료 회수 | 잠금 자동 해제·총관리자 해제, 계정 복구 |

판정은 **응답·DB 상태·검사 결과**로 한다. Wazuh 경보는 탐지 증거이며, 경보만으로 차단 성공을 판정하지 않는다.

## 준비

- enforce 상태, mTLS 켬(`mtls-certs.sh enable` + composeArgs 에 `compose.mtls.yaml`), Wazuh 실행.
- 공격 ②·A·B·C 에는 승인 자료 1건이 필요하다 (../compare/README.md "1. 사전 준비").
- 공개 범위: 2차 시연은 `./infra/scripts/funnel.sh lab`(tailnet 전용)으로 한다. 회원 시험(A·B·C)은 팀원 PC에서 tailnet 주소로.

## 순서 (privacygate 폴더)

```bash
date '+%Y-%m-%dT%H:%M:%S%z'                       # since 시각 기록
```

1. **A** 회원 탭 Console 에 `hardening-console.js` 맨 위 `PG` 정의 + A 블록 실행 (`REPLAYS = 3` 이면 자동 잠금까지 — 그 뒤 B·C 전에 data_admin 이 잠금 해제)
2. **C** `./infra/scripts/hardening/file-tamper.sh tamper` → C 블록(`'tampered'`) → `file-tamper.sh restore` → C 블록(`'restored'`) → `file-tamper.sh release` → C 블록(`'released'`)
3. **B** 자료 주인(member_b) 탭에서 해당 항목 동의 철회 → 받는 회원 탭에서 B 블록
4. **F** `../compare/attack-console.js` 의 공격 ①(counselor_a 탭)·②(회원 탭)
5. **D·E·증거 수집** (D·E 는 collect 가 직접 실행)

```bash
./infra/scripts/hardening/collect-hardening.sh <since 시각>
python3 infra/scripts/hardening/make-hardening-report.py evidence/<시각>-hardening
```

`evidence/<시각>-hardening/hardening-report.md` 에 위 매트릭스와 같은 모양의 결과 표가 생긴다. D·E 만 따로 보려면 `./infra/scripts/mtls-check.sh`, `./infra/scripts/audit-tamper-lab.sh`.

## 파일

| 파일 | 역할 |
|---|---|
| `hardening-console.js` | 회원 탭 Console 코드 (A·B·C). 토큰 원문은 기록하지 않음 |
| `file-tamper.sh tamper\|restore\|release\|status` | C: 승인 파일 변조·복원·검증 후 격리 해제 |
| `../mtls-check.sh` | D: 호출자 고정 확인 (위장 인증서는 잠깐 transfer-api /tmp 에 넣었다 지움) |
| `../audit-tamper-lab.sh` | E: 감사 로그 사본으로 수정·재계산 위조 → 체인/앵커 검사 비교 |
| `collect-hardening.sh <since>` | 증거 수집 (감사·사건·잠금·토큰·격리·D·E·체인·Wazuh·브라우저 기록) |
| `make-hardening-report.py <폴더>` | 차단·탐지·대응·복구 표 생성 |

## 끝나면

- C 를 `release` 까지 했는지 `file-tamper.sh status` 로 확인 (격리 남아 있으면 그 자료는 계속 거부된다).
- B 로 철회한 동의는 그대로 둬도 된다 (시험 기록). 다시 쓰려면 재동의·재승인.
- 잠금은 15분 뒤 자동 해제. 시연 기록 정리는 `reset-test-data.sh apply-keep`.
