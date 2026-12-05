#!/usr/bin/env bash
# 서비스 간 mTLS·호출자 고정 확인 (compose.mtls.yaml 을 켠 상태). 시나리오 D(유효하지 않은 서비스 인증서) 증거로 쓴다.
#   ./infra/scripts/mtls-check.sh            # 결과 출력
#   ./infra/scripts/mtls-check.sh > evidence/...txt  (collect 스크립트가 저장)
# 확인 내용:
#   ① 정상 호출자 + 자기 인증서 → 통과 (그 다음은 서비스 토큰 검사)
#   ② 인증서 없음·평문 HTTP·서버 인증서를 클라이언트로·다른 CA(위조) 인증서 → TLS 단계 차단
#   ③ 다른 서비스의 '유효한' 인증서 (external-api 인증서로 internal-api 접속 = 위장) → TLS 단계 차단
#   ④ 같은 CA 의 다른 호출자가 남의 경로 호출 (internal-api 가 external-api 전용 경로 등) → 앱 단계 403
# ③ 은 시험용으로 external-api 인증서·위조 인증서를 잠깐 transfer-api 컨테이너 /tmp 에 넣었다가 지운다. 키 내용은 출력하지 않는다.
set -euo pipefail
source "$(dirname "$0")/compare/_compose.sh"
PY="$PG_ROOT/infra/scripts/mtls-check.py"
DIR="$PG_ROOT/infra/secrets/mtls"
[ -f "$DIR/server-ca.pem" ] || { echo "호출자 고정 구성 인증서가 없습니다: ./infra/scripts/mtls-certs.sh rotate"; exit 1; }
[ -f "$DIR/enabled" ] || { echo "mTLS 표시가 꺼져 있습니다: ./infra/scripts/mtls-certs.sh enable 후 up -d"; exit 1; }

TMP=$(mktemp -d); trap 'rm -rf "$TMP"; pg_compose exec -T -u 0 transfer-api rm -rf /tmp/mtls-probe >/dev/null 2>&1 || true' EXIT
mkdir "$TMP/mtls-probe"
cp "$DIR/external-api.client.pem" "$DIR/external-api.client.key" "$TMP/mtls-probe/"
# 위조: 다른 CA 가 서명한 CN=transfer-api 인증서
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=rogue-ca" -keyout "$TMP/rogue-ca.key" -out "$TMP/rogue-ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=transfer-api/OU=privacygate-client" -keyout "$TMP/mtls-probe/rogue.key" -out "$TMP/rogue.csr" 2>/dev/null
openssl x509 -req -in "$TMP/rogue.csr" -CA "$TMP/rogue-ca.pem" -CAkey "$TMP/rogue-ca.key" -set_serial 1 -days 1 -out "$TMP/mtls-probe/rogue.pem" 2>/dev/null
chmod 755 "$TMP/mtls-probe"; chmod 644 "$TMP/mtls-probe/"*
# docker compose cp 는 버전에 따라 폴더 복사가 실패한다 → tar 로 흘려 넣는다
tar -C "$TMP" -cf - mtls-probe | pg_compose exec -T -u 0 transfer-api sh -c 'rm -rf /tmp/mtls-probe; tar -C /tmp -xf - && chmod -R a+rX /tmp/mtls-probe' 

T=https://transfer-api:8000; I=https://internal-api:8000
run() { local svc=$1 plan=$2; pg_compose exec -T "$svc" python - "$plan" < "$PY" || fails=$((fails+1)); }
fails=0

echo "== external-api 에서 (정상 대상: transfer-api /api/internal/*)"
run external-api '[
 {"label":"자기 인증서 → transfer-api /health","url":"'$T'/health","cert":"own","expect":"pass"},
 {"label":"자기 인증서 → transfer-api 반출 요청(internal-api 전용 경로)","url":"'$T'/api/export-requests","method":"POST","cert":"own","expect":"peer"},
 {"label":"인증서 없이 → transfer-api","url":"'$T'/health","expect":"tls"},
 {"label":"평문 HTTP → transfer-api","url":"http://transfer-api:8000/health","expect":"tls"},
 {"label":"자기 인증서 → internal-api","url":"'$I'/health","cert":"own","expect":"tls"}]'

echo "== internal-api 에서 (정상 대상: transfer-api 반출·승인 경로)"
run internal-api '[
 {"label":"자기 인증서 → transfer-api /health","url":"'$T'/health","cert":"own","expect":"pass"},
 {"label":"자기 인증서 → transfer-api 반출 요청","url":"'$T'/api/export-requests","method":"POST","cert":"own","expect":"pass"},
 {"label":"자기 인증서 → transfer-api 회원 제공 조회(external-api 전용 경로)","url":"'$T'/api/internal/delivery-queries","method":"POST","cert":"own","expect":"peer"},
 {"label":"서버 인증서를 클라이언트로 → transfer-api","url":"'$T'/health","cert":"/run/secrets/mtls_internal_api_server_cert","key":"/run/secrets/mtls_internal_api_server_key","expect":"tls"}]'

echo "== transfer-api 에서 (정상 대상: internal-api /api/internal/*)"
run transfer-api '[
 {"label":"자기 인증서 → internal-api /health","url":"'$I'/health","cert":"own","expect":"pass"},
 {"label":"자기 인증서 → internal-api 회원 보안 이벤트","url":"'$I'/api/internal/security-events","method":"POST","cert":"own","expect":"pass"},
 {"label":"자기 인증서 → internal-api 직원 API(internal-web 전용 경로)","url":"'$I'/api/members","cert":"own","expect":"peer"},
 {"label":"서버 인증서를 클라이언트로 → internal-api","url":"'$I'/health","cert":"/run/secrets/mtls_transfer_api_server_cert","key":"/run/secrets/mtls_transfer_api_server_key","expect":"tls"},
 {"label":"external-api 의 유효한 인증서로 위장 → internal-api","url":"'$I'/health","cert":"/tmp/mtls-probe/external-api.client.pem","key":"/tmp/mtls-probe/external-api.client.key","expect":"tls"},
 {"label":"다른 CA 가 서명한 CN=transfer-api 인증서 → internal-api","url":"'$I'/health","cert":"/tmp/mtls-probe/rogue.pem","key":"/tmp/mtls-probe/rogue.key","expect":"tls"}]'

echo "결과: $([ $fails = 0 ] && echo '정상 — 정해진 호출자·경로만 연결' || echo "확인 필요 ($fails 곳)")"
[ $fails = 0 ]
