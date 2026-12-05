#!/usr/bin/env bash
# 서비스 간 mTLS 인증서 만들기. Git 에 넣지 않는다 (infra/secrets 는 .gitignore).
#   ./infra/scripts/mtls-certs.sh          # 없으면 만든다 (있으면 그대로)
#   ./infra/scripts/mtls-certs.sh rotate   # CA·인증서 전부 새로 만든다 (키 교체·구성 변경 시) → 이후 서비스 재시작
#   ./infra/scripts/mtls-certs.sh enable   # 보조 스크립트(reset·비교 시연 등)가 compose.mtls.yaml 을 함께 쓰도록 표시
#   ./infra/scripts/mtls-certs.sh disable  # 표시 해제 (mTLS 끔)
#
# 호출자 고정 (2차): "CA 가 서명했으면 누구든 통과" 를 없앤다.
#   server-ca               → internal-api·transfer-api 의 '서버' 인증서 (EKU serverAuth, SAN=서비스 이름만)
#   client-ca-internal-api  → internal-api 에 들어갈 수 있는 '클라이언트' 인증서: internal-web, transfer-api
#   client-ca-transfer-api  → transfer-api 에 들어갈 수 있는 '클라이언트' 인증서: internal-api, external-api
#   ⇒ external-api 인증서는 internal-api 연결 단계(TLS)에서 거부된다. 서버 인증서를 클라이언트로 써도 거부된다.
#   ⇒ 같은 CA 안의 두 호출자(예: internal-api·external-api)는 앱에서 인증서 CN 으로 허용 경로를 나눈다 (mtls_server.py).
# 유효기간: CA 2년, 서비스 인증서 1년. localhost SAN 은 넣지 않는다.
# 파일 권한: 상위 폴더 700, 인증서·서비스 키 644 (컨테이너 앱 계정이 읽음), CA 개인키 600 (컨테이너에 넣지 않음).
set -euo pipefail
cd "$(dirname "$0")/../.."
DIR=infra/secrets/mtls
CAS="server-ca client-ca-internal-api client-ca-transfer-api"
# 이름  종류  서명 CA
CERTS="internal-api:server:server-ca
transfer-api:server:server-ca
internal-web:client:client-ca-internal-api
transfer-api:client:client-ca-internal-api
internal-api:client:client-ca-transfer-api
external-api:client:client-ca-transfer-api"

show() {
  for line in $CERTS; do
    IFS=: read -r s kind ca <<<"$line"
    printf '  %-26s ' "$s.$kind ($ca)"
    openssl x509 -in "$DIR/$s.$kind.pem" -noout -enddate
  done
}

case "${1:-}" in
  enable)  [ -f "$DIR/server-ca.pem" ] || { echo "먼저 인증서를 만드세요: $0"; exit 1; }
           touch "$DIR/enabled"; echo "mTLS 표시 켬 (composeArgs 에도 -f ../privacygate/compose.mtls.yaml 추가)"; exit 0 ;;
  disable) rm -f "$DIR/enabled"; echo "mTLS 표시 끔 (composeArgs 에서도 compose.mtls.yaml 빼기)"; exit 0 ;;
  show)    show; exit 0 ;;
esac
was_on=0; [ -f "$DIR/enabled" ] && was_on=1
if [ "${1:-}" = "rotate" ]; then
  echo "기존 mTLS 인증서를 지우고 새로 만듭니다."
  rm -rf "$DIR"
elif [ -f "$DIR/server-ca.pem" ]; then
  echo "이미 있습니다: $DIR (새로 만들려면: $0 rotate)"; show; exit 0
elif [ -f "$DIR/ca.pem" ]; then
  echo "이전 구성(CA 1개)입니다. 호출자 고정 구성으로 바꾸려면: $0 rotate"; exit 1
fi
mkdir -p "$DIR"; chmod 700 infra/secrets "$DIR"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

# macOS 기본 openssl(LibreSSL)에서도 되도록 -addext 대신 설정 파일을 쓴다
for ca in $CAS; do
  cat > "$TMP/$ca.cnf" <<CNF
[req]
distinguished_name=dn
x509_extensions=v3_ca
prompt=no
[dn]
CN=PrivacyGate $ca
OU=privacygate-mtls
[v3_ca]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
CNF
  openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 730 -config "$TMP/$ca.cnf" \
    -keyout "$DIR/$ca.key" -out "$DIR/$ca.pem" 2>/dev/null
  chmod 600 "$DIR/$ca.key"; chmod 644 "$DIR/$ca.pem"
  echo "  $ca 생성"
done

for line in $CERTS; do
  IFS=: read -r s kind ca <<<"$line"
  if [ "$kind" = server ]; then
    eku=serverAuth; san="subjectAltName=DNS:$s"
  else
    eku=clientAuth; san="subjectAltName=URI:privacygate://service/$s"
  fi
  cat > "$TMP/$s.$kind.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=$eku
$san
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EXT
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$s/OU=privacygate-$kind" \
    -keyout "$DIR/$s.$kind.key" -out "$TMP/$s.$kind.csr" 2>/dev/null
  openssl x509 -req -in "$TMP/$s.$kind.csr" -CA "$DIR/$ca.pem" -CAkey "$DIR/$ca.key" \
    -CAserial "$TMP/$ca.srl" -CAcreateserial -days 365 -sha256 \
    -extfile "$TMP/$s.$kind.ext" -out "$DIR/$s.$kind.pem" 2>/dev/null
  chmod 644 "$DIR/$s.$kind.key" "$DIR/$s.$kind.pem"
  echo "  $s.$kind ← $ca"
done
[ "$was_on" = 1 ] && touch "$DIR/enabled"
echo "완료: $DIR  (mTLS 를 켜려면: $0 enable, composeArgs 에 -f ../privacygate/compose.mtls.yaml 추가)"
