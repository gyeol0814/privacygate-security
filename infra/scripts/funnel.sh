#!/bin/bash
# Tailscale Funnel 공개/중지 (컴퓨터 1 = Mac 에서 실행). 자세한 순서는 infra/funnel/README.md
#
#   ./infra/scripts/funnel.sh urls     .env 에 넣을 주소 4개 출력
#   ./infra/scripts/funnel.sh up       공개 시작 (인터넷: 회원 화면·회원 로그인 / tailnet 전용: 직원 화면·Keycloak 관리·Wazuh)
#   ./infra/scripts/funnel.sh status   현재 공개 상태
#   ./infra/scripts/funnel.sh lab      baseline 시연용: 같은 주소를 tailnet 전용으로만 (인터넷 공개 없음)
#   ./infra/scripts/funnel.sh public   인터넷 공개 중이면 종료 코드 0 (run-mode.sh 가 baseline 전에 확인)
#   ./infra/scripts/funnel.sh down     모두 중지 (시연이 끝나면 반드시)
#
# 안전장치: baseline(취약 비교 버전)은 인터넷에 공개하지 않는다.
#   run-mode.sh baseline 은 Funnel 이 켜져 있으면 거부하고, funnel.sh up 은 baseline 으로 도는 서비스가 있으면 거부한다.
#
# 공개 범위
#   인터넷(Funnel)  :443  → 127.0.0.1:8090 external-web (회원 화면)
#                   :8443 → 127.0.0.1:8088 auth-gateway → Keycloak /realms/matchmaking, /resources 만
#   tailnet(serve)  :8080 → 127.0.0.1:8080 internal-web (직원 화면)
#                   :8081 → 127.0.0.1:8081 Keycloak 관리자 화면
#                   :8444 → 127.0.0.1:8444 Wazuh 대시보드 (Wazuh 를 켰을 때)
set -euo pipefail

TS="${TAILSCALE:-}"
if [ -z "$TS" ]; then
  if command -v tailscale >/dev/null 2>&1; then TS=tailscale
  elif [ -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ]; then TS=/Applications/Tailscale.app/Contents/MacOS/Tailscale
  else echo "tailscale 명령을 찾지 못했습니다. Tailscale 을 설치하고 로그인하세요." >&2; exit 1; fi
fi

host() {
  "$TS" status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))'
}

# 인터넷(Funnel) 공개 여부: JSON 의 AllowFunnel 이 하나라도 true 면 공개 중
public_now() {
  local js rc
  js=$("$TS" funnel status --json 2>/dev/null || true)
  printf '%s' "$js" | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except ValueError: sys.exit(2)
sys.exit(0 if any((d.get("AllowFunnel") or {}).values()) else 1)' && return 0 || rc=$?
  [ "$rc" = 1 ] && return 1
  # JSON 을 못 읽으면 글자 출력으로 판단 ("Funnel on")
  "$TS" funnel status 2>/dev/null | grep -qi "funnel on"
}

# Compose 파일이나 현재 셸 설정 대신 실행 중인 컨테이너를 확인한다.
require_no_baseline() {
  local containers id service package_dir
  package_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../src" && pwd) || return 1
  containers=$(docker ps --filter label=com.docker.compose.service \
    --format '{{.ID}} {{.Label "com.docker.compose.service"}}') || return 1
  while read -r id service; do
    case "$service" in internal-api|transfer-api|external-api) ;; *) continue ;; esac
    # 다른 환경변수는 출력하지 않고 모드 값만 구조화해서 앱과 같은 함수로 판정한다.
    if ! docker inspect --format '{{range .Config.Env}}{{if eq (index (split . "=") 0) "GATE_MODE"}}{{println (json .)}}{{end}}{{end}}' "$id" |
      PYTHONPATH="$package_dir" python3 -c '
import json
import sys
from privacygate.gate_mode import is_baseline

entries = [json.loads(line) for line in sys.stdin if line.strip()]
env = dict(entry.split("=", 1) for entry in entries)
try:
    safe = len(entries) <= 1 and not is_baseline(env)
except RuntimeError:
    safe = False
sys.exit(0 if safe else 1)
'; then
      echo "$service: 공개 가능한 보안 모드를 확인하지 못했습니다." >&2
      return 1
    fi
  done <<< "$containers"
}

case "${1:-}" in
  urls)
    h=$(host)
    cat <<EOF
# privacygate/.env 에 아래 4줄을 넣거나 바꾸세요 (값은 공유하지 않아도 되는 공개 주소)
KC_PUBLIC_URL=https://$h:8443
KC_ADMIN_URL=https://$h:8081
INTERNAL_BASE_URL=https://$h:8080
EXTERNAL_BASE_URL=https://$h
EOF
    ;;
  up)
    if ! require_no_baseline; then
      echo "⛔ baseline 서비스가 없음을 확인할 수 없어 인터넷 공개를 거부합니다." >&2
      echo "   먼저 ./infra/scripts/compare/run-mode.sh enforce, 또는 tailnet 전용으로: $0 lab" >&2
      exit 1
    fi
    h=$(host)
    # 인터넷 공개 (Funnel 은 443·8443·10000 만 가능)
    "$TS" funnel --bg --https=443  https+insecure://127.0.0.1:8090
    "$TS" funnel --bg --https=8443 http://127.0.0.1:8088
    # tailnet 전용 (Tailscale 에 로그인한 팀원 기기만)
    "$TS" serve  --bg --https=8080 https+insecure://127.0.0.1:8080
    "$TS" serve  --bg --https=8081 https+insecure://127.0.0.1:8081
    "$TS" serve  --bg --https=8444 https+insecure://127.0.0.1:8444
    echo
    echo "인터넷 공개   회원 화면   https://$h"
    echo "             회원 로그인 https://$h:8443/realms/matchmaking/"
    echo "tailnet 전용  직원 화면   https://$h:8080"
    echo "             Keycloak 관리 https://$h:8081/admin/"
    echo "             Wazuh       https://$h:8444"
    echo
    "$TS" funnel status
    ;;
  status)
    "$TS" funnel status
    ;;
  lab)
    # 인터넷 공개를 모두 끄고, 같은 포트를 tailnet 전용(serve)으로만 연다 → 주소(.env)는 그대로, 팀원 기기만 접속
    "$TS" funnel reset || true
    "$TS" serve reset || true
    "$TS" serve --bg --https=443  https+insecure://127.0.0.1:8090
    "$TS" serve --bg --https=8443 http://127.0.0.1:8088
    "$TS" serve --bg --https=8080 https+insecure://127.0.0.1:8080
    "$TS" serve --bg --https=8081 https+insecure://127.0.0.1:8081
    "$TS" serve --bg --https=8444 https+insecure://127.0.0.1:8444
    echo "tailnet 전용으로 열었습니다 (인터넷 공개 없음). baseline 시연은 Tailscale 에 로그인한 팀원 기기에서만."
    if public_now; then echo "⚠️  아직 Funnel 이 켜져 있습니다: $TS funnel status 확인" >&2; exit 1; fi
    ;;
  public)
    public_now
    ;;
  down)
    "$TS" funnel reset || true
    "$TS" serve reset || true
    echo "Funnel·serve 를 모두 껐습니다. (Docker 서비스는 그대로)"
    ;;
  *)
    sed -n '2,10p' "$0"; exit 1 ;;
esac
