#!/usr/bin/env sh
# ==============================================================================
# Device Approval Manager — Home Assistant Terminal CLI (dam-cli.sh)
# Works directly inside the Home Assistant "Terminal & SSH" Add-on!
# Uses only standard POSIX sh, curl, and openssl (HMAC-SHA256 + Timestamp + Nonce).
#
# Usage from HA Terminal:
#   sh /addon_configs/local_device_approval_gateway/dam-cli.sh list
#   sh /addon_configs/local_device_approval_gateway/dam-cli.sh approve-first-pending
#   sh /addon_configs/local_device_approval_gateway/dam-cli.sh approve dev_<id>
#   sh /addon_configs/local_device_approval_gateway/dam-cli.sh reject  dev_<id>
#   sh /addon_configs/local_device_approval_gateway/dam-cli.sh revoke  dev_<id>
# ==============================================================================
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SECRET_FILE="${DAM_SECRET_FILE:-${SCRIPT_DIR}/.cli_secret}"
GATEWAY_URL="${DAM_CONTROL_URL:-}"

if [ -z "${GATEWAY_URL}" ]; then
  if [ -f "${SCRIPT_DIR}/.cli_url" ]; then
    GATEWAY_URL="$(cat "${SCRIPT_DIR}/.cli_url")"
  else
    GATEWAY_URL="http://local-device-approval-gateway:8098"
  fi
fi

if [ ! -f "${SECRET_FILE}" ]; then
  echo "Error: Control API secret file not found at ${SECRET_FILE}" >&2
  echo "Ensure the Device Approval Security Gateway Add-on is running, or set DAM_SECRET_FILE." >&2
  exit 1
fi

API_SECRET="$(tr -d '\r\n' < "${SECRET_FILE}")"

usage() {
  cat <<EOF
Device Approval Manager — Home Assistant Terminal CLI

Commands:
  list                     List all pending, approved, and blocked devices
  approve-first-pending    Safely approve your VERY FIRST device (requires 0 approved & 1 pending)
  approve <device_id>      Approve a specific device permanently (e.g. dev_...)
  reject  <device_id>      Reject and block a pending device
  revoke  <device_id>      Immediately revoke an approved device and close its WebSockets
EOF
}

signed_request() {
  METHOD="$1"
  PATH_QS="$2"
  BODY="${3:-}"

  TS="$(date +%s)"
  NONCE="$(openssl rand -hex 16)"

  if [ -n "${BODY}" ]; then
    BODY_SHA="$(printf '%s' "${BODY}" | openssl dgst -sha256 | awk '{print $NF}')"
  else
    BODY_SHA="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  fi

  CANONICAL="$(printf '%s\n%s\n%s\n%s\n%s' "${METHOD}" "${PATH_QS}" "${TS}" "${NONCE}" "${BODY_SHA}")"
  SIG="$(printf '%s' "${CANONICAL}" | openssl dgst -sha256 -hmac "${API_SECRET}" | awk '{print $NF}')"

  if [ -n "${BODY}" ]; then
    curl -sS -X "${METHOD}" "${GATEWAY_URL}${PATH_QS}" \
      -H "X-DAM-Timestamp: ${TS}" \
      -H "X-DAM-Nonce: ${NONCE}" \
      -H "X-DAM-Signature: ${SIG}" \
      -H "Content-Type: application/json" \
      --data "${BODY}"
  else
    curl -sS -X "${METHOD}" "${GATEWAY_URL}${PATH_QS}" \
      -H "X-DAM-Timestamp: ${TS}" \
      -H "X-DAM-Nonce: ${NONCE}" \
      -H "X-DAM-Signature: ${SIG}"
  fi
}

pretty_print() {
  if command -v jq >/dev/null 2>&1; then
    jq .
  else
    cat
    echo ""
  fi
}

CMD="${1:-}"
ARG_ID="${2:-}"

case "${CMD}" in
  list)
    RAW="$(signed_request "GET" "/internal/api/devices")"
    if command -v jq >/dev/null 2>&1; then
      printf '%s' "${RAW}" | jq -r '
        if (.devices | length) == 0 then
          "No devices recorded yet."
        else
          (["STATUS","DEVICE_ID","NAME","LAST_IP","LAST_SEEN"] | @tsv),
          (.devices[] | [.status, .device_id, .device_name, .last_ip, .last_seen] | @tsv)
        end
      '
    else
      printf '%s\n' "${RAW}"
    fi
    ;;
  approve-first-pending)
    signed_request "POST" "/internal/api/devices/bootstrap_first" '{"actor":"ha_terminal_bootstrap"}' | pretty_print
    ;;
  approve|reject|revoke)
    if [ -z "${ARG_ID}" ]; then
      echo "Error: Missing <device_id>. Run '$0 list' first to see device IDs." >&2
      exit 2
    fi
    signed_request "POST" "/internal/api/devices/${ARG_ID}/${CMD}" '{"actor":"ha_terminal_cli"}' | pretty_print
    ;;
  *)
    usage
    exit 1
    ;;
esac
