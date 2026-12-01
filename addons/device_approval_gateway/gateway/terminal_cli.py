"""Auto-provisions the Home Assistant Terminal CLI (`dam-cli.sh`) into `/config` (`addon_config`).

When the Add-on maps `addon_config:rw`, Supervisor exposes `/config` inside the
official Home Assistant "Terminal & SSH" add-on at:
  /addon_configs/local_device_approval_gateway/dam-cli.sh
(or `/addon_configs/<repo>_device_approval_gateway/dam-cli.sh`).
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

_LOGGER = logging.getLogger(__name__)

DAM_CLI_SHELL_SCRIPT = """#!/usr/bin/env sh
# Device Approval Manager — Home Assistant Terminal CLI
# Usage:
#   sh /addon_configs/local_device_approval_gateway/dam-cli.sh list
#   sh /addon_configs/local_device_approval_gateway/dam-cli.sh approve-first-pending
#   sh /addon_configs/local_device_approval_gateway/dam-cli.sh approve dev_<id>
#   sh /addon_configs/local_device_approval_gateway/dam-cli.sh reject  dev_<id>
#   sh /addon_configs/local_device_approval_gateway/dam-cli.sh revoke  dev_<id>
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SECRET_FILE="${DAM_SECRET_FILE:-${SCRIPT_DIR}/.cli_secret}"
GATEWAY_URL="${DAM_CONTROL_URL:-}"

if [ -z "${GATEWAY_URL}" ]; then
  if [ -f "${SCRIPT_DIR}/.cli_url" ]; then
    GATEWAY_URL="$(tr -d '\\r\\n' < "${SCRIPT_DIR}/.cli_url")"
  else
    GATEWAY_URL="http://local-device-approval-gateway:8098"
  fi
fi

if [ ! -f "${SECRET_FILE}" ]; then
  echo "Error: Secret file not found at ${SECRET_FILE}" >&2
  exit 1
fi

API_SECRET="$(tr -d '\\r\\n' < "${SECRET_FILE}")"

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

  CANONICAL="$(printf '%s\\n%s\\n%s\\n%s\\n%s' "${METHOD}" "${PATH_QS}" "${TS}" "${NONCE}" "${BODY_SHA}")"
  SIG="$(printf '%s' "${CANONICAL}" | openssl dgst -sha256 -hmac "${API_SECRET}" | awk '{print $NF}')"

  if [ -n "${BODY}" ]; then
    curl -sS -X "${METHOD}" "${GATEWAY_URL}${PATH_QS}" \\
      -H "X-DAM-Timestamp: ${TS}" \\
      -H "X-DAM-Nonce: ${NONCE}" \\
      -H "X-DAM-Signature: ${SIG}" \\
      -H "Content-Type: application/json" \\
      --data "${BODY}"
  else
    curl -sS -X "${METHOD}" "${GATEWAY_URL}${PATH_QS}" \\
      -H "X-DAM-Timestamp: ${TS}" \\
      -H "X-DAM-Nonce: ${NONCE}" \\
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
      printf '%s\\n' "${RAW}"
    fi
    ;;
  approve-first-pending)
    signed_request "POST" "/internal/api/devices/bootstrap_first" '{"actor":"ha_terminal_bootstrap"}' | pretty_print
    ;;
  approve|reject|revoke)
    if [ -z "${ARG_ID}" ]; then
      echo "Error: Missing <device_id>. Run '$0 list' first." >&2
      exit 2
    fi
    signed_request "POST" "/internal/api/devices/${ARG_ID}/${CMD}" '{"actor":"ha_terminal_cli"}' | pretty_print
    ;;
  *)
    echo "Usage: $0 {list|approve-first-pending|approve <dev_id>|reject <dev_id>|revoke <dev_id>}" >&2
    exit 1
    ;;
esac
"""


def provision_ha_terminal_cli(
    *,
    addon_config_dir: Path | None,
    control_api_secret: str,
    control_port: int,
    addon_hostname: str = "",
) -> Path | None:
    """Write `dam-cli.sh`, `.cli_secret` (0600), and `.cli_url` into `/config` (`addon_config`)."""
    if addon_config_dir is None:
        return None
    try:
        addon_config_dir.mkdir(parents=True, exist_ok=True)
        script_path = addon_config_dir / "dam-cli.sh"
        secret_path = addon_config_dir / ".cli_secret"
        url_path = addon_config_dir / ".cli_url"

        host = addon_hostname.strip() or os.environ.get("HOSTNAME", "").strip() or "local-device-approval-gateway"
        url_path.write_text(f"http://{host}:{control_port}\n", encoding="utf-8")

        secret_path.write_text(control_api_secret, encoding="utf-8")
        try:
            os.chmod(secret_path, 0o600)
        except OSError:
            pass

        script_path.write_text(DAM_CLI_SHELL_SCRIPT, encoding="utf-8", newline="\n")
        try:
            os.chmod(script_path, 0o700)
        except OSError:
            pass

        _LOGGER.info("Provisioned HA Terminal CLI at %s", script_path)
        return script_path
    except OSError as err:
        _LOGGER.warning("Could not provision HA Terminal CLI in %s: %s", addon_config_dir, err)
        return None
