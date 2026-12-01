# Device Approval Security Gateway Add-on

This add-on runs the **Device Approval Security Gateway** in front of Home Assistant Core. Every HTTP request and WebSocket upgrade is inspected and verified cryptographically before any traffic reaches Home Assistant.

## Key Ports

- **`8099/tcp`**: Primary HTTP reverse-proxy listener. Point your **Cloudflare Tunnel** (`cloudflared`) to `http://<addon-hostname>:8099` or `http://127.0.0.1:8099`.
- **`8443/tcp`**: Optional HTTPS + ECDSA P-256 Mutual TLS (`mTLS`) listener for local LAN browsers and native Home Assistant Companion App `.p12` client certificates.
- **`8098/tcp`**: Internal Control API used by the `device_approval_manager` Home Assistant Custom Integration. Authenticated using HMAC-SHA256 + strict timestamp (`±60s`) + single-use cryptographic nonces.

## First-Run Control API Secret

If `control_api_secret` is left empty in the Add-on configuration, the gateway automatically generates a persistent 256-bit secret in `/data/secrets.json` (`0600` permissions) and prints instructions in the startup log on first boot so you can paste it into the **Device Approval Manager** Custom Integration setup dialog. For best security, set a strong `control_api_secret` explicitly in the Add-on **Configuration** tab.

## Approving Devices from the Home Assistant Terminal (`Terminal & SSH`)

This add-on maps `addon_config:rw` and automatically generates `/addon_configs/local_device_approval_gateway/dam-cli.sh`. From the official Home Assistant **Terminal & SSH** add-on, you can list, bootstrap, approve, reject, or revoke devices at any time:

```sh
sh /addon_configs/local_device_approval_gateway/dam-cli.sh list
sh /addon_configs/local_device_approval_gateway/dam-cli.sh approve-first-pending
sh /addon_configs/local_device_approval_gateway/dam-cli.sh approve dev_<device_id>
sh /addon_configs/local_device_approval_gateway/dam-cli.sh reject  dev_<device_id>
sh /addon_configs/local_device_approval_gateway/dam-cli.sh revoke  dev_<device_id>
```

See the root `README.md` for complete manual installation, Home Assistant `server_host` network isolation, and Cloudflare Tunnel setup steps.
