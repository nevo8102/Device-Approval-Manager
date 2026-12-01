# Device Approval Manager for Home Assistant

A complete, fail-closed **Home Assistant Add-on + Custom Integration** security system requiring manual administrator approval and cryptographic device credentials before any browser or mobile device can reach Home Assistant.

> **Manual Control Guarantee:** Nothing in this project connects to your Home Assistant instance, modifies your `configuration.yaml`, alters Cloudflare settings, or deploys automatically. Follow the manual steps below when you are ready.

---

## Project Layout

```text
device_approval_manager/
├── ARCHITECTURE.md                            # Threat model, Cloudflare & Companion App analysis
├── README.md                                  # Step-by-step manual installation & operations guide
├── configuration.yaml.example                 # Example HA http config to block LAN IP bypass
├── repository.yaml                            # Local/Git Add-on repository manifest
├── addons/
│   └── device_approval_gateway/               # Home Assistant Add-on (Python Security Gateway)
│       ├── config.yaml
│       ├── build.yaml
│       ├── Dockerfile
│       ├── requirements.txt
│       ├── run.sh
│       └── gateway/                           # Async reverse proxy, PKI, crypto, SQLite & Control API
├── custom_components/
│   └── device_approval_manager/               # Home Assistant Custom Integration + Sidebar Panel
│       ├── manifest.json
│       ├── __init__.py
│       ├── config_flow.py
│       ├── api_client.py
│       ├── coordinator.py
│       ├── views.py
│       ├── sensor.py
│       ├── services.yaml
│       └── frontend/device-approval-panel.js  # Admin-only "Device Approval" sidebar UI
└── tests/                                     # Offline automated security & end-to-end test suite
```

---

## Manual Installation Guide (Step-by-Step)

Follow this exact sequence so you approve your primary administrator browser **before** closing direct port `8123` access.

### Step 1: Copy the Security Gateway Add-on (Home Assistant OS / Supervised)

1. Connect to your Home Assistant `/addons` folder (via Samba, SFTP, or SSH).
2. Create `/addons/device_approval_gateway/` and copy the entire contents of `addons/device_approval_gateway/` into it.
3. In Home Assistant, navigate to **Settings -> Add-ons -> Add-on Store**, click the top-right `⋮` menu, and click **Check for updates** (or refresh).
4. Open **Device Approval Security Gateway** under **Local add-ons** and click **Install**.
5. Open the **Configuration** tab of the Add-on and set:
   - `upstream_ha_url`: `http://homeassistant:8123`
   - `control_api_secret`: Generate a strong secret (`>= 24` characters, e.g. `openssl rand -base64 32`) and save a copy for Step 2.
   - `base_domain`: Your external domain (e.g. `ha.yourdomain.com`) if using Cloudflare Tunnel.
   - `trusted_downstream_proxies`: Include `127.0.0.1/32`, `172.30.32.0/23`, and the IP/subnet of your `cloudflared` container if running externally.
6. Start the Add-on and check the **Log** tab to confirm `Device Approval Security Gateway running`.

### Step 2: Install the Custom Integration & Admin Sidebar Panel

1. Copy `custom_components/device_approval_manager/` into your Home Assistant `/config/custom_components/device_approval_manager/` directory.
2. Restart Home Assistant Core (**Developer Tools -> YAML -> Restart**).
3. Go to **Settings -> Devices & Services -> + Add Integration** and search for **Device Approval Manager**.
4. Enter:
   - **Gateway Control API URL**: `http://local-device-approval-gateway:8098` (or `http://127.0.0.1:8098` if running on host network; verify the Add-on hostname shown on the Add-on Info card).
   - **Control API HMAC Secret**: The exact secret you set in Step 1.
   - **Actionable Push Notification Service**: `notify.notify` (or a specific admin phone service such as `notify.mobile_app_admin_iphone`).
5. Confirm that **Device Approval** (`mdi:shield-lock`) now appears in your Home Assistant sidebar (visible **only** to Administrator accounts).

### Step 3: Approve Your First Administrator Device (Two Safe Options)

#### Option A — Directly from the Home Assistant Terminal (`Terminal & SSH` Add-on)
When the Gateway Add-on starts, it automatically provisions `dam-cli.sh` inside `/addon_configs/local_device_approval_gateway/` (using standard `sh` + `curl` + `openssl` HMAC-SHA256 signing):

1. Open `http://<your-ha-lan-ip>:8099` (or your Cloudflare Tunnel URL) in your browser so you see the **Pending Administrator Approval** screen (`dev_...`).
2. Open the **Terminal & SSH** add-on in Home Assistant (or SSH in) and run:
   ```sh
   # Approve your very first pending device in one command (only runs if 0 approved & 1 pending):
   sh /addon_configs/local_device_approval_gateway/dam-cli.sh approve-first-pending

   # Or inspect and approve/reject/revoke ANY device at any time:
   sh /addon_configs/local_device_approval_gateway/dam-cli.sh list
   sh /addon_configs/local_device_approval_gateway/dam-cli.sh approve dev_<device_id>
   sh /addon_configs/local_device_approval_gateway/dam-cli.sh reject  dev_<device_id>
   sh /addon_configs/local_device_approval_gateway/dam-cli.sh revoke  dev_<device_id>
   ```
3. Your waiting browser automatically unlocks and loads Home Assistant within 4 seconds!

#### Option B — From the Home Assistant Sidebar Panel (Before Closing Port `8123`)
1. Open a new browser tab to `http://<your-ha-lan-ip>:8099` (or `https://<your-ha-lan-ip>:8443`) so it registers as **Pending**.
2. In your existing `:8123` Home Assistant session, open **Device Approval** from the sidebar and click **Approve Permanently**.

### Step 4: Seal Direct LAN Access (`:8123`) — Why Closing Port `8123` Is Mandatory

**Why close port `8123` on LAN?**
Home Assistant listens on `0.0.0.0:8123` by default. If you leave port `8123` open on your local network (`192.168.x.x:8123`), anyone on your Wi-Fi/LAN — a guest phone, a compromised IoT device, or malware on a home PC — can simply visit `http://<ha-lan-ip>:8123` directly and **completely bypass** the Security Gateway (`:8099`/`:8443`)! Binding `server_host` strictly to `127.0.0.1` and `172.30.32.1` (the internal Supervisor/Add-on Docker bridge) closes `8123` on your Wi-Fi/Ethernet card while keeping Supervisor and the Security Gateway working normally, guaranteeing **every** access path (LAN and Cloudflare Tunnel) goes through Device Approval.

Once your administrator device works through the Security Gateway:

1. Review `configuration.yaml.example` and merge the `http:` settings into `/config/configuration.yaml`:
   ```yaml
   http:
     server_host:
       - 127.0.0.1
       - 172.30.32.1
     server_port: 8123
     use_x_forwarded_for: true
     trusted_proxies:
       - 127.0.0.1
       - 172.30.32.0/23
   ```
2. Validate your configuration (**Developer Tools -> YAML -> Check Configuration**) and restart Home Assistant.
3. Verify from another LAN device that `http://<your-ha-lan-ip>:8123` is **refused**, while `http://<your-ha-lan-ip>:8099` / `https://<your-ha-lan-ip>:8443` enforces Device Approval.

---

## Connecting Cloudflare Tunnel Manually

Point Cloudflare Tunnel to the **Security Gateway Add-on (`:8099`)**, **never** to Home Assistant `:8123`!

1. Open your **Cloudflare Zero Trust Dashboard -> Networks -> Tunnels** (or `cloudflared` `config.yml`).
2. Update your Public Hostname service target:
   - **Hostname 1 (Web Browsers)**: `ha.yourdomain.com` -> Service: `http://local-device-approval-gateway:8099` (or `http://<gateway-ip>:8099`).
   - **Hostname 2 (Optional — Mobile Companion App Wildcard)**: `*.ha.yourdomain.com` -> Service: `http://local-device-approval-gateway:8099` (also ensure a wildcard CNAME `*.ha` points to `<tunnel-uuid>.cfargotunnel.com` in Cloudflare DNS; note that Universal SSL covers one wildcard level, e.g. `*.yourdomain.com` on free plans, or use Cloudflare Advanced Certificate Manager for `*.ha.yourdomain.com`).
   - *Tip for Free Cloudflare Universal SSL*: Setting `base_domain: yourdomain.com` lets Capability Subdomains take the single-level form `https://mob-<tag>-<secret>.yourdomain.com`, which is covered automatically by Cloudflare's **free** Universal SSL `*.yourdomain.com` certificate!
3. Never expose ports `8123` or `8098` on your router or in Cloudflare Tunnel.

---

## Enrolling the Home Assistant Mobile Companion App (iOS & Android)

Because mobile OSes isolate WebView cookies from native `OkHttp`/`URLSession` background WebSockets, use either built-in cryptographic method from the **Device Approval** sidebar panel:

1. Click **+ Enroll Companion App** (or **Mobile App Credentials** on an existing approved device).
2. **External via Cloudflare Tunnel**: Copy the generated `https://mob-<tag>-<secret>.<base_domain>` URL and set it as the **Home Assistant URL** in the Companion App.
3. **Local LAN / Direct TLS (`:8443`)**: Download the generated **ECDSA P-256 `.p12`** bundle, transfer it securely to your phone, and import it in **Companion App -> Settings -> Servers -> Connection -> Client Certificate (mTLS)** using `https://<ha-lan-ip>:8443`.

---

## Emergency Console Recovery (If All Approved Devices Are Lost)

If you lose access to every approved device simultaneously, open a local host/SSH shell into the Add-on container and run:

```sh
python3 -m gateway.cli list --data-dir /data
python3 -m gateway.cli approve dev_<your_pending_device_id> --data-dir /data
```

---

## Running the Offline Automated Test Suite

Run all cryptographic, storage, credential-loss, WebSocket kill-switch, rate-limit, anti-replay, and fail-closed tests locally:

```powershell
python -m unittest discover -s device_approval_manager/tests -v
```
