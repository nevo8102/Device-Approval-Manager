/**
 * Device Approval Manager — Home Assistant Admin Sidebar Panel
 * Registered at /device-approval with require_admin: true.
 * Performs real authenticated backend actions via /api/device_approval_manager/*.
 */

function escapeHtml(value) {
  const str = value == null ? "" : String(value);
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatIso(iso) {
  if (!iso) return "—";
  try {
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return escapeHtml(iso);
    return escapeHtml(dt.toLocaleString());
  } catch (_) {
    return escapeHtml(iso);
  }
}

class DeviceApprovalPanel extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._hass = null;
    this._state = null;
    this._loading = false;
    this._error = "";
    this._modalHtml = "";
    this._pollTimer = null;
  }

  set hass(hass) {
    const firstBind = !this._hass && hass;
    this._hass = hass;
    if (firstBind) {
      this._fetchState();
      this._startAutoRefresh();
    }
  }

  get hass() {
    return this._hass;
  }

  connectedCallback() {
    this._render();
    if (this._hass) {
      this._fetchState();
      this._startAutoRefresh();
    }
  }

  disconnectedCallback() {
    if (this._pollTimer) {
      clearInterval(this._pollTimer);
      this._pollTimer = null;
    }
  }

  _startAutoRefresh() {
    if (this._pollTimer) clearInterval(this._pollTimer);
    this._pollTimer = setInterval(() => {
      if (!this._modalHtml && document.visibilityState !== "hidden") {
        this._fetchState(true);
      }
    }, 6000);
  }

  async _fetchState(silent = false) {
    if (!this._hass) return;
    if (this._hass.user && !this._hass.user.is_admin) {
      this._error = "Administrator privileges are required to view or manage Device Approval.";
      this._render();
      return;
    }
    if (!silent) {
      this._loading = true;
      this._render();
    }
    try {
      const data = await this._hass.callApi("GET", "device_approval_manager/state");
      this._state = data;
      this._error = "";
    } catch (err) {
      this._error =
        (err && err.body && err.body.error) ||
        (err && err.message) ||
        "Unable to reach Device Approval Security Gateway (Fail-Closed).";
    } finally {
      this._loading = false;
      this._render();
    }
  }

  async _runAction(payload) {
    if (!this._hass) return null;
    try {
      this._error = "";
      const response = await this._hass.callApi("POST", "device_approval_manager/action", payload);
      await this._fetchState(true);
      return response;
    } catch (err) {
      this._error =
        (err && err.body && err.body.error) ||
        (err && err.message) ||
        "Backend action failed.";
      this._render();
      return null;
    }
  }

  async _openHistoryModal(deviceId, deviceName) {
    if (!this._hass) return;
    try {
      const res = await this._hass.callApi(
        "GET",
        `device_approval_manager/history/${encodeURIComponent(deviceId)}`
      );
      const rows = (res.history || [])
        .map(
          (item) => `
          <tr>
            <td>${formatIso(item.timestamp)}</td>
            <td><span class="pill pill-${escapeHtml(item.outcome)}">${escapeHtml(item.outcome)}</span></td>
            <td class="mono">${escapeHtml(item.ip_address)}</td>
            <td>${escapeHtml(item.auth_method)}</td>
            <td class="mono">${escapeHtml(item.path)}</td>
            <td>${escapeHtml(item.details || "")}</td>
          </tr>`
        )
        .join("");
      this._modalHtml = `
        <div class="modal-backdrop" id="modal-close-bg">
          <div class="modal">
            <div class="modal-header">
              <div>
                <h3>Connection History — ${escapeHtml(deviceName)}</h3>
                <div class="mono muted">${escapeHtml(deviceId)}</div>
              </div>
              <button class="btn btn-outline" data-action="close-modal">Close</button>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Outcome</th>
                    <th>IP Address</th>
                    <th>Auth Method</th>
                    <th>Path</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  ${rows || '<tr><td colspan="6" class="empty-cell">No history entries recorded.</td></tr>'}
                </tbody>
              </table>
            </div>
          </div>
        </div>`;
      this._render();
    } catch (err) {
      this._error = "Failed to load device connection history.";
      this._render();
    }
  }

  _showMobileCredentialModal(bundle) {
    const dev = bundle.device || {};
    const mtls = bundle.mtls || {};
    const subUrl = bundle.capability_subdomain_url || "";
    const p12DataUri = mtls.p12_base64
      ? `data:application/x-pkcs12;base64,${encodeURIComponent(mtls.p12_base64)}`
      : "";

    const subdomainSection = subUrl
      ? `
        <div class="cred-box">
          <h4>Option A — Cloudflare Tunnel (Wildcard Subdomain Capability URL)</h4>
          <p class="muted">
            Paste this unique cryptographic URL as your <strong>Home Assistant URL</strong> in the
            iOS or Android Companion App (requires <code>*.${escapeHtml(
              (this._state && this._state.gateway_info && this._state.gateway_info.base_domain) || "yourdomain"
            )}</code> routed in Cloudflare Tunnel):
          </p>
          <input class="copy-input mono" type="text" readonly value="${escapeHtml(subUrl)}">
        </div>`
      : `
        <div class="cred-box">
          <h4>Option A — Cloudflare Tunnel Capability URL</h4>
          <p class="muted">
            Configure <code>base_domain</code> in the Security Gateway Add-on options (with a wildcard
            Cloudflare Tunnel route) to issue per-device Companion App capability subdomains.
          </p>
        </div>`;

    this._modalHtml = `
      <div class="modal-backdrop" id="modal-close-bg">
        <div class="modal">
          <div class="modal-header">
            <div>
              <h3>Mobile Companion App Credentials — ${escapeHtml(dev.device_name || "")}</h3>
              <div class="mono muted">${escapeHtml(dev.device_id || "")}</div>
            </div>
            <button class="btn btn-outline" data-action="close-modal">Done</button>
          </div>
          ${subdomainSection}
          <div class="cred-box">
            <h4>Option B — Direct / LAN ECDSA P-256 mTLS Client Certificate (.p12)</h4>
            <p class="muted">
              Import this PKCS#12 bundle into the Home Assistant Companion App connection settings
              when connecting to the Gateway's TLS port (<code>:${escapeHtml(mtls.mtls_port || 8443)}</code>).
              Uses <strong>ECDSA P-256</strong> for full iOS &amp; Android WebSocket compatibility.
            </p>
            <div class="kv-row">
              <span>One-Time Export Password:</span>
              <code class="pwd">${escapeHtml(mtls.p12_password || "")}</code>
            </div>
            <div class="kv-row">
              <span>Certificate Expires:</span>
              <span>${formatIso(mtls.expires_at)}</span>
            </div>
            <div style="margin-top: 12px;">
              <a class="btn btn-primary" download="${escapeHtml(mtls.p12_filename || "device.p12")}" href="${p12DataUri}">
                Download .p12 Client Certificate
              </a>
            </div>
          </div>
        </div>
      </div>`;
    this._render();
  }

  _bindEvents() {
    const root = this.shadowRoot;
    if (!root) return;

    const menuBtn = root.getElementById("toggle-sidebar");
    if (menuBtn) {
      menuBtn.addEventListener("click", () => {
        this.dispatchEvent(new CustomEvent("hass-toggle-menu", { bubbles: true, composed: true }));
      });
    }

    const refreshBtn = root.getElementById("btn-refresh");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => this._fetchState(false));
    }

    const enrollMobBtn = root.getElementById("btn-enroll-mobile");
    if (enrollMobBtn) {
      enrollMobBtn.addEventListener("click", async () => {
        const name = window.prompt("Enter a name for the Mobile Companion App device:", "Admin Phone (Companion App)");
        if (!name || !name.trim()) return;
        const resp = await this._runAction({ action: "enroll_mobile", device_name: name.trim() });
        if (resp && resp.result) {
          this._showMobileCredentialModal(resp.result);
        }
      });
    }

    root.querySelectorAll("button[data-action]").forEach((btn) => {
      btn.addEventListener("click", async (ev) => {
        const target = ev.currentTarget;
        const act = target.getAttribute("data-action");
        const devId = target.getAttribute("data-id") || "";
        const devName = target.getAttribute("data-name") || devId;

        if (act === "close-modal") {
          this._modalHtml = "";
          this._render();
          return;
        }
        if (act === "approve") {
          await this._runAction({ action: "approve", device_id: devId });
        } else if (act === "reject") {
          if (window.confirm(`Reject and block "${devName}" (${devId})?`)) {
            await this._runAction({ action: "reject", device_id: devId });
          }
        } else if (act === "revoke") {
          if (window.confirm(`Revoke access for "${devName}"? Active WebSockets will be terminated immediately.`)) {
            await this._runAction({ action: "revoke", device_id: devId });
          }
        } else if (act === "rename") {
          const updated = window.prompt("Enter new device name:", devName);
          if (updated && updated.trim()) {
            await this._runAction({ action: "rename", device_id: devId, device_name: updated.trim() });
          }
        } else if (act === "delete") {
          if (window.confirm(`Delete blocked record "${devName}" (${devId})?`)) {
            await this._runAction({ action: "delete", device_id: devId });
          }
        } else if (act === "history") {
          await this._openHistoryModal(devId, devName);
        } else if (act === "mobile-creds") {
          const resp = await this._runAction({ action: "issue_mobile_credentials", device_id: devId });
          if (resp && resp.result) {
            this._showMobileCredentialModal(resp.result);
          }
        }
      });
    });
  }

  _renderDeviceCard(dev, sectionType) {
    const lossWarning = dev.credential_loss_suspected
      ? `<div class="loss-alert">
           Possible lost credentials for previously approved device
           <code>${escapeHtml(dev.suspected_previous_device_id)}</code>.
         </div>`
      : "";

    const wsCount = Number(dev.active_websockets || 0);
    const wsBadge =
      sectionType === "approved" && wsCount > 0
        ? `<span class="pill pill-ws">${wsCount} Live WS</span>`
        : "";

    let actionsHtml = "";
    if (sectionType === "pending") {
      actionsHtml = `
        <button class="btn btn-success" data-action="approve" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          Approve Permanently
        </button>
        <button class="btn btn-danger" data-action="reject" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          Reject
        </button>
        <button class="btn btn-outline" data-action="rename" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          Rename
        </button>
        <button class="btn btn-outline" data-action="history" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          History
        </button>`;
    } else if (sectionType === "approved") {
      actionsHtml = `
        <button class="btn btn-danger" data-action="revoke" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          Revoke Access
        </button>
        <button class="btn btn-outline" data-action="mobile-creds" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          Mobile App Credentials
        </button>
        <button class="btn btn-outline" data-action="rename" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          Rename
        </button>
        <button class="btn btn-outline" data-action="history" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          History
        </button>`;
    } else {
      actionsHtml = `
        <button class="btn btn-success" data-action="approve" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          Approve
        </button>
        <button class="btn btn-outline" data-action="history" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          History
        </button>
        <button class="btn btn-outline" data-action="delete" data-id="${escapeHtml(dev.device_id)}" data-name="${escapeHtml(dev.device_name)}">
          Delete
        </button>`;
    }

    return `
      <div class="device-card status-${escapeHtml(dev.status)}">
        <div class="device-top">
          <div>
            <div class="device-title">
              <strong>${escapeHtml(dev.device_name)}</strong>
              <span class="pill pill-${escapeHtml(dev.status)}">${escapeHtml(dev.status)}</span>
              ${wsBadge}
            </div>
            <div class="mono muted small">${escapeHtml(dev.device_id)}</div>
          </div>
          <div class="actions">${actionsHtml}</div>
        </div>
        ${lossWarning}
        <div class="meta-grid">
          <div><span class="label">First Seen:</span> ${formatIso(dev.first_seen)}</div>
          <div><span class="label">Last Seen:</span> ${formatIso(dev.last_seen)}</div>
          <div><span class="label">Last IP:</span> <span class="mono">${escapeHtml(dev.last_ip || "—")}</span></div>
          <div><span class="label">Auth Mode:</span> ${escapeHtml(dev.auth_method || "browser_cookie")}</div>
          <div><span class="label">Blocked Hits:</span> ${Number(dev.blocked_attempts || 0)}</div>
          <div><span class="label">Approved By:</span> ${escapeHtml(dev.decided_by || "—")}</div>
        </div>
      </div>`;
  }

  _render() {
    if (!this.shadowRoot) return;
    const state = this._state || {};
    const devices = state.devices || [];
    const pending = devices.filter((d) => d.status === "pending");
    const approved = devices.filter((d) => d.status === "approved");
    const blocked = devices.filter((d) => d.status === "rejected" || d.status === "revoked");
    const recentHistory = (state.recent_history || []).slice(0, 25);

    this.shadowRoot.innerHTML = `
      <style>
        :host {
          display: block;
          min-height: 100vh;
          background: var(--primary-background-color, #111827);
          color: var(--primary-text-color, #f8fafc);
          font-family: var(--paper-font-body1_-_font-family, Roboto, -apple-system, sans-serif);
        }
        header {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 12px;
          padding: 14px 24px;
          background: var(--app-header-background-color, var(--card-background-color, #1e293b));
          border-bottom: 1px solid var(--divider-color, #334155);
          position: sticky;
          top: 0;
          z-index: 5;
        }
        .header-left { display: flex; align-items: center; gap: 12px; }
        .menu-btn {
          background: transparent;
          border: 1px solid var(--divider-color, #334155);
          color: inherit;
          border-radius: 8px;
          padding: 6px 10px;
          cursor: pointer;
          font-size: 16px;
        }
        h1 { font-size: 20px; margin: 0; font-weight: 600; }
        .container { max-width: 1200px; margin: 0 auto; padding: 24px; }
        .stats {
          display: grid;
          grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
          gap: 14px;
          margin-bottom: 24px;
        }
        .stat-box {
          background: var(--card-background-color, #1e293b);
          border: 1px solid var(--divider-color, #334155);
          border-radius: 12px;
          padding: 16px;
        }
        .stat-num { font-size: 28px; font-weight: 700; margin-top: 4px; }
        .section {
          background: var(--card-background-color, #1e293b);
          border: 1px solid var(--divider-color, #334155);
          border-radius: 14px;
          padding: 20px;
          margin-bottom: 22px;
        }
        .section h2 { margin: 0 0 14px; font-size: 17px; display: flex; align-items: center; gap: 8px; }
        .device-card {
          border: 1px solid var(--divider-color, #334155);
          border-radius: 10px;
          padding: 14px 16px;
          margin-bottom: 12px;
          background: rgba(15, 23, 42, 0.35);
        }
        .device-card.status-pending { border-left: 4px solid #f59e0b; }
        .device-card.status-approved { border-left: 4px solid #10b981; }
        .device-card.status-rejected, .device-card.status-revoked { border-left: 4px solid #ef4444; }
        .device-top {
          display: flex;
          justify-content: space-between;
          align-items: flex-start;
          flex-wrap: wrap;
          gap: 12px;
        }
        .device-title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 15px; }
        .meta-grid {
          display: grid;
          grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
          gap: 6px 16px;
          margin-top: 12px;
          padding-top: 10px;
          border-top: 1px solid var(--divider-color, #334155);
          font-size: 13px;
        }
        .label { color: var(--secondary-text-color, #94a3b8); }
        .muted { color: var(--secondary-text-color, #94a3b8); }
        .small { font-size: 12px; margin-top: 3px; }
        .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
        .actions { display: flex; flex-wrap: wrap; gap: 8px; }
        .btn {
          padding: 7px 13px;
          border-radius: 8px;
          border: 1px solid transparent;
          font-size: 13px;
          font-weight: 600;
          cursor: pointer;
          text-decoration: none;
          display: inline-flex;
          align-items: center;
        }
        .btn-primary { background: #03a9f4; color: #04131d; }
        .btn-success { background: #10b981; color: #042f2e; }
        .btn-danger { background: #ef4444; color: #fff; }
        .btn-outline {
          background: transparent;
          border-color: var(--divider-color, #475569);
          color: inherit;
        }
        .pill {
          font-size: 11px;
          font-weight: 700;
          text-transform: uppercase;
          padding: 3px 8px;
          border-radius: 999px;
        }
        .pill-pending { background: rgba(245, 158, 11, 0.2); color: #fbbf24; }
        .pill-approved, .pill-allowed { background: rgba(16, 185, 129, 0.2); color: #34d399; }
        .pill-rejected, .pill-revoked, .pill-rejected_blocked, .pill-revoked_blocked {
          background: rgba(239, 68, 68, 0.2); color: #fca5a5;
        }
        .pill-ws { background: rgba(3, 169, 244, 0.2); color: #38bdf8; }
        .loss-alert {
          margin-top: 10px;
          padding: 9px 12px;
          border-radius: 8px;
          background: rgba(245, 158, 11, 0.14);
          border: 1px solid rgba(245, 158, 11, 0.4);
          color: #fde68a;
          font-size: 13px;
        }
        .error-banner {
          background: rgba(239, 68, 68, 0.16);
          border: 1px solid rgba(239, 68, 68, 0.5);
          color: #fecaca;
          padding: 14px 16px;
          border-radius: 10px;
          margin-bottom: 18px;
        }
        .empty { color: var(--secondary-text-color, #94a3b8); font-size: 14px; padding: 8px 0; }
        .table-wrap { overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; font-size: 13px; }
        th, td {
          text-align: left;
          padding: 9px 10px;
          border-bottom: 1px solid var(--divider-color, #334155);
        }
        th { color: var(--secondary-text-color, #94a3b8); font-weight: 600; }
        .modal-backdrop {
          position: fixed;
          inset: 0;
          background: rgba(0, 0, 0, 0.72);
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 20px;
          z-index: 50;
        }
        .modal {
          background: var(--card-background-color, #1e293b);
          border: 1px solid var(--divider-color, #475569);
          border-radius: 14px;
          max-width: 900px;
          width: 100%;
          max-height: 85vh;
          overflow-y: auto;
          padding: 22px;
        }
        .modal-header {
          display: flex;
          justify-content: space-between;
          align-items: flex-start;
          gap: 12px;
          margin-bottom: 16px;
        }
        .modal-header h3 { margin: 0 0 4px; }
        .cred-box {
          border: 1px solid var(--divider-color, #334155);
          border-radius: 10px;
          padding: 14px;
          margin-bottom: 14px;
        }
        .cred-box h4 { margin: 0 0 8px; }
        .copy-input {
          width: 100%;
          padding: 9px 10px;
          border-radius: 8px;
          border: 1px solid var(--divider-color, #475569);
          background: #0f172a;
          color: #38bdf8;
          box-sizing: border-box;
        }
        .kv-row { display: flex; justify-content: space-between; padding: 4px 0; font-size: 13px; }
        .pwd { background: #0f172a; padding: 3px 8px; border-radius: 6px; color: #fbbf24; }
      </style>

      <header>
        <div class="header-left">
          <button class="menu-btn" id="toggle-sidebar" title="Toggle Sidebar">&#9776;</button>
          <h1>Device Approval Manager</h1>
        </div>
        <div class="actions">
          <button class="btn btn-primary" id="btn-enroll-mobile">+ Enroll Companion App</button>
          <button class="btn btn-outline" id="btn-refresh">${this._loading ? "Refreshing..." : "Refresh"}</button>
        </div>
      </header>

      <div class="container">
        ${this._error ? `<div class="error-banner"><strong>Security Alert:</strong> ${escapeHtml(this._error)}</div>` : ""}

        <div class="stats">
          <div class="stat-box">
            <div class="muted">Pending Requests</div>
            <div class="stat-num" style="color:#fbbf24;">${pending.length}</div>
          </div>
          <div class="stat-box">
            <div class="muted">Approved Devices</div>
            <div class="stat-num" style="color:#34d399;">${approved.length}</div>
          </div>
          <div class="stat-box">
            <div class="muted">Blocked Devices</div>
            <div class="stat-num" style="color:#f87171;">${blocked.length}</div>
          </div>
        </div>

        <section class="section">
          <h2>1. Pending Requests (${pending.length})</h2>
          ${
            pending.length
              ? pending.map((d) => this._renderDeviceCard(d, "pending")).join("")
              : '<div class="empty">No pending device approval requests.</div>'
          }
        </section>

        <section class="section">
          <h2>2. Approved Devices (${approved.length})</h2>
          ${
            approved.length
              ? approved.map((d) => this._renderDeviceCard(d, "approved")).join("")
              : '<div class="empty">No approved devices registered yet.</div>'
          }
        </section>

        <section class="section">
          <h2>3. Blocked Devices (${blocked.length})</h2>
          ${
            blocked.length
              ? blocked.map((d) => this._renderDeviceCard(d, "blocked")).join("")
              : '<div class="empty">No rejected or revoked devices.</div>'
          }
        </section>

        <section class="section">
          <h2>Device Connection History</h2>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Device</th>
                  <th>Outcome</th>
                  <th>IP Address</th>
                  <th>Method</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                ${
                  recentHistory.length
                    ? recentHistory
                        .map(
                          (h) => `
                      <tr>
                        <td>${formatIso(h.timestamp)}</td>
                        <td>
                          <strong>${escapeHtml(h.device_name || "—")}</strong>
                          <div class="mono muted small">${escapeHtml(h.device_id)}</div>
                        </td>
                        <td><span class="pill pill-${escapeHtml(h.outcome)}">${escapeHtml(h.outcome)}</span></td>
                        <td class="mono">${escapeHtml(h.ip_address)}</td>
                        <td>${escapeHtml(h.auth_method)}</td>
                        <td>${escapeHtml(h.details || "")}</td>
                      </tr>`
                        )
                        .join("")
                    : '<tr><td colspan="6" class="empty">No connection history recorded yet.</td></tr>'
                }
              </tbody>
            </table>
          </div>
        </section>
      </div>
      ${this._modalHtml}
    `;

    this._bindEvents();
  }
}

if (!customElements.get("device-approval-panel")) {
  customElements.define("device-approval-panel", DeviceApprovalPanel);
}
