"""CSP-hardened, XSS-escaped HTML views served by the Security Gateway to unapproved devices."""

from __future__ import annotations

import html


def security_headers(csp_nonce: str) -> dict[str, str]:
    """Return strict HTTP security headers for Gateway lock screens."""
    return {
        "Content-Security-Policy": (
            f"default-src 'none'; "
            f"style-src 'nonce-{csp_nonce}'; "
            f"script-src 'nonce-{csp_nonce}'; "
            f"connect-src 'self'; "
            f"form-action 'self'; "
            f"frame-ancestors 'none'; "
            f"base-uri 'none'"
        ),
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    }


def render_pending_page(
    *,
    device_id: str,
    device_name: str,
    first_seen: str,
    rename_token: str,
    status_token: str,
    csp_nonce: str,
    credential_loss_suspected: bool = False,
) -> str:
    """Render the Pending Approval waiting page with live status polling and label update."""
    esc_id = html.escape(device_id)
    esc_name = html.escape(device_name)
    esc_seen = html.escape(first_seen)
    esc_rename_tok = html.escape(rename_token)
    esc_status_tok = html.escape(status_token)
    esc_nonce = html.escape(csp_nonce)

    loss_banner = ""
    if credential_loss_suspected:
        loss_banner = (
            '<div class="warn">'
            "<strong>Credential Reset Detected:</strong> This browser or device did not present "
            "its previous registration credential (e.g., cookies cleared). For your security, "
            "a fresh administrator approval is required."
            "</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Device Approval Required — Home Assistant</title>
  <style nonce="{esc_nonce}">
    :root {{
      color-scheme: dark;
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --accent: #03a9f4;
      --amber: #f59e0b;
      --text: #f8fafc;
      --muted: #94a3b8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top, #1e293b 0%, #0f172a 70%);
      color: var(--text);
    }}
    .card {{
      width: 100%;
      max-width: 500px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 28px;
      box-shadow: 0 20px 45px rgba(0, 0, 0, 0.45);
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      background: rgba(245, 158, 11, 0.15);
      color: var(--amber);
      border: 1px solid rgba(245, 158, 11, 0.35);
    }}
    .dot {{
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--amber);
      animation: pulse 1.6s infinite;
    }}
    @keyframes pulse {{
      0%, 100% {{ opacity: 1; transform: scale(1); }}
      50% {{ opacity: 0.4; transform: scale(0.85); }}
    }}
    h1 {{ margin: 16px 0 8px; font-size: 22px; }}
    p {{ margin: 0 0 16px; color: var(--muted); line-height: 1.5; font-size: 14px; }}
    .meta {{
      background: rgba(15, 23, 42, 0.65);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px;
      margin-bottom: 18px;
      font-size: 13px;
    }}
    .meta-row {{
      display: flex;
      justify-content: space-between;
      gap: 12px;
      padding: 5px 0;
    }}
    .meta-row span:first-child {{ color: var(--muted); }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }}
    .warn {{
      background: rgba(245, 158, 11, 0.12);
      border: 1px solid rgba(245, 158, 11, 0.4);
      border-radius: 10px;
      padding: 12px;
      margin-bottom: 16px;
      font-size: 13px;
      color: #fde68a;
    }}
    label {{ display: block; font-size: 12px; color: var(--muted); margin-bottom: 6px; }}
    .row {{ display: flex; gap: 8px; }}
    input[type="text"] {{
      flex: 1;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: #0f172a;
      color: var(--text);
      font-size: 14px;
    }}
    button {{
      padding: 10px 16px;
      border-radius: 8px;
      border: none;
      background: var(--accent);
      color: #04131d;
      font-weight: 600;
      cursor: pointer;
      font-size: 14px;
    }}
    .hint {{
      margin-top: 16px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
    }}
    #msg {{ font-size: 12px; color: #38bdf8; margin-top: 8px; min-height: 16px; }}
  </style>
</head>
<body>
  <main class="card">
    <div class="badge"><span class="dot"></span> Pending Administrator Approval</div>
    <h1>Unregistered Device Blocked</h1>
    <p>
      This Home Assistant instance is protected by <strong>Device Approval Manager</strong>.
      An administrator has been notified and must approve this device before login is permitted.
    </p>
    {loss_banner}
    <div class="meta">
      <div class="meta-row"><span>Device Name</span><strong id="cur-name">{esc_name}</strong></div>
      <div class="meta-row"><span>Device ID</span><span class="mono">{esc_id}</span></div>
      <div class="meta-row"><span>Requested (UTC)</span><span>{esc_seen}</span></div>
    </div>
    <form id="label-form" method="post" action="/__device_approval/label">
      <input type="hidden" name="gate_token" value="{esc_rename_tok}">
      <label for="device_name">Optional: Set a recognizable name for the administrator</label>
      <div class="row">
        <input id="device_name" name="device_name" type="text" maxlength="64" value="{esc_name}" required>
        <button type="submit">Update</button>
      </div>
      <div id="msg"></div>
    </form>
    <div class="hint">
      Keep this window open on this browser so your cryptographic device credential remains saved.
      This page automatically unlocks as soon as the administrator approves your request.
    </div>
  </main>
  <script nonce="{esc_nonce}">
    (function () {{
      const statusUrl = "/__device_approval/status?t=" + encodeURIComponent("{esc_status_tok}");
      async function poll() {{
        try {{
          const res = await fetch(statusUrl, {{ credentials: "same-origin", cache: "no-store" }});
          if (res.ok) {{
            const data = await res.json();
            if (data.status === "approved") {{
              window.location.replace("/");
              return;
            }}
            if (data.status === "rejected" || data.status === "revoked") {{
              window.location.reload();
              return;
            }}
          }}
        }} catch (_) {{}}
        setTimeout(poll, 4000);
      }}
      setTimeout(poll, 4000);

      const form = document.getElementById("label-form");
      const msg = document.getElementById("msg");
      form.addEventListener("submit", async function (ev) {{
        ev.preventDefault();
        const body = new URLSearchParams(new FormData(form));
        try {{
          const res = await fetch(form.action, {{
            method: "POST",
            body: body,
            credentials: "same-origin"
          }});
          const payload = await res.json();
          if (res.ok && payload.device_name) {{
            document.getElementById("cur-name").textContent = payload.device_name;
            msg.textContent = "Device label updated.";
          }} else {{
            msg.textContent = payload.error || "Unable to update label (refresh page).";
          }}
        }} catch (_) {{
          msg.textContent = "Network error while updating label.";
        }}
      }});
    }})();
  </script>
</body>
</html>"""


def render_blocked_page(*, device_id: str, status: str, csp_nonce: str) -> str:
    """Render the permanent Rejected / Revoked access denied page."""
    esc_id = html.escape(device_id or "unidentified")
    esc_status = html.escape(status.upper())
    esc_nonce = html.escape(csp_nonce)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Access Denied — Home Assistant</title>
  <style nonce="{esc_nonce}">
    body {{
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a;
      color: #f8fafc;
    }}
    .card {{
      max-width: 460px;
      width: 100%;
      background: #1e293b;
      border: 1px solid rgba(239, 68, 68, 0.45);
      border-radius: 16px;
      padding: 28px;
      box-shadow: 0 20px 45px rgba(0, 0, 0, 0.5);
    }}
    .badge {{
      display: inline-block;
      padding: 5px 12px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
      background: rgba(239, 68, 68, 0.18);
      color: #fca5a5;
    }}
    h1 {{ margin: 16px 0 8px; font-size: 22px; }}
    p {{ color: #94a3b8; font-size: 14px; line-height: 1.5; }}
    code {{ color: #cbd5e1; font-size: 12px; word-break: break-all; }}
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">DEVICE {esc_status}</span>
    <h1>Access Permanently Blocked</h1>
    <p>
      This device is not authorized to access Home Assistant. Contact the system administrator
      if you believe this is an error.
    </p>
    <p>Device ID: <code>{esc_id}</code></p>
  </main>
</body>
</html>"""


def render_fail_closed_page(csp_nonce: str) -> str:
    """Render fail-closed 503 screen if internal verification subsystem is unavailable."""
    esc_nonce = html.escape(csp_nonce)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Security Gateway Unavailable</title>
  <style nonce="{esc_nonce}">
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      background: #0f172a; color: #f8fafc; font-family: sans-serif; padding: 20px;
    }}
    .box {{ max-width: 440px; background: #1e293b; padding: 24px; border-radius: 12px; border: 1px solid #475569; }}
    h1 {{ font-size: 20px; margin-top: 0; }}
    p {{ color: #94a3b8; font-size: 14px; line-height: 1.5; margin-bottom: 0; }}
  </style>
</head>
<body>
  <div class="box">
    <h1>Security Gateway Fail-Closed</h1>
    <p>Device verification is temporarily unavailable. All traffic is blocked until the security service recovers.</p>
  </div>
</body>
</html>"""
