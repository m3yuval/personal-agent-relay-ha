# Personal Agent Relay: local readiness

This experimental Home Assistant app starts Relay for a local readiness check.
It does not offer a browser UI, use agent accounts, or publish any network
port. It does not need Cloudflare, Home Assistant Cloud, or access to your
Home Assistant integrations.

Once a tested release is available, add this repository from
**Settings → Apps (or Add-ons) → Install app → ⋮ → Repositories**. Install
**Personal Agent Relay (local readiness)** and select **Start**. Look in
**Log** for:

    Relay local HTTPS readiness OK; no host port or external connection.

This message confirms the app's internal HTTPS check and application
readiness, not a connection to a browser or an agent. The app does not
automatically start after reboot. Use Supervisor-managed Home Assistant OS;
Home Assistant Container does not support apps. Use a supported 64-bit
amd64 or aarch64 host.

This release is for disposable testing only. Never put real data or
credentials in it. Do not open a host port or configure a router, reverse
proxy or tunnel for this app. There is no supported backup restore of this
test state. To stop, use the app's Stop button. If you no longer need its
test data, uninstall the app.
