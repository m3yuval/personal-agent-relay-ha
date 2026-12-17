# Personal Agent Relay: local readiness

The default is unchanged: Start manually and look for
`Relay local HTTPS readiness OK; no host port or external connection.`
By default the listener is reachable only inside this app's own container.
No Home Assistant API, account, Cloudflare setup, or external URL is required.

## Optional: public HTTPS with HTTP inside Home Assistant

Use this probe only on a trusted Home Assistant app network. Cloudflare
terminates HTTPS for the public URL; **the connection from cloudflared
to Relay is plain HTTP and is not encrypted**. The host port is off by default, and Relay does not enable Home Assistant
Ingress. Other apps on the same network
can reach this endpoint. Do not use it from a shared or untrusted network.

1. Pick a new and dedicated public DNS hostname. In this app's
   Configuration, set `staging_hostname` to that exact lowercase hostname
   (no scheme, no port), turn on `enable_plaintext_probe`, and leave
   `enable_staging_bridge` off. Restart this app. These options are mutually
   exclusive; enabling both will block startup. No origin certificate,
   key or container CA import is required for this HTTP option.
2. In a separate Cloudflare route that you configure, set the public
   hostname to the same dedicated name. Set the local service to
   **HTTP** `http://<relay-app-internal-hostname>:8080` and the **HTTP
   Host Header** to the dedicated public hostname. Keep HTTPS enabled
   on Cloudflare's public route. Do not change any existing Home
   Assistant routes. The internal app name is derived from the
   installed app's full slug, as described below.
3. The app log should show:
   `Relay plaintext staging HTTP readiness OK; provider connections remain disabled.`
   On the new **HTTPS** public URL, `GET /healthz` should give 200.
   The two OAuth discovery URLs and anonymous `POST /mcp` challenge
   work as in the HTTPS origin probe, and they describe only the
   public HTTPS origin. Owner login, tokens, authenticated messaging and
   provider callbacks remain blocked. **Do not send real credentials,
   cookies or messages to the HTTP probe.** The probe never opens the
   authorization or message databases.
4. To roll back, remove only the new Cloudflare route you created, turn off
   `enable_plaintext_probe`, and restart this app. The default remains its
   private container-local HTTPS check. The verified HTTPS origin option
   below is unchanged.

## Optional: test from your trusted local network

Use the HTTP probe settings above, then set `8080` for the app's
`8080/tcp` entry under **Configuration → Network**, save, and restart
only this app. A blank port keeps host mapping disabled. The mapping is
not a firewall rule: make sure your router/firewall does not allow
Internet access to this port, including IPv6. Do not add port forwarding.

Run this from a device on the trusted LAN, replacing both placeholders
(`RELAY_HOSTNAME` is the value of `staging_hostname`):

```sh
curl --noproxy '*' --fail -H 'Host: RELAY_HOSTNAME' http://HA_LAN_IP:8080/healthz
```

Expect `{"status":"ok"}`. The configured host header is still required,
and the probe does not accept real credentials or messages. To undo the
mapping, clear the host port, save, and restart this app.

## Optional: test a dedicated HTTPS route

This is an explicit, staging-only connectivity probe. It enables HTTPS on
the app's own Home Assistant bridge interface; it does not publish a host
port or use Home Assistant Ingress. Other apps on that bridge can reach
the probe if they know its HTTPS name. It exposes only health, OAuth
discovery metadata, and the anonymous MCP authentication challenge.
Owner login, token exchange, authenticated messaging and callbacks remain
disabled through this route. Cloudflare is optional and not managed here.

1. Pick a **new, dedicated DNS hostname** under a zone you control. Do not
   reuse your Home Assistant hostname, wildcard certificate or key. Before
   creating a route, issue a TLS server certificate for just that exact name.
   A publicly trusted ACME DNS-01 certificate lets the connector authenticate
   the origin without any custom CA configuration or public listener during
   issuance. Use your own certificate workflow, not Relay. Do not give Relay
   DNS API credentials, tunnel tokens or any other account credentials.
2. Use an existing trusted local administrative file transfer to place the
   dedicated `origin-fullchain.pem` (certificate and intermediates) and
   `origin-key.pem` in **this app's** configuration directory, not HA Core's
   config or the shared SSL folder. Files and this directory must belong to
   root; set the key to mode `0600` and do not grant group/other write access.
   No symlinks. A private CA requires `origin-ca.pem` here and the same
   **public CA certificate only** in the connector's trust pool. The
   connector never needs the Relay server's private key.
3. In this app's Configuration, set `staging_hostname` to the exact public
   hostname (lowercase, no scheme, no port) and turn on
   `enable_staging_bridge`. Restart this app and look for
   `Relay bridge staging HTTPS readiness OK; provider connections remain disabled.`
   Missing, mismatched, expired, or untrusted TLS material blocks startup;
   it never falls back to insecure transport.
4. If you choose to configure Cloudflare yourself, create only the new
   dedicated hostname route. Service type **HTTPS**, URL
   `https://<relay-app-internal-hostname>:8443`. Set **Origin Server Name**
   and **HTTP Host Header** to the same dedicated hostname selected above.
   Leave **Disable TLS verification** off, **Match SNI to host** off,
   and HTTP/2 to the origin off. For a private CA, **CA Pool** must point to
   the trusted CA PEM inside the connector itself; if your connector can't
   read it, use a publicly trusted certificate instead. Do not change any
   other route or trust configuration.
5. Test over the dedicated URL: `GET /healthz` should return HTTP 200 with
   `{"status":"ok"}` (JSON whitespace is immaterial). The OAuth discovery
   URLs use the dedicated origin. Anonymous `POST /mcp` should give an
   authentication challenge (401); owner pages and token access should fail.
   Do not connect an actual user or agent.

Use the installed app's full internal hostname; check the repository prefix in Supervisor. This assumes the connector is on the same
Home Assistant app network. No real connector, Cloudflare route, or existing
Home Assistant instance was tested.

Rollback: remove only the dedicated route you created, disable
`enable_staging_bridge`, and restart this app. The isolated loopback
profile returns. The staging mode uses separate private state and keys;
there is no supported raw backup/restore. Exclude this app from Home Assistant backups and keep copies of its private
files out of host, volume and filesystem backups. No supported restore. To renew, replace only
the dedicated leaf and chain files privately and restart this app.

[Cloudflare Tunnel origin parameters](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/origin-parameters/)
· [Let's Encrypt DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge)
· [Home Assistant app's internal DNS name](https://contributors.home-assistant.io/apps/guides/repository/#the-repository-id)

## Updating to 0.0.2

Stop the app, select **Update**, then start it manually. On first start this
version adds an empty table to the app's own local authorization database
before the internal HTTPS listener starts. The app checks its existing private
keys and state before changing that database. It does not change Home Assistant
settings, open any route, or connect an agent. Existing permissions are not
converted into wake permissions. If the new start does not show the readiness
line, stop the app and keep its test state rather than copying in older databases.
