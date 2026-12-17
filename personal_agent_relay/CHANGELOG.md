# Changelog

## 0.0.4
- Adds an opt-in host mapping for the HTTP staging probe on port 8080. Off by default.
- No changes to credentials, agent connections, or routing behavior.

## 0.0.3
- Adds a separately selected HTTP origin probe (port 8080) with the same staging responses as HTTPS.
- Default container-local HTTPS and the optional verified HTTPS origin remain unchanged.
- The HTTP origin uses no accounts, tokens, cookies or message state. Public use requires HTTPS at the gateway.

## 0.0.2
- Adds an opt-in, dedicated HTTPS routing probe. The default remains container-local.
- Safely prepares wake authorization storage without activating providers or migrating old grants.
