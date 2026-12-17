# Personal Agent Relay for Home Assistant

An experimental, manually started app that verifies Relay's local HTTPS service
and private state inside its own container. No access to your HA integrations,
browser setup, external endpoint or agent credentials is required.

See the [app documentation](personal_agent_relay/DOCS.md). There is no
browser UI, Internet ingress, or Dot/Grok account connection in this
readiness mode. Do not send real data or configure a tunnel for it.

This is a local-readiness candidate; installation is not yet certified on
Home Assistant Supervisor. Do not install it on a production system as a
substitute for a verified release.
