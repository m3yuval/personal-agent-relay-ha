# Personal Agent Relay for Home Assistant

Experimental and manually started. The default checks Relay inside its own
container over HTTPS. Optional dedicated HTTP or HTTPS origins can probe OAuth
discovery, and the anonymous MCP authentication challenge; it cannot connect
agents, create accounts, or send messages. Public access must use HTTPS; the
optional HTTP origin hop is not encrypted. No host port or Home Assistant
Ingress is published.

See the [app documentation](personal_agent_relay/DOCS.md) before opting in.
Do not reuse your Home Assistant routes, credentials or certificates.
