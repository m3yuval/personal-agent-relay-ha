# Personal Agent Relay for Home Assistant

Experimental and manually started. The default checks Relay inside its own
container over HTTPS. Optional dedicated HTTP or HTTPS origins can probe OAuth
discovery, and the anonymous MCP authentication challenge; it cannot connect
agents, create accounts, or send messages. Public access must use HTTPS; the
optional HTTP origin hop is not encrypted. Host port 8080 is off by default
and can be enabled for trusted LAN testing only. Home Assistant Ingress
remains disabled.

See the [app documentation](personal_agent_relay/DOCS.md) before opting in.
Do not reuse your Home Assistant routes, credentials or certificates.
