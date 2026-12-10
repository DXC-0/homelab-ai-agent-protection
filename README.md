# AI Agent Protection

DNS blocklists and Suricata IDS rules for internet-facing homelabs and small
self-hosted servers. Detect known HTTP fingerprints and block DNS lookups to
infrastructure associated with offensive AI agents.

## Signatures & Blocklists

| Platform | Links |
| --- | --- |
| AdGuard Home | [URL](https://raw.githubusercontent.com/DXC-0/homelab-ai-agent-protection/refs/heads/main/rules/adguard/agentic-domains.txt) |
| Pi-hole | [URL](https://raw.githubusercontent.com/DXC-0/homelab-ai-agent-protection/refs/heads/main/rules/pihole/agentic-domains.txt) |
| Suricata (user-agent) | [URL](https://raw.githubusercontent.com/DXC-0/homelab-ai-agent-protection/refs/heads/main/rules/suricata/agentic-ioc-user-agent.rules) |
| Suricata (dns) | [URL](https://raw.githubusercontent.com/DXC-0/homelab-ai-agent-protection/refs/heads/main/rules/suricata/agentic-ioc-dns.rules) |

<br/>

> [!WARNING]
> The Suricata rules ship with the `alert` action. To block matching traffic,
> run Suricata in inline IPS mode and set the action to `drop` for the
> signatures you want to enforce. Start in alert mode and review matches on
> your network before enabling drops. False positives can block legitimate
> traffic. [Suricata rule actions](https://docs.suricata.io/en/latest/rules/intro.html#action)

## What it detects and blocks

If you run a homelab or a small server on your home network, anything you
expose to the internet can get swept up in a scan. Frameworks like ARTEX,
PentAGI and CyberStrikeAI use AI agents to run reconnaissance and probe
services across many targets. In October 2026, Microsoft documented an
ARTEX campaign with sign-in attempts against more than 2,250 Microsoft 365
tenants after the ConnectWise Cloud Backup compromise. In December,
Arctic Wolf Labs reported several agentic frameworks probing and exploiting
internet-facing apps. [Microsoft Security](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) · [Arctic Wolf Labs](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/)

On a home network, the pack helps you spot both directions of that traffic.
Suricata can alert when an incoming HTTP request carries a known User-Agent
or when one of your machines looks up a domain in the feed. If a probe
triggers a callback or a compromised server tries to reach listed
infrastructure, AdGuard Home or Pi-hole can block the lookup when it goes
through your resolver. AdGuard Home also covers subdomains of listed names.

A hit gives you a lead. An attacker can spoof or omit the User-Agent,
and legitimate tools can use the same identifiers or infrastructure.
What you can detect depends on which indicators show up in the traffic
your sensor or resolver can see.

## Updates

We maintain the CI/CD pipeline and generate the blocklists and Suricata rules.
The quality of the underlying IOCs depends on the upstream sources listed below.

## IOC sources

| Source | Indicators |
| --- | --- |
| [Offensive Agency agent catalogue](https://www.offensive.agency/agents) and [domain feed](https://www.offensive.agency/api#feeds) | Published User-Agent fingerprints and active domains hosting agents. Data by [ONYPHE](https://www.onyphe.io/), shared by Offensive Agency under CC BY 4.0. |
| [Singapore Internet Task Force agent tracker](https://sgitf.org/agents) and [tool profiles](https://sgitf.org/agents/tools) | Domains associated with confirmed agent fingerprints in the public tracker and User-Agents documented in tool profiles. Tracker data is provided by ONYPHE. |
| [Arctic Wolf Labs, Agentic Intrusions in the Wild](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) and [research blog](https://arcticwolf.com/resources/blog/) | User-Agents and exact domains attributed to frameworks in published IOC tables. |

Additional fingerprint references are listed in the
[Suricata User-Agent rule](rules/suricata/agentic-ioc-user-agent.rules).
