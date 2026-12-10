import hashlib

from domain_feed import read_domains, write_rules

rule_lines = ["# Generated from feed/domains.txt"]
assigned_sids = set()
for name in read_domains():
    digest = hashlib.sha256(name.encode("ascii")).digest()
    sid = 1_000_000_000 + int.from_bytes(digest[:8], "big") % 1_000_000_000
    if sid in assigned_sids:
        raise SystemExit(f"SID collision for {name}. Existing rules preserved.")
    assigned_sids.add(sid)
    rule_lines.append(
        f'alert dns $HOME_NET any -> any any ('
        f'msg:"Activity linked to suspected offensive AI agent - DNS lookup for {name}"; '
        f'dns.query; content:"{name}"; nocase; bsize:{len(name)}; '
        f'classtype:misc-activity; sid:{sid}; rev:1;)'
    )

write_rules("rules/suricata/agentic-ioc-dns.rules", rule_lines)
