from domain_feed import read_domains, write_rules

domains = read_domains()
write_rules(
    "rules/pihole/agentic-domains.txt",
    domains,
)
