from domain_feed import read_domains, write_rules

domains = read_domains()
write_rules(
    "rules/adguard/agentic-domains.txt",
    (f"||{domain}^" for domain in domains),
)
