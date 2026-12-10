"""Commit each feed change separately before publishing generated files."""

import argparse
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
UA_FEED = "feed/user-agents.txt"
UA_RULE = "rules/suricata/agentic-ioc-user-agent.rules"
DOMAIN_FEED = "feed/domains.txt"
DOMAIN_OUTPUTS = (
    "feed/.domain-sources.json",
    "rules/suricata/agentic-ioc-dns.rules",
    "rules/adguard/agentic-domains.txt",
    "rules/pihole/agentic-domains.txt",
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True)


def previous(path):
    if not git("ls-tree", "--name-only", "HEAD", "--", path).strip():
        return ""
    return git("show", f"HEAD:{path}")


def commit(message, paths, detail):
    git("add", "--", *paths)
    if git("diff", "--cached", "--name-only", "--", *paths).strip():
        print(git("commit", "-m", message, "-m", detail, "--", *paths).strip())


def covered_by_rule(rule):
    pattern = re.search(r'http\.user_agent;\s+pcre:"/([^\n]+?)/i";', rule)
    if not pattern:
        raise SystemExit("Cannot read the previous User-Agent expression.")
    return re.compile(pattern[1].replace(r"\z", r"\Z"), re.I)


def commit_feed(path, outputs, indicator_type, previous_rule=None):
    feed = ROOT / path
    final_text = feed.read_text(encoding="utf-8")
    before = set(previous(path).splitlines())
    after = set(final_text.splitlines())
    operations = [(value, "added") for value in sorted(after - before)]
    operations += [(value, "removed") for value in sorted(before - after)]

    if not all(re.fullmatch(r"[a-z0-9._-]+", value) for value, _ in operations):
        raise SystemExit(f"Unexpected indicator format in {path}.")

    if not operations:
        title = f"update: {indicator_type} list"
        commit(title, (path, *outputs),
               "regenerate published files without changing feed membership")
        return

    current = before.copy()
    try:
        for index, (value, operation) in enumerate(operations, 1):
            last = index == len(operations)
            if operation == "added":
                current.add(value)
            else:
                current.remove(value)
            feed.write_text(final_text if last else "".join(f"{item}\n" for item in sorted(current)),
                            encoding="utf-8")

            verb = "add" if operation == "added" else "remove"
            title = f"{verb}: {indicator_type} {value}"
            detail = f"{operation} {value} in {path}"
            if operation == "added" and previous_rule is not None:
                if previous_rule.search(f"{value}/1.0"):
                    detail += "\n\nalready matched by the previous suricata signature"
                else:
                    detail += "\n\nnew fingerprint for the suricata signature"
            if last:
                detail += "\n\ninclude the validated generated files for this feed"
            commit(title, (path, *outputs) if last else (path,), detail)
    finally:
        feed.write_text(final_text, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--user-agents", action="store_true")
    parser.add_argument("--domains", action="store_true")
    args = parser.parse_args()
    if args.user_agents:
        commit_feed(UA_FEED, (UA_RULE,), "user agent", covered_by_rule(previous(UA_RULE)))
    if args.domains:
        commit_feed(DOMAIN_FEED, DOMAIN_OUTPUTS, "domain")


if __name__ == "__main__":
    main()
