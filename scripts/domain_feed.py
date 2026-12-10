import re
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def read_domains():
    domains = (ROOT / "feed/domains.txt").read_text(encoding="utf-8").splitlines()
    for domain in domains:
        labels = domain.split(".")
        if (len(domain) > 253 or len(labels) < 2
                or not any(c.isalpha() for c in labels[-1])
                or not all(LABEL.fullmatch(label) for label in labels)):
            raise SystemExit(f"Invalid domain feed entry: {domain!r}")
    if not domains:
        raise SystemExit("The domain feed is empty.")
    return sorted(set(domains))


def write_rules(path, lines):
    target = ROOT / path
    content = "\n".join(lines) + "\n"
    if target.is_file() and target.read_text(encoding="utf-8") == content:
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent,
                                     prefix=".domains-", delete=False) as pending:
        temporary = Path(pending.name)
        pending.write(content)
    temporary.chmod(0o644)
    temporary.replace(target)
