from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import argparse
import ipaddress
import json
import re
import subprocess
import sys
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from domain_feed import ROOT, write_rules

OA_FEED = "https://www.offensive.agency/api/v1/feeds/domains.txt?scope=active"
SGITF_TRACKER = "https://sgitf.org/agents"
AW_BLOG = "https://arcticwolf.com/resources/blog/"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
AGENT_TOPIC = re.compile(
    r"agentic|autonomous|ai[- ](?:driven|powered|enabled)|offensive[- ]ai|"
    r"penetration[- ]testing|pentest|artex", re.I
)


def fetch(url):
    result = subprocess.run(
        ["curl", "--fail", "--silent", "--show-error", "--location",
         "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "8", "--max-time", "25",
         "--max-filesize", "3000000", "--retry", "1", "--retry-max-time", "30",
         url],
        stdout=subprocess.PIPE, check=False,
    )
    if result.returncode:
        warn(f"Domain source unavailable: {url}")
        return b""
    return result.stdout


def domain_name(value):
    name = value.strip().lower().replace("[.]", ".").removesuffix(".")
    labels = name.split(".")
    if (len(labels) >= 2 and len(name) <= 253
            and any(c.isalpha() for c in labels[-1])
            and all(LABEL.fullmatch(label) for label in labels)):
        return name
    return None


def offensive_agency():
    rows = [line.strip() for line in fetch(OA_FEED).decode("utf-8", errors="replace").splitlines()]
    names = {domain_name(line) for line in rows if line and not line.startswith("#")}
    if not names or None in names:
        print("Offensive Agency returned an empty or invalid domain feed.", file=sys.stderr)
        return set()
    return names


def sg_itf():
    soup = BeautifulSoup(fetch(SGITF_TRACKER) or b"<html>", "html.parser")
    for table in soup.find_all("table"):
        headers = [cell.get_text(" ", strip=True).lower() for cell in table.select("th")]
        if headers[:2] != ["ip and domain", "agents"]:
            continue
        names = set()
        for row in table.select("tr"):
            cells = row.find_all("td", recursive=False)
            if len(cells) < 2 or not re.search(r"\bconfirmed\b", cells[1].get_text(" ", strip=True), re.I):
                continue
            host_link = cells[0].find("a")
            if host_link is None:
                continue
            try:
                ipaddress.ip_address(host_link.get_text(strip=True))
            except ValueError:
                continue
            names.update(name for value in cells[0].stripped_strings if (name := domain_name(value)))
        return names
    warn("SGITF tracker table unavailable.")
    return set()


def report_domains(url):
    soup = BeautifulSoup(fetch(url) or b"<html>", "html.parser")
    names = set()
    for table in soup.find_all("table"):
        headers = [cell.get_text(" ", strip=True).lower() for cell in table.select("th")]
        if headers[:3] != ["ioc", "type", "framework"]:
            continue
        for row in table.select("tr"):
            cells = [cell.get_text(" ", strip=True) for cell in row.find_all("td", recursive=False)]
            if len(cells) < 3 or cells[1].lower() not in {"domain", "fqdn", "subdomain"}:
                continue
            attribution = cells[2].lower()
            if attribution in {"", "-", "n/a", "unknown"} or "activity" in attribution:
                continue
            if name := domain_name(cells[0]):
                names.add(name)
    return names


def arctic_wolf():
    soup = BeautifulSoup(fetch(AW_BLOG) or b"<html>", "html.parser")
    reports = set()
    for link in soup.find_all("a", href=True):
        try:
            url = urlsplit(urljoin(AW_BLOG, link["href"]))
        except ValueError:
            continue
        if url.scheme != "https" or url.netloc not in {"arcticwolf.com", "www.arcticwolf.com"}:
            continue
        if (re.fullmatch(r"/resources/blog/[a-z0-9-]+/?", url.path)
                and AGENT_TOPIC.search(f"{url.path} {link.get_text(' ', strip=True)}")):
            reports.add(f"https://arcticwolf.com{url.path.rstrip('/')}/")
    print(f"Discovered {len(reports)} Arctic Wolf reports.")
    with ThreadPoolExecutor(max_workers=6) as pool:
        return set().union(*pool.map(report_domains, sorted(reports)))


def warn(message):
    print(f"::warning::{message}", file=sys.stderr)


def load_snapshots(path):
    if not path.is_file():
        return {}
    snapshots = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(snapshots, dict)
            or set(snapshots) != {"offensive_agency", "sgitf", "arctic_wolf"}
            or any(not isinstance(names, list)
                   or any(not isinstance(name, str) or domain_name(name) != name for name in names)
                   for names in snapshots.values())):
        raise SystemExit("Invalid domain source snapshots. Existing outputs preserved.")
    return {source: set(names) for source, names in snapshots.items()}


def too_many_removals(before, after):
    return len(before - after) > max(10, len(before) // 4)


def main():
    parser = argparse.ArgumentParser(description="Refresh the domain feed and its source snapshots.")
    parser.add_argument("--allow-large-removal", action="store_true",
                        help="Accept a reviewed large drop in the primary domain feed.")
    args = parser.parse_args()
    output = "feed/domains.txt"
    state_path = "feed/.domain-sources.json"
    previous = load_snapshots(ROOT / state_path)
    published = set((ROOT / output).read_text(encoding="utf-8").splitlines()) if (ROOT / output).is_file() else set()

    with ThreadPoolExecutor(max_workers=3) as pool:
        primary, sgitf, arctic = pool.map(lambda collect: collect(), (offensive_agency, sg_itf, arctic_wolf))

    if not (primary or sgitf or arctic):
        raise SystemExit("No usable domains found. Existing outputs preserved.")

    current = {
        "offensive_agency": primary,
        "sgitf": previous.get("sgitf", set()) | sgitf,
        "arctic_wolf": previous.get("arctic_wolf", set()) | arctic,
    }
    candidate = set().union(*current.values())
    large_removal = (
        too_many_removals(previous.get("offensive_agency", set()), primary)
        or too_many_removals(published, candidate)
    )
    degraded = not primary or (large_removal and not args.allow_large_removal)
    if degraded:
        reason = "Offensive Agency unavailable or invalid" if not primary else "Unusually large domain removal"
        warn(f"{reason}. Keeping the last published domains.")
        # Allow additions without retiring entries or changing the primary baseline.
        current["offensive_agency"] = previous.get("offensive_agency", set())
        candidate.update(published | current["offensive_agency"])

    snapshot_text = json.dumps({source: sorted(names) for source, names in current.items()}, indent=2)
    write_rules(state_path, [snapshot_text])
    write_rules(output, sorted(candidate))
    print(f"Domain feed ready ({len(candidate)} domains).")


if __name__ == "__main__":
    main()
