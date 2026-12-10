import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup
from bs4.element import Tag

ROOT = Path(__file__).resolve().parents[1]
RULE = ROOT / "rules/suricata/agentic-ioc-user-agent.rules"
FEED = ROOT / "feed/user-agents.txt"
INDEXES = (
    ("oa", "https://www.offensive.agency/agents", "/agent/"),
    ("sgitf", "https://sgitf.org/agents/tools", "/agents/tools/"),
    ("aw", "https://arcticwolf.com/resources/blog/", "/resources/blog/"),
)


def fetch(url, destination, *, summarize_404=False):
    result = subprocess.run(
        ["curl", "--fail", "--silent", "--location", "--proto", "=https",
         "--proto-redir", "=https", "--connect-timeout", "8", "--max-time", "25", "--max-filesize", "3000000",
         "--retry", "1", "--retry-max-time", "30", "--write-out", "%{http_code}",
         "--output", str(destination), url],
        capture_output=True, text=True, check=False,
    )
    if result.returncode == 0:
        return "ok"

    destination.unlink(missing_ok=True)
    status = result.stdout.strip()
    if status == "404" and summarize_404:
        return "missing"
    print(f"Source unavailable (HTTP {status or 'unknown'}): {url}", file=sys.stderr)
    return "failed"


def profile_links(html, source, index, route):
    host = urlsplit(index).netloc.removeprefix("www.")
    soup = BeautifulSoup(html, "html.parser")
    links = {}
    for link in soup.find_all("a", href=True):
        try:
            url = urlsplit(urljoin(index, link["href"]))
        except ValueError:
            continue
        if url.scheme != "https" or url.netloc not in {host, f"www.{host}"}:
            continue
        match = re.fullmatch(route + r"([a-z0-9][a-z0-9-]{0,180})/?", url.path)
        if not match:
            continue
        slug = match[1]
        if source == "aw" and not re.search(
            r"agentic|autonomous|ai[- ](?:driven|powered|enabled)|offensive[- ]ai|"
            r"penetration[- ]testing|pentest|artex",
            f"{slug} {link.get_text(' ', strip=True)}", re.I,
        ):
            continue
        links[slug] = f"https://{url.netloc}{url.path}"
    return links

def discover(pages, source, index, route):
    index_file = pages / f"index-{source}.html"
    if fetch(index, index_file) != "ok":
        print(f"::warning::User-Agent discovery unavailable for {source}.", file=sys.stderr)
        return
    links = profile_links(index_file.read_bytes(), source, index, route)
    if not links:
        print(f"::warning::No User-Agent pages discovered for {source}.", file=sys.stderr)
        return

    print(f"Discovered {len(links)} pages for {source}.")

    def download(item):
        slug, url = item
        return fetch(url, pages / f"{source}-{slug}.html", summarize_404=True)

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(download, sorted(links.items())))
    available = results.count("ok")
    print(f"{source}: {available} pages retrieved, {results.count('missing')} returned HTTP 404.")
    if not available:
        print(f"::warning::User-Agent discovery degraded for {source}: no linked page retrieved.", file=sys.stderr)


# Accept distinctive product prefixes only from the profile that documents them.
profiles = {
    "artex": r"(?i:artex(?:-[a-z0-9-]+)?|artexverify|norma)",
    "cyberstrikeai": r"(?i:cyberstrikeai(?:-webshell)?)",
    "hexstrike": r"(?i:hexstrike-(?:browseragent|http-framework))",
    "redamon": r"(?i:redamon(?:-(?:cachepoison|jsrecon|aisurfacerecon))?)",
    "bugtraceai": r"(?i:bugtraceai(?:-(?:api|authprobe|authzprobe|webbrowsing))?)",
    "neurosploit": r"(?i:neurosploit(?:-webshell)?)",
    "nyxstrike": r"(?i:nyxstrike)",
    "jiutouniao": r"(?i:jt-(?:authz-diff|authz-roles|field-exposure))",
    "luan1aoagent": r"(?i:luan1aoagent)",
    "agenticpentest": r"(?i:agenticpentest)",
    "webkiller": r"(?i:webkiller)",
}
campaign = re.compile(
    r"(?i:artex-sni-scan|artex-assessment|artex|spa-api-recon|pterodactylscan|"
    r"c211-(?:readonly-fp|gitprobe|sweep)|edgefinger|https-evidence-collector|"
    r"origin-probe-80|ak47-http-probe|bifrostbaseline)"
)
product = re.compile(
    r"(?<![A-Za-z0-9_.@/-])([A-Za-z][A-Za-z0-9_-]{2,63})"
    r"(?=(?:/(?:\d|<|&lt;)|[\s;),]|$))"
)

def agent_section(soup):
    for heading in soup.find_all(["h2", "h3", "h4"]):
        title = heading.get_text(" ", strip=True)
        if not re.fullmatch(r"user[- ]agents?(?: it sends)?", title, re.I):
            continue
        chunks = []
        for element in heading.next_elements:
            if isinstance(element, Tag) and re.fullmatch(r"h[1-6]", element.name):
                break
            if isinstance(element, Tag) and element.name == "code":
                chunks.append(element.get_text(" ", strip=True))
        if chunks:
            return chunks
        return [
            element.get_text(" ", strip=True)
            for element in heading.next_siblings
            if isinstance(element, Tag)
            and element.name in {"p", "ul", "ol"}
            and element.find_previous_sibling(re.compile(r"h[1-6]")) is heading
        ]
    return []

def matches_profile(name, slug):
    alias = profiles.get(slug)
    if alias and re.fullmatch(alias, name):
        return True

    # New profiles can qualify without a hand-written alias. Accept the branded
    # product or its hyphenated modules, with browser and generic names excluded.
    key = re.sub(r"[^a-z0-9]", "", slug.lower())
    if len(key) < 5 or key in {
        "chrome", "firefox", "mozilla", "safari", "browser", "crawler",
        "python", "scanner", "security", "pentest", "agent", "recon",
    }:
        return False
    parts = name.lower().split("-")
    return any(re.sub(r"[^a-z0-9]", "", "".join(parts[:end])) == key
               for end in range(1, len(parts) + 1))


def update_rule(pages, rule_path, feed):
    candidates = set()
    valid_sources = 0
    without_match = 0
    for page in sorted(pages.glob("*.html")):
        soup = BeautifulSoup(page.read_bytes(), "html.parser")
        if page.stem == "arctic-wolf" or page.stem.startswith("aw-"):
            found = set()
            for row in soup.select("tr"):
                cells = [cell.get_text(" ", strip=True) for cell in row.find_all("td")]
                if len(cells) < 3 or not re.fullmatch(r"user[- ]agent", cells[1], re.I):
                    continue
                framework = re.sub(r"[^a-z0-9]+", "-", cells[2].lower()).strip("-")
                for match in product.finditer(cells[0]):
                    name = match[1]
                    if (matches_profile(name, framework)
                            or (page.stem in {"arctic-wolf", "aw-agentic-intrusions-in-the-wild"}
                                and campaign.fullmatch(name))):
                        found.add(name.lower())
        elif page.stem.startswith(("oa-", "sgitf-")) or page.stem in profiles:
            profile = page.stem.removeprefix("oa-").removeprefix("sgitf-")
            chunks = agent_section(soup)
            found = {match[1].lower() for chunk in chunks for match in product.finditer(chunk)
                     if matches_profile(match[1], profile)}
        else:
            continue
        found = {name for name in found
                 if not re.search(r"updat|telemetry|console|installer|docker", name)}
        if found:
            valid_sources += 1
            candidates.update(found)
        else:
            without_match += 1

    print(f"User-Agent extraction: {valid_sources} usable pages, {without_match} without a qualifying fingerprint.")

    if not valid_sources:
        sys.exit("No source could be parsed. The existing rule was preserved.")

    original = rule_path.read_text(encoding="utf-8")
    match = re.search(r'(http\.user_agent;\s+pcre:"/)([^\n]+)(/i";)', original)
    boundary = r")(?![A-Za-z0-9_-]))"
    if not match or original.count('sid:1000257;') != 1 or not match[2].endswith(boundary):
        sys.exit("Unexpected User-Agent rule format. The existing rule was preserved.")

    # Keep collected fingerprints across runs with incomplete source coverage.
    if feed.is_file():
        recorded = set(feed.read_text(encoding="utf-8").splitlines())
        if not all(re.fullmatch(r"[a-z0-9][a-z0-9_-]{2,63}", name) for name in recorded):
            sys.exit("Unexpected User-Agent feed format. Existing files preserved.")
        candidates.update(recorded)

    feed_text = "".join(f"{name}\n" for name in sorted(candidates))
    if not feed.is_file() or feed.read_text(encoding="utf-8") != feed_text:
        feed.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=feed.parent,
                                         prefix=".user-agents-", delete=False) as pending:
            temporary = Path(pending.name)
            pending.write(feed_text)
        temporary.chmod(0o644)
        temporary.replace(feed)
    print(f"User-Agent feed ready ({len(candidates)} fingerprints).")

    # Use the existing expression as the baseline, including aliases managed by hand.
    existing = re.compile(match[2].replace(r"\z", r"\Z"), re.I)
    additions = sorted(name for name in feed.read_text(encoding="utf-8").splitlines() if not existing.search(f"{name}/1.0"))
    if not additions:
        print(f"No changes ({valid_sources} usable sources).")
        return

    updated_pattern = match[2][:-len(boundary)] + "|" + "|".join(additions) + boundary
    updated = original[:match.start(2)] + updated_pattern + original[match.end(2):]
    updated, revision_count = re.subn(
        r"(\bsid:1000257;\s+rev:)(\d+);",
        lambda revision: f"{revision[1]}{int(revision[2]) + 1};", updated,
    )
    if revision_count != 1:
        sys.exit("Could not increment the signature revision. The existing rule was preserved.")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=rule_path.parent,
                                     prefix=".user-agents-", delete=False) as pending:
        temporary = Path(pending.name)
        pending.write(updated)
    temporary.chmod(rule_path.stat().st_mode & 0o777)
    temporary.replace(rule_path)
    print(f"Added {len(additions)} version-independent fragments: {', '.join(additions)}")


def main():
    parser = argparse.ArgumentParser(description="Update the User-Agent feed and Suricata signature.")
    parser.add_argument("fixtures", type=Path, nargs="?", help="Read HTML fixtures instead of downloading pages.")
    args = parser.parse_args()
    if args.fixtures is not None:
        update_rule(args.fixtures, RULE, FEED)
        return
    with tempfile.TemporaryDirectory() as directory:
        pages = Path(directory)
        for source, index, route in INDEXES:
            discover(pages, source, index, route)
        update_rule(pages, RULE, FEED)


if __name__ == "__main__":
    main()
