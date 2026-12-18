#!/usr/bin/env python3
"""Validate the Vital Signs feed pairs before promotion.

Feeds (each an RSS XML + JSON twin, validated against its own severity):
  * rhel/critical/feed.xml  / rhel/critical/feed.json  — Critical only
  * rhel/important/feed.xml / rhel/important/feed.json — Important only

Run by .github/workflows/verify-and-promote.yml on every push to the
`feed-update` staging branch. Exits 0 only if EVERY feed passes every check:

  * The XML is well-formed / parseable RSS; the JSON parses as JSON.
  * The advisory ID set (RHSA-YYYY:NNNNNN) is identical in XML and JSON.
  * Every item carries the feed's own severity (XML: the severity
    <category>; JSON: the "severity" field). An item of any other severity
    fails — e.g. an Important item in the Critical feed, or vice versa.
  * Every item has: an advisory ID, a non-empty title (JSON: "synopsis"),
    a link matching https://access.redhat.com/errata/RHSA-..., and a
    parseable publication date. CVE references are NOT required
    (Bill, 2026-12-18): when Red Hat's CSAF document for a newly
    published advisory is not yet available, the advisory is emitted
    best-effort with zero CVE references and enriched on a later run —
    incomplete data is included, never held back.
  * Item count >= 1 per feed.
  * The channel lastBuildDate is fresh: within 3 hours of the run.
    (Each JSON file is a bare array of records with no generated-timestamp
    field; it is written by the same builder run as its XML twin, so the
    XML lastBuildDate is the freshness stamp for the pair.)

Usage:
    validate_feed.py [--tag-info]
    validate_feed.py [--tag-info] [--severity SEVERITY] [feed.xml] [feed.json]

With no file arguments, all known feeds are validated. With file arguments,
that single pair is validated against --severity (default Critical).

With --tag-info, on success the last line of stdout is:
    <tag-name> <critical-count> <critical-newest-id> <important-count> <important-newest-id>
where <tag-name> is feed-YYYYMMDD-HHMM from the Critical feed's lastBuildDate
in UTC (both feeds are written by the same builder run, so one timestamp
names the pair). In single-pair mode the line is:
    <tag-name> <count> <newest-id>
Stdlib only.
"""

import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

SEVERITY_WORDS = {"Critical", "Important", "Moderate", "Low"}
ID_RE = re.compile(r"^RHSA-\d{4}:\d{4,6}$")
LINK_RE = re.compile(r"^https://access\.redhat\.com/errata/(RHSA-\d{4}:\d{4,6})$")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
CONTENT_ENCODED = "{http://purl.org/rss/1.0/modules/content/}encoded"
MAX_AGE = timedelta(hours=3)
MAX_FUTURE_SKEW = timedelta(minutes=15)

# (xml filename, json filename, expected severity) — validated in this order;
# the first feed's lastBuildDate provides the tag timestamp.
FEEDS = [
    ("rhel/critical/feed.xml", "rhel/critical/feed.json", "Critical"),
    ("rhel/important/feed.xml", "rhel/important/feed.json", "Important"),
]

errors = []


def err(msg):
    errors.append(msg)


def parse_date(value, what):
    """Parse an RFC 822 date; record an error and return None on failure."""
    if not value or not value.strip():
        err(f"{what}: missing date")
        return None
    try:
        dt = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError):
        err(f"{what}: unparseable date {value!r}")
        return None
    if dt is None:
        err(f"{what}: unparseable date {value!r}")
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def check_item_common(where, adv_id, title, link, pubdate_raw, cve_texts):
    """Checks shared by both formats. Returns parsed pubDate or None."""
    if not adv_id or not ID_RE.match(adv_id):
        err(f"{where}: bad or missing advisory ID {adv_id!r}")
    if not title or not title.strip():
        err(f"{where}: empty title")
    m = LINK_RE.match(link or "")
    if not m:
        err(f"{where}: link {link!r} does not match "
            f"https://access.redhat.com/errata/RHSA-...")
    elif adv_id and m.group(1) != adv_id:
        err(f"{where}: link advisory {m.group(1)} != item advisory {adv_id}")
    pub = parse_date(pubdate_raw, where)
    cves = set()
    for text in cve_texts:
        if text:
            cves.update(CVE_RE.findall(text))
    # No error when `cves` is empty (Bill, 2026-12-18): an item may
    # legitimately carry zero CVE references while its CSAF document
    # is still unpublished; it is emitted best-effort and enriched on
    # a later builder run. Every other check in this function stands.
    return pub


def validate_xml(path, severity):
    """Returns (ids, last_build_date, newest_id)."""
    label = path  # full relative path: both feeds are named feed.xml
    try:
        tree = ET.parse(path)
    except ET.ParseError as e:
        err(f"{label}: not well-formed XML: {e}")
        return set(), None, None
    except OSError as e:
        err(f"{label}: cannot read {path}: {e}")
        return set(), None, None
    root = tree.getroot()
    if root.tag != "rss":
        err(f"{label}: root element is <{root.tag}>, expected <rss>")
        return set(), None, None
    channel = root.find("channel")
    if channel is None:
        err(f"{label}: no <channel> element")
        return set(), None, None

    lbd_raw = channel.findtext("lastBuildDate")
    last_build = parse_date(lbd_raw, f"{label} channel lastBuildDate")
    if last_build is not None:
        age = datetime.now(timezone.utc) - last_build
        if age > MAX_AGE:
            err(f"{label}: lastBuildDate is stale ({age} old, max {MAX_AGE})")
        elif age < -MAX_FUTURE_SKEW:
            err(f"{label}: lastBuildDate is {-age} in the future")

    items = channel.findall("item")
    if len(items) < 1:
        err(f"{label}: item count is 0")
    ids = set()
    newest_id, newest_pub = None, None
    for i, item in enumerate(items):
        guid = (item.findtext("guid") or "").strip()
        where = f"{label} item {guid or i}"
        cats = [(c.text or "").strip() for c in item.findall("category")]
        sev_cats = [c for c in cats if c in SEVERITY_WORDS]
        if sev_cats != [severity]:
            err(f"{where}: severity categories {sev_cats}, expected ['{severity}']")
        blob = [item.findtext("title"), item.findtext("description"),
                item.findtext(CONTENT_ENCODED)]
        pub = check_item_common(where, guid, item.findtext("title"),
                                (item.findtext("link") or "").strip(),
                                item.findtext("pubDate"), blob)
        if guid:
            if guid in ids:
                err(f"{where}: duplicate advisory ID in {label}")
            ids.add(guid)
        if pub is not None and (newest_pub is None or pub > newest_pub):
            newest_pub, newest_id = pub, guid
    return ids, last_build, newest_id


def validate_json(path, severity):
    """Returns set of advisory IDs."""
    label = path  # full relative path: both feeds are named feed.json
    try:
        with open(path, encoding="utf-8") as f:
            records = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        err(f"{label}: cannot parse: {e}")
        return set()
    if not isinstance(records, list):
        err(f"{label}: top level is not a JSON array")
        return set()
    if len(records) < 1:
        err(f"{label}: item count is 0")
    ids = set()
    for i, rec in enumerate(records):
        if not isinstance(rec, dict):
            err(f"{label} record {i}: not an object")
            continue
        adv_id = (rec.get("id") or "").strip()
        where = f"{label} record {adv_id or i}"
        if rec.get("severity") != severity:
            err(f"{where}: severity {rec.get('severity')!r}, expected '{severity}'")
        cve_texts = [c.get("id", "") for c in rec.get("cves") or []
                     if isinstance(c, dict)]
        check_item_common(where, adv_id, rec.get("synopsis"),
                          (rec.get("link") or "").strip(),
                          rec.get("pubDate"), cve_texts)
        if adv_id:
            if adv_id in ids:
                err(f"{where}: duplicate advisory ID in {label}")
            ids.add(adv_id)
    return ids


def validate_pair(xml_path, json_path, severity):
    """Validate one feed pair. Returns (count, last_build, newest_id)."""
    xml_ids, last_build, newest_id = validate_xml(xml_path, severity)
    json_ids = validate_json(json_path, severity)

    if xml_ids and json_ids and xml_ids != json_ids:
        only_xml = sorted(xml_ids - json_ids)
        only_json = sorted(json_ids - xml_ids)
        err(f"advisory ID sets differ between {xml_path} and "
            f"{json_path}: "
            f"only in XML: {only_xml}; only in JSON: {only_json}")
    return len(xml_ids), last_build, newest_id


def main(argv):
    tag_info = "--tag-info" in argv
    args = [a for a in argv[1:] if a != "--tag-info"]
    severity = "Critical"
    if "--severity" in args:
        i = args.index("--severity")
        severity = args[i + 1]
        args = args[:i] + args[i + 2:]

    if args:
        pairs = [(args[0], args[1] if len(args) > 1 else "", severity)]
        single = True
    else:
        pairs = FEEDS
        single = False

    results = []  # (severity, count, last_build, newest_id)
    for xml_path, json_path, sev in pairs:
        count, last_build, newest_id = validate_pair(xml_path, json_path, sev)
        results.append((sev, count, last_build, newest_id))

    if not single:
        # Phase 2 (2026-12-18): the builder emits the product page and one
        # list page per feed directory on every run; a staged tree missing
        # any of them is incomplete.
        for page in ("index.html", "rhel/index.html",
                     "rhel/critical/index.html",
                     "rhel/important/index.html"):
            if not os.path.isfile(page):
                err(f"missing generated page: {page}")

    if errors:
        for e in errors:
            print(f"VALIDATION FAILED: {e}", file=sys.stderr)
        return 1

    for sev, count, _lb, _newest in results:
        print(f"OK: {sev} feed — {count} items, all {sev}, "
              f"XML/JSON advisory sets identical, lastBuildDate fresh.")
    if tag_info:
        first = results[0]
        if first[2] is None or first[3] is None:
            print("VALIDATION FAILED: cannot derive tag info", file=sys.stderr)
            return 1
        tag = first[2].astimezone(timezone.utc).strftime("feed-%Y%m%d-%H%M")
        if single:
            print(f"{tag} {first[1]} {first[3]}")
        else:
            parts = [tag]
            for _sev, count, _lb, newest in results:
                parts += [str(count), newest]
            print(" ".join(parts))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
