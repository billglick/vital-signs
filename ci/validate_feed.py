#!/usr/bin/env python3
"""Validate the Vital Signs feed pair (redhat-rhel-critical.xml + redhat-rhel-critical.json) before promotion.

Run by .github/workflows/verify-and-promote.yml on every push to the
`feed-update` staging branch. Exits 0 only if BOTH files pass every check:

  * redhat-rhel-critical.xml is well-formed XML / parseable RSS; redhat-rhel-critical.json parses as JSON.
  * The advisory ID set (RHSA-YYYY:NNNNNN) is identical in XML and JSON.
  * Every item is Critical severity (XML: the severity <category>;
    JSON: the "severity" field). Any non-Critical item fails.
  * Every item has: an advisory ID, a non-empty title (JSON: "synopsis"),
    a link matching https://access.redhat.com/errata/RHSA-..., a parseable
    publication date, and at least one CVE reference.
  * Item count >= 1.
  * The channel lastBuildDate is fresh: within 3 hours of the run.
    (redhat-rhel-critical.json is a bare array of records with no generated-timestamp
    field; it is written by the same builder run as redhat-rhel-critical.xml, so the
    XML lastBuildDate is the freshness stamp for the pair.)

Usage:
    validate_feed.py [--tag-info] [redhat-rhel-critical.xml] [redhat-rhel-critical.json]

With --tag-info, on success the last line of stdout is:
    <tag-name> <item-count> <newest-advisory-id>
where <tag-name> is feed-YYYYMMDD-HHMM from the lastBuildDate in UTC.
Stdlib only.
"""

import json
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
    if not cves:
        err(f"{where}: no CVE reference found")
    return pub


def validate_xml(path):
    """Returns (ids, last_build_date, newest_id)."""
    try:
        tree = ET.parse(path)
    except ET.ParseError as e:
        err(f"redhat-rhel-critical.xml: not well-formed XML: {e}")
        return set(), None, None
    except OSError as e:
        err(f"redhat-rhel-critical.xml: cannot read {path}: {e}")
        return set(), None, None
    root = tree.getroot()
    if root.tag != "rss":
        err(f"redhat-rhel-critical.xml: root element is <{root.tag}>, expected <rss>")
        return set(), None, None
    channel = root.find("channel")
    if channel is None:
        err("redhat-rhel-critical.xml: no <channel> element")
        return set(), None, None

    lbd_raw = channel.findtext("lastBuildDate")
    last_build = parse_date(lbd_raw, "redhat-rhel-critical.xml channel lastBuildDate")
    if last_build is not None:
        age = datetime.now(timezone.utc) - last_build
        if age > MAX_AGE:
            err(f"redhat-rhel-critical.xml: lastBuildDate is stale ({age} old, max {MAX_AGE})")
        elif age < -MAX_FUTURE_SKEW:
            err(f"redhat-rhel-critical.xml: lastBuildDate is {-age} in the future")

    items = channel.findall("item")
    if len(items) < 1:
        err("redhat-rhel-critical.xml: item count is 0")
    ids = set()
    newest_id, newest_pub = None, None
    for i, item in enumerate(items):
        guid = (item.findtext("guid") or "").strip()
        where = f"redhat-rhel-critical.xml item {guid or i}"
        cats = [(c.text or "").strip() for c in item.findall("category")]
        sev_cats = [c for c in cats if c in SEVERITY_WORDS]
        if sev_cats != ["Critical"]:
            err(f"{where}: severity categories {sev_cats}, expected ['Critical']")
        blob = [item.findtext("title"), item.findtext("description"),
                item.findtext(CONTENT_ENCODED)]
        pub = check_item_common(where, guid, item.findtext("title"),
                                (item.findtext("link") or "").strip(),
                                item.findtext("pubDate"), blob)
        if guid:
            if guid in ids:
                err(f"{where}: duplicate advisory ID in redhat-rhel-critical.xml")
            ids.add(guid)
        if pub is not None and (newest_pub is None or pub > newest_pub):
            newest_pub, newest_id = pub, guid
    return ids, last_build, newest_id


def validate_json(path):
    """Returns set of advisory IDs."""
    try:
        with open(path, encoding="utf-8") as f:
            records = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        err(f"redhat-rhel-critical.json: cannot parse: {e}")
        return set()
    if not isinstance(records, list):
        err("redhat-rhel-critical.json: top level is not a JSON array")
        return set()
    if len(records) < 1:
        err("redhat-rhel-critical.json: item count is 0")
    ids = set()
    for i, rec in enumerate(records):
        if not isinstance(rec, dict):
            err(f"redhat-rhel-critical.json record {i}: not an object")
            continue
        adv_id = (rec.get("id") or "").strip()
        where = f"redhat-rhel-critical.json record {adv_id or i}"
        if rec.get("severity") != "Critical":
            err(f"{where}: severity {rec.get('severity')!r}, expected 'Critical'")
        cve_texts = [c.get("id", "") for c in rec.get("cves") or []
                     if isinstance(c, dict)]
        check_item_common(where, adv_id, rec.get("synopsis"),
                          (rec.get("link") or "").strip(),
                          rec.get("pubDate"), cve_texts)
        if adv_id:
            if adv_id in ids:
                err(f"{where}: duplicate advisory ID in redhat-rhel-critical.json")
            ids.add(adv_id)
    return ids


def main(argv):
    args = [a for a in argv[1:] if a != "--tag-info"]
    tag_info = "--tag-info" in argv
    xml_path = args[0] if len(args) > 0 else "redhat-rhel-critical.xml"
    json_path = args[1] if len(args) > 1 else "redhat-rhel-critical.json"

    xml_ids, last_build, newest_id = validate_xml(xml_path)
    json_ids = validate_json(json_path)

    if xml_ids and json_ids and xml_ids != json_ids:
        only_xml = sorted(xml_ids - json_ids)
        only_json = sorted(json_ids - xml_ids)
        err(f"advisory ID sets differ between redhat-rhel-critical.xml and redhat-rhel-critical.json: "
            f"only in XML: {only_xml}; only in JSON: {only_json}")

    if errors:
        for e in errors:
            print(f"VALIDATION FAILED: {e}", file=sys.stderr)
        return 1

    count = len(xml_ids)
    print(f"OK: {count} items, all Critical, XML/JSON advisory sets identical, "
          f"lastBuildDate fresh.")
    if tag_info:
        if last_build is None or newest_id is None:
            print("VALIDATION FAILED: cannot derive tag info", file=sys.stderr)
            return 1
        tag = last_build.astimezone(timezone.utc).strftime("feed-%Y%m%d-%H%M")
        print(f"{tag} {count} {newest_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
