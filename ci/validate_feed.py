#!/usr/bin/env python3
"""Validate the Vital Signs feed pairs before promotion.

Feeds (each an RSS XML + JSON twin, validated against its own severity):
  * rhel/critical/feed.xml  / rhel/critical/feed.json  — Critical only
  * rhel/important/feed.xml / rhel/important/feed.json — Important only
  * debian/critical/feed.xml  / debian/critical/feed.json  — Critical only
  * debian/important/feed.xml / debian/important/feed.json — Important only
  * ubuntu/critical/feed.xml  / ubuntu/critical/feed.json  — Critical only
  * ubuntu/important/feed.xml / ubuntu/important/feed.json — Important only

Ubuntu pairs (added 2026-12-18 with the Ubuntu product) are validated
with the analogous checks, adjusted for Ubuntu's data: advisory IDs are
USN-NNNN-R, links point at the notice's page on ubuntu.com, the JSON
title field is "title", and — because the sets are defined by Ubuntu's
own CVE priority ratings (Bill, 2026-12-18) — a set-purity rule
replaces the severity-source check: every Critical item's maximum CVE
priority (JSON: the "max_priority" field; XML: the "priority:<level>"
category) is critical or high, and every Important item's maximum is
medium, low, negligible, or absent (no priority published yet).

Every product's feeds are also checked for the CVE display order
(Bill, 2026-12-18): within each item, CVE entries are sorted by CVSS
score descending, highest first, with unscored CVEs last. The check
runs on the JSON records' cves arrays and on the XML items'
<content:encoded> "What it fixes" list entries.

Debian pairs (added 2026-12-18 with the Debian product) are validated
with the analogous checks, adjusted for Debian's data: advisory IDs are
DSA-NNNN-R / DLA-NNNN-R, links point at the advisory's Debian Security
Tracker page, the JSON title field is "title", and — because Debian
assigns no severity ratings and Vital Signs defines the sets by NVD
score (Bill, 2026-12-18) — a set-purity rule replaces the RHEL
severity-source check: every Critical item's headline score (the
highest CVSS among its CVEs) is >= 9.0, and every Important item's
headline is < 9.0 or absent (not yet scored). The --tag-info line is
unchanged: it still reports the RHEL pairs only, in the original
format, because the promote workflow parses exactly those fields.

Run by .github/workflows/verify-and-promote.yml on every push to the
`feed-update` staging branch. Exits 0 only if EVERY feed passes every check:

  * The XML is well-formed / parseable RSS; the JSON parses as JSON.
  * Feeds split (site package, 2026-12-18; data-policy.md): the JSON
    carries the FULL retained set (rolling 12 months) and the RSS
    carries only the recent window (roughly the last 7 days, with a
    floor of the newest 5 items). The XML/JSON advisory-ID identity
    check therefore becomes: every RSS advisory ID must appear in the
    JSON set (RSS ⊆ JSON). Severity purity is still checked in both
    formats, and both formats must be non-empty.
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
DEB_ID_RE = re.compile(r"^(?:DSA|DLA)-\d+-\d+$")
DEB_LINK_RE = re.compile(
    r"^https://security-tracker\.debian\.org/tracker/((?:DSA|DLA)-\d+-\d+)$")
DEB_CRITICAL_MIN = 9.0  # Vital Signs' Debian set definition (Bill, 2026-12-18)
UBU_ID_RE = re.compile(r"^USN-\d+-\d+$")
UBU_LINK_RE = re.compile(
    r"^https://ubuntu\.com/security/notices/(USN-\d+-\d+)$")
UBU_TOP_PRIORITIES = {"critical", "high"}  # the Ubuntu Critical set (Bill, 2026-12-18)
UBU_LOWER_PRIORITIES = {"medium", "low", "negligible"}
LI_CVSS_RE = re.compile(r"^CVSS (\d+\.\d+)")
TITLE_CVSS_RE = re.compile(r"CVSS (\d+\.\d+)$")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
CONTENT_ENCODED = "{http://purl.org/rss/1.0/modules/content/}encoded"
MAX_AGE = timedelta(hours=3)
MAX_FUTURE_SKEW = timedelta(minutes=15)

# (xml filename, json filename, expected severity, kind) — validated in
# this order; the RHEL pairs stay first because the first feed's
# lastBuildDate provides the tag timestamp.
FEEDS = [
    ("rhel/critical/feed.xml", "rhel/critical/feed.json", "Critical", "rhel"),
    ("rhel/important/feed.xml", "rhel/important/feed.json", "Important", "rhel"),
    ("debian/critical/feed.xml", "debian/critical/feed.json", "Critical", "debian"),
    ("debian/important/feed.xml", "debian/important/feed.json", "Important", "debian"),
    ("ubuntu/critical/feed.xml", "ubuntu/critical/feed.json", "Critical", "ubuntu"),
    ("ubuntu/important/feed.xml", "ubuntu/important/feed.json", "Important", "ubuntu"),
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


def check_item_common(where, adv_id, title, link, pubdate_raw, cve_texts,
                      id_re=ID_RE, link_re=LINK_RE,
                      link_desc="https://access.redhat.com/errata/RHSA-..."):
    """Checks shared by both formats. Returns parsed pubDate or None.
    The ID/link patterns are per product kind (RHEL defaults; Debian
    passes its DSA/DLA patterns)."""
    if not adv_id or not id_re.match(adv_id):
        err(f"{where}: bad or missing advisory ID {adv_id!r}")
    if not title or not title.strip():
        err(f"{where}: empty title")
    m = link_re.match(link or "")
    if not m:
        err(f"{where}: link {link!r} does not match {link_desc}")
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


def check_debian_purity(where, severity, headline):
    """Debian set purity (Bill, 2026-12-18): the sets are defined by the
    headline NVD score — Critical holds headline >= 9.0 only; Important
    holds headline < 9.0 or no score yet."""
    if severity == "Critical":
        if headline is None:
            err(f"{where}: unscored item in the Critical feed "
                f"(Critical requires a headline score >= {DEB_CRITICAL_MIN})")
        elif headline < DEB_CRITICAL_MIN:
            err(f"{where}: headline score {headline} in the Critical feed "
                f"(< {DEB_CRITICAL_MIN})")
    else:
        if headline is not None and headline >= DEB_CRITICAL_MIN:
            err(f"{where}: headline score {headline} in the Important feed "
                f"(>= {DEB_CRITICAL_MIN} belongs in Critical)")


def check_ubuntu_purity(where, severity, max_priority):
    """Ubuntu set purity (Bill, 2026-12-18): the sets are defined by
    Ubuntu's own CVE priority ratings — Critical holds notices whose
    maximum CVE priority is critical or high; Important holds maximum
    medium / low / negligible, or no priority published yet (None)."""
    if severity == "Critical":
        if max_priority not in UBU_TOP_PRIORITIES:
            err(f"{where}: max Ubuntu priority {max_priority!r} in the "
                f"Critical feed (requires critical or high)")
    else:
        if max_priority is not None and max_priority not in UBU_LOWER_PRIORITIES:
            err(f"{where}: max Ubuntu priority {max_priority!r} in the "
                f"Important feed (belongs in Critical)")


def check_cve_order(where, scores):
    """CVE display order (Bill, 2026-12-18 — all products): scores in
    emitted order must be non-increasing, and no scored entry may
    follow an unscored one (unscored CVEs go last)."""
    seen_unscored = False
    prev = None
    for score in scores:
        if score is None:
            seen_unscored = True
            continue
        if seen_unscored:
            err(f"{where}: scored CVE (CVSS {score}) listed after an "
                f"unscored CVE — CVEs must be score-descending, "
                f"unscored last")
            return
        if prev is not None and score > prev:
            err(f"{where}: CVE scores out of order — CVSS {score} "
                f"follows CVSS {prev} (must be descending)")
            return
        prev = score


def validate_xml(path, severity, kind="rhel"):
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
        if kind == "debian":
            pub = check_item_common(
                where, guid, item.findtext("title"),
                (item.findtext("link") or "").strip(),
                item.findtext("pubDate"), blob,
                id_re=DEB_ID_RE, link_re=DEB_LINK_RE,
                link_desc="https://security-tracker.debian.org/tracker/DSA-...")
            # Debian XML purity: the headline score rides in the title's
            # trailing CVSS element (absent when unscored).
            tm = TITLE_CVSS_RE.search((item.findtext("title") or "").strip())
            check_debian_purity(where, severity,
                                float(tm.group(1)) if tm else None)
        elif kind == "ubuntu":
            pub = check_item_common(
                where, guid, item.findtext("title"),
                (item.findtext("link") or "").strip(),
                item.findtext("pubDate"), blob,
                id_re=UBU_ID_RE, link_re=UBU_LINK_RE,
                link_desc="https://ubuntu.com/security/notices/USN-...")
            # Ubuntu XML purity: the notice's maximum CVE priority
            # rides as a "priority:<level>" category ("priority:none"
            # when no CVE carries one yet).
            pri_cats = [c[len("priority:"):] for c in cats
                        if c.startswith("priority:")]
            max_pri = (pri_cats[0] if pri_cats else None)
            if max_pri == "none":
                max_pri = None
            if len(pri_cats) != 1:
                err(f"{where}: priority categories {pri_cats}, expected "
                    f"exactly one 'priority:<level>' category")
            check_ubuntu_purity(where, severity, max_pri)
        else:
            pub = check_item_common(where, guid, item.findtext("title"),
                                    (item.findtext("link") or "").strip(),
                                    item.findtext("pubDate"), blob)
        # CVE display order (all products): the scores heading each
        # "What it fixes" list entry in the item body must be
        # descending, unscored entries last.
        content = item.findtext(CONTENT_ENCODED) or ""
        li_scores = []
        for li in re.findall(r"<li>(.*?)</li>", content, re.S):
            m = LI_CVSS_RE.match(li.strip())
            li_scores.append(float(m.group(1)) if m else None)
        check_cve_order(where, li_scores)
        if guid:
            if guid in ids:
                err(f"{where}: duplicate advisory ID in {label}")
            ids.add(guid)
        if pub is not None and (newest_pub is None or pub > newest_pub):
            newest_pub, newest_id = pub, guid
    return ids, last_build, newest_id


def validate_json(path, severity, kind="rhel"):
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
        if kind == "debian":
            check_item_common(where, adv_id, rec.get("title"),
                              (rec.get("link") or "").strip(),
                              rec.get("pubDate"), cve_texts,
                              id_re=DEB_ID_RE, link_re=DEB_LINK_RE,
                              link_desc="https://security-tracker.debian.org/tracker/DSA-...")
            # Debian JSON purity: the record carries its headline score.
            check_debian_purity(where, severity, rec.get("worst_cvss"))
        elif kind == "ubuntu":
            check_item_common(where, adv_id, rec.get("title"),
                              (rec.get("link") or "").strip(),
                              rec.get("pubDate"), cve_texts,
                              id_re=UBU_ID_RE, link_re=UBU_LINK_RE,
                              link_desc="https://ubuntu.com/security/notices/USN-...")
            # Ubuntu JSON purity: the record carries its maximum CVE
            # priority.
            check_ubuntu_purity(where, severity, rec.get("max_priority"))
        else:
            check_item_common(where, adv_id, rec.get("synopsis"),
                              (rec.get("link") or "").strip(),
                              rec.get("pubDate"), cve_texts)
        # CVE display order (all products): the record's cves array
        # must be score-descending, unscored last.
        check_cve_order(where, [c.get("cvss") if isinstance(c, dict)
                                else None
                                for c in rec.get("cves") or []])
        if adv_id:
            if adv_id in ids:
                err(f"{where}: duplicate advisory ID in {label}")
            ids.add(adv_id)
    return ids


def validate_pair(xml_path, json_path, severity, kind="rhel"):
    """Validate one feed pair. Returns (count, last_build, newest_id).

    The count is the RSS item count (the tag-info line and the OK
    summary keep their pre-split meaning: they describe the RSS
    feed). Since the feeds split (2026-12-18), the RSS set must be a
    subset of the JSON full set — an RSS advisory missing from the
    JSON fails; JSON advisories beyond the RSS window are expected
    and are not an error."""
    xml_ids, last_build, newest_id = validate_xml(xml_path, severity, kind)
    json_ids = validate_json(json_path, severity, kind)

    if xml_ids and json_ids and not xml_ids <= json_ids:
        only_xml = sorted(xml_ids - json_ids)
        err(f"RSS advisory IDs are not a subset of the JSON set "
            f"between {xml_path} and {json_path}: "
            f"only in XML: {only_xml}")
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
        pairs = [(args[0], args[1] if len(args) > 1 else "", severity, "rhel")]
        single = True
    else:
        pairs = FEEDS
        single = False

    results = []  # (severity, count, last_build, newest_id, kind)
    for xml_path, json_path, sev, kind in pairs:
        count, last_build, newest_id = validate_pair(
            xml_path, json_path, sev, kind)
        results.append((sev, count, last_build, newest_id, kind))

    if not single:
        # Phase 2 (2026-12-18): the builder emits the product page and one
        # list page per feed directory on every run; a staged tree missing
        # any of them is incomplete. The Debian pages joined the list when
        # the Debian product shipped (2026-12-18).
        for page in ("index.html", "rhel/index.html",
                     "rhel/critical/index.html",
                     "rhel/important/index.html",
                     "debian/index.html",
                     "debian/critical/index.html",
                     "debian/important/index.html",
                     "ubuntu/index.html",
                     "ubuntu/critical/index.html",
                     "ubuntu/important/index.html",
                     "search/index.html"):
            if not os.path.isfile(page):
                err(f"missing generated page: {page}")
        # The search index (site package, 2026-12-18): emitted by the
        # builder at the site root on every run.
        if not os.path.isfile("search-index.json"):
            err("missing generated file: search-index.json")

    if errors:
        for e in errors:
            print(f"VALIDATION FAILED: {e}", file=sys.stderr)
        return 1

    for sev, count, _lb, _newest, kind in results:
        print(f"OK: {kind} {sev} feed — {count} RSS items, all {sev}, "
              f"RSS advisory set is a subset of the JSON full set, "
              f"lastBuildDate fresh.")
    if tag_info:
        # The tag line keeps its original RHEL-only shape (the promote
        # workflow parses exactly: tag, RHEL Critical count/newest, RHEL
        # Important count/newest); Debian pairs are validated above but
        # do not extend the line.
        rhel = [r for r in results if r[4] == "rhel"]
        first = rhel[0]
        if first[2] is None or first[3] is None:
            print("VALIDATION FAILED: cannot derive tag info", file=sys.stderr)
            return 1
        tag = first[2].astimezone(timezone.utc).strftime("feed-%Y%m%d-%H%M")
        if single:
            print(f"{tag} {first[1]} {first[3]}")
        else:
            parts = [tag]
            for _sev, count, _lb, newest, _kind in rhel:
                parts += [str(count), newest]
            print(" ".join(parts))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
