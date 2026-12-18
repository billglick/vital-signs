# Vital Signs

Critical-only security advisory feeds, enriched. Vital Signs watches vendor
security advisory streams and republishes only the items the vendor rates at
its highest severity, with the detail the vendor boilerplate leaves out:
per-CVE descriptions, CVSS scores, and fixed package versions. Every item
links to the original advisory.

Each feed covers one vendor stream, filtered and enriched the same way.
Feeds for other distributions and vendors may follow under the same name.
Vital Signs is an unofficial, personal project — a filtered view of the
vendors' own published advisories, not a product of any vendor named here.

- **About:** https://billglick.github.io/vital-signs/

## Feeds

### Red Hat Enterprise Linux — Critical alerts

Red Hat Enterprise Linux security advisories rated **Critical** (Red Hat's
highest severity rating) only, for the latest RHEL releases and supported
EUS streams, all packages — enriched from Red Hat's RHSA feed and CSAF
records.

- **Feed:** https://billglick.github.io/vital-signs/redhat-rhel-critical.xml
- **JSON:** https://billglick.github.io/vital-signs/redhat-rhel-critical.json

### Red Hat Enterprise Linux — Important alerts

Red Hat Enterprise Linux security advisories rated **Important** — the
severity one step below Critical in Red Hat's rating scale — for the latest
RHEL releases and supported EUS streams, all packages — enriched from Red
Hat's RHSA feed and CSAF records.

- **Feed:** https://billglick.github.io/vital-signs/redhat-rhel-important.xml
- **JSON:** https://billglick.github.io/vital-signs/redhat-rhel-important.json

Both feeds are rebuilt hourly from Red Hat's public RHSA feed and CSAF records by
`build_feed.py` (in the maintainer's workspace; this repo holds the published
output and this landing page). Updates land on a staging branch first, are
verified by CI, and only then are promoted to `main` and tagged with the
collection timestamp (`feed-YYYYMMDD-HHMM`, UTC).

## Data license and attribution

Source data: [Red Hat Security Data](https://access.redhat.com/security/data),
licensed under the
[Creative Commons Attribution 4.0 International License](https://creativecommons.org/licenses/by/4.0/).
These feeds are modified, filtered versions of that data, published with
attribution; every item links to the original advisory. Not an official
Red Hat product and not affiliated with or endorsed by Red Hat, Inc. Red Hat
and Red Hat Enterprise Linux are trademarks of Red Hat, Inc.
