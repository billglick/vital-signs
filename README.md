# Vital Signs

Critical-only security advisory feeds, enriched. Vital Signs watches vendor
advisory streams and republishes only the items rated **Critical**, with the
detail the vendor boilerplate leaves out: per-CVE descriptions, CVSS scores,
fixed package versions, and published mitigations. The first feed covers Red
Hat Enterprise Linux; feeds for other distributions may follow under the same
name.

The RHEL feed is an unofficial, personal filtered view of Red Hat Enterprise
Linux security advisories: Critical only (Red Hat's highest severity rating),
for the latest RHEL releases and supported EUS streams, all packages.

- **Feed:** https://billglick.github.io/vital-signs/redhat-rhel-critical.xml
- **JSON:** https://billglick.github.io/vital-signs/redhat-rhel-critical.json
- **About:** https://billglick.github.io/vital-signs/

The feed is rebuilt hourly from Red Hat's public RHSA feed and CSAF records by
`build_feed.py` (in the maintainer's workspace; this repo holds the published
output and this landing page).

## Data license and attribution

Source data: [Red Hat Security Data](https://access.redhat.com/security/data),
licensed under the
[Creative Commons Attribution 4.0 International License](https://creativecommons.org/licenses/by/4.0/).
This feed is a modified, filtered version of that data, published with
attribution; every item links to the original advisory. Not an official
Red Hat product and not affiliated with or endorsed by Red Hat, Inc. Red Hat
and Red Hat Enterprise Linux are trademarks of Red Hat, Inc.
