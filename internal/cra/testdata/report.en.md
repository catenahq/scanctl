## Gap check

acme-app 2.3.1, cyclonedx: 4 components.

### Actively exploited vulnerabilities

- **GHSA-aaaa** (CVE-2020-8203, CVE-2021-23337), high: lodash 4.17.20. Command \*injection\* Fixed in 4.17.21. EPSS 0.97.

KEV list as of 2026-12-01.

EUVD list as of 2026-12-02.

### Vulnerabilities by severity

| critical | high | medium | low | other |
|---|---|---|---|---|
| 0 | 1 | 0 | 0 | 1 |

### SBOM quality

- 2 components have no package URL or no version, so they could not be matched.
- 1 components have no version.
- 2 components have no package URL.
- 3 components have no supplier.
- The SBOM records no dependency relationships.
- The SBOM has no timestamp.

### CRA checklist

- A written record of the vulnerabilities in your product and in the components it contains, with the third-party information you used, kept with your risk assessment. The SBOM lists the components; it is not this record. (Annex I, Part II, point 1; Art. 13(7))
- A way to fix vulnerabilities without delay, shipping security updates separately from feature updates where technically feasible. (Annex I, Part II, point 2)
- A record of regular security testing and review. (Annex I, Part II, point 3)
- Public advisories for fixed vulnerabilities: description, affected products, impact, severity and how to fix. (Annex I, Part II, point 4)
- A coordinated vulnerability disclosure policy. (Annex I, Part II, point 5; Art. 13(8))
- A contact address where people can report vulnerabilities, and a single point of contact that lets users choose how to reach you. (Annex I, Part II, point 6; Art. 13(17))
- A secure way to distribute security updates without delay and free of charge (unless agreed otherwise with a business user for a tailor-made product), with advisory messages that say what to do. Each security update stays available for 10 years or the rest of the support period, whichever is longer. (Annex I, Part II, points 7, 8; Art. 13(9))
- Evidence that you ship the product without known exploitable vulnerabilities. Known means listed in public databases or known to you. This needs vulnerability matching and triage, not only an SBOM. (Annex I, Part I, point 2(a))
- A process to report vulnerabilities you find in the components you integrate to their maintainers, and to share your fixes. (Art. 13(6))
- A declared support period of at least five years (shorter only if the product is expected to be used for less), with its end month and year shown at purchase. (Art. 13(8), 13(19))
- The process to report actively exploited vulnerabilities and severe incidents through the single reporting platform, which sends each report to your national CSIRT and ENISA together: early warning within 24 hours and notification within 72 hours of becoming aware, and a final report within 14 days after a corrective or mitigating measure is available (one month after the notification for incidents). (Art. 14(1) to 14(7), Art. 16)
- A way to inform users of an actively exploited vulnerability or a severe incident, in a machine-readable format where appropriate. (Art. 14(8))

### Vulnerability matchers

- osv: ran.
- grype: not run, the binary is not installed.

### Security policy

Security policy file read from https://example.com/.well-known/security.txt.

- warning: The Expires field is missing.

This report is not legal advice.

Closing line.
