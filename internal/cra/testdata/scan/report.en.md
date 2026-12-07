## CRA scan

acme-app 2.3.1, cyclonedx: 3 components.

### Actively exploited vulnerabilities

- **CVE-2026-0001** (GHSA-aaaa-bbbb-cccc), high: lodash 4.17.20. lodash: command injection in template Fixed in 4.17.21. EPSS 0.25.
- **CVE-2026-0002** (GHSA-mmmm-mmmm-mmmm), medium: minimist 1.2.5. Prototype pollution in minimist Fixed in 1.2.6.

KEV list as of 2026-12-06T09:30:00Z.

EUVD list as of 2026-12-07T12:00:00Z.

### Vulnerabilities by severity

| critical | high | medium | low | other |
|---|---|---|---|---|
| 1 | 1 | 1 | 1 | 0 |

### SBOM quality

- 1 components have no package URL or no version, so they could not be matched.
- 1 components have no package URL.
- 1 components have no supplier.

### CRA checklist

- **Not checkable by a scan**: A written record of the vulnerabilities in your product and in the components it contains, with the third-party information you used, kept with your risk assessment. The SBOM lists the components; it is not this record. (Annex I, Part II, point 1; Art. 13(7))
- **Not checkable by a scan**: A way to fix vulnerabilities without delay, shipping security updates separately from feature updates where technically feasible. (Annex I, Part II, point 2)
- **Not checkable by a scan**: A record of regular security testing and review. (Annex I, Part II, point 3)
- **Not checkable by a scan**: Public advisories for fixed vulnerabilities: description, affected products, impact, severity and how to fix. (Annex I, Part II, point 4)
- **Found**: A coordinated vulnerability disclosure policy. (Annex I, Part II, point 5; Art. 13(8))
- **Partly found**: A contact address where people can report vulnerabilities, and a single point of contact that lets users choose how to reach you. (Annex I, Part II, point 6; Art. 13(17))
  - Security contact found; the single point of contact for users (Art. 13(17)) is not checkable by a scan.
- **Not checkable by a scan**: A secure way to distribute security updates without delay and free of charge (unless agreed otherwise with a business user for a tailor-made product), with advisory messages that say what to do. Each security update stays available for 10 years or the rest of the support period, whichever is longer. (Annex I, Part II, points 7, 8; Art. 13(9))
- **Gap**: Evidence that you ship the product without known exploitable vulnerabilities. Known means listed in public databases or known to you. This needs vulnerability matching and triage, not only an SBOM. (Annex I, Part I, point 2(a))
- **Not checkable by a scan**: A process to report vulnerabilities you find in the components you integrate to their maintainers, and to share your fixes. (Art. 13(6))
- **Not checkable by a scan**: A declared support period of at least five years (shorter only if the product is expected to be used for less), with its end month and year shown at purchase. (Art. 13(8), 13(19))
- **Not checkable by a scan**: The process to report actively exploited vulnerabilities and severe incidents through the single reporting platform, which sends each report to your national CSIRT and ENISA together: early warning within 24 hours and notification within 72 hours of becoming aware, and a final report within 14 days after a corrective or mitigating measure is available (one month after the notification for incidents). (Art. 14(1) to 14(7), Art. 16)
- **Not checkable by a scan**: A way to inform users of an actively exploited vulnerability or a severe incident, in a machine-readable format where appropriate. (Art. 14(8))

### Vulnerability matchers

- trivy: ran.
- osv-scanner: ran.
- CISA KEV: copy fetched 2026-12-07T12:00:00Z, 0 h old.
- ENISA EUVD: copy fetched 2026-12-07T12:00:00Z, 0 h old.
- FIRST EPSS: copy fetched 2026-12-07T12:00:00Z, 0 h old.

### Security policy

Security policy file read from docs/SECURITY.md.

Security policy file read from .well-known/security.txt.

- note: The file has a Policy field.

This report is not legal advice.

Track these results and the rest of the checklist in Ukemi: https://app.ukemi.dev/login?utm_source=scanctl&utm_campaign=cra
