# AGENTS.md

scanctl is one config-driven binary that runs the security scanners a repo's contents call for and merges their
output into one SARIF report. README.md says what it runs.

## Gate

- The gate blocks every finding the change can fix; only a CVE inside a pinned third-party image is graded against
  the commit before the change.
- Gate logic lives in scanctl, never in a repo's workflow YAML or suppression file.
- A run with nothing to compare against (scheduled, manual, local) fails on a third-party image CVE only when a newer
  tag of the pin's line, at least 7 days old, fixes it, and on every fixable own or published image CVE; a
  pull request or push run gates only on what the change adds.

## CRA texts

- Every claim in internal/cra about what the CRA requires cites its article as data (`CRA Art 13(8)`) and renders it
  with internal/cra/cite; check each article against the official text on EUR-Lex before writing it.
- Every text in internal/cra and internal/securitytxt exists in English and French.
- internal/cra/testdata/checklist.json is compared by Ukemi's CI: change a checklist item or a citation in both
  repositories.
