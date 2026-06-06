# Security Compliance Checker

**Automated NIST CSF & CIS Benchmark compliance assessment tool**

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://python.org)
[![Framework](https://img.shields.io/badge/Framework-NIST%20CSF-green.svg)](https://www.nist.gov/cyberframework)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## Overview

Security Compliance Checker is a Python-based tool that automates security control assessments against **NIST Cybersecurity Framework (CSF)** and **CIS Benchmarks v8**. It combines automated OS-level checks with an interactive assessment workflow to produce actionable compliance gap reports.

Built to demonstrate practical GRC automation skills — mapping controls, scoring compliance, and generating evidence-ready reports.

---

## Features

- **Automated system checks** — detects firewall status, encryption, password policies, and audit logging on Windows and Linux
- **18 NIST CSF controls** across all 5 functions: Identify, Protect, Detect, Respond, Recover
- **CIS Benchmark v8 mapping** — every control cross-referenced to its CIS equivalent
- **Risk scoring** — Critical / High / Medium / Low rating based on compliance percentage
- **Category-level breakdown** — visual progress bars per NIST CSF function
- **Three report formats** — Text, CSV (GRC platform-ready), JSON (SIEM-ingestible)
- **Actionable remediation guidance** — specific steps for every failed control
- **Zero external dependencies** — runs on Python 3.8+ standard library only

---

## Quick Start

```bash
# Clone the repository
git clone https://github.com/jasarjibran/security-compliance-checker
cd security-compliance-checker

# Run the assessment
python src/compliance_checker.py
```

No pip install needed. Pure Python standard library.

---

## Usage

```
============================================================
  SECURITY COMPLIANCE CHECKER
  NIST CSF | CIS Benchmarks v8
  github.com/jasarjibran
============================================================

  Enter organization name: Acme Corp

  Running automated system checks...
  [+] Automated checks complete: 4 controls assessed automatically

  ── IDENTIFY ──────────────────────
  [ID.AM-1] Asset Inventory
  Severity: High | CIS Control 1.1
  Check: Physical devices and systems are inventoried
  Status [Y=Pass / N=Fail / S=Skip]: N
  ...
```

---

## Sample Output

```
======================================================================
  SECURITY COMPLIANCE ASSESSMENT REPORT
  Frameworks: NIST CSF | CIS Benchmarks v8
======================================================================
  Organization : Acme Corp
  Date         : 2026-06-01 14:30:00
  Risk Rating  : HIGH
======================================================================

  EXECUTIVE SUMMARY
  --------------------------------------------------
  Overall Compliance Score : 61.1%
  Risk Rating              : HIGH
  Critical Failures        : 2
  High Failures            : 3
  Medium Failures          : 1

  NIST CSF CATEGORY BREAKDOWN
  --------------------------------------------------
  Identify     [██████░░░░░░░░░░░░░░]  33.3% (1/3 controls passed)
  Protect      [████████████░░░░░░░░]  60.0% (3/5 controls passed)
  Detect       [███████████████░░░░░]  75.0% (3/4 controls passed)
  Respond      [█████████████░░░░░░░]  66.7% (2/3 controls passed)
  Recover      [████████████████████] 100.0% (2/2 controls passed)

  FINDINGS — FAILED CONTROLS
  --------------------------------------------------
  [CRITICAL] PR.AC-1 — Identity Management
  Framework : NIST CSF | CIS Control 5.1
  Gap       : Identities and credentials are managed for authorized devices and users
  Remediate : Enforce MFA across all accounts. Review privileged access quarterly. Use Entra ID PIM.
  ...
```

---

## Report Outputs

All reports are saved to the `reports/` directory:

| Format | Use Case |
|--------|----------|
| `.txt` | Human-readable executive summary |
| `.csv` | Import into GRC platforms (ServiceNow, Archer) |
| `.json` | SIEM ingestion, API integration, dashboards |

---

## Controls Coverage

| NIST CSF Function | Controls | Key Areas |
|-------------------|----------|-----------|
| Identify | ID.AM-1, ID.AM-2, ID.RA-1 | Asset inventory, vulnerability identification |
| Protect | PR.AC-1/3, PR.DS-1/2, PR.IP-1/12 | IAM, encryption, baseline config, VM |
| Detect | DE.AE-1, DE.CM-1/3/7 | Network monitoring, UEBA, IDS/IPS |
| Respond | RS.RP-1, RS.CO-2, RS.AN-1 | IR plan, incident reporting, alert triage |
| Recover | RC.RP-1, RC.IM-1 | Recovery plan, lessons learned |

---

## Project Structure

```
security-compliance-checker/
├── src/
│   └── compliance_checker.py    # Main assessment engine
├── reports/                     # Generated reports (auto-created)
├── data/
│   └── sample_assessment.json  # Sample output for reference
├── requirements.txt
└── README.md
```

---

## Skills Demonstrated

- **GRC automation** — programmatic control mapping across NIST CSF and CIS Benchmarks
- **Python scripting** — OS-level checks, JSON/CSV output, subprocess automation
- **Security frameworks** — practical implementation of NIST CSF 5 functions
- **Risk scoring** — CVSS-style severity weighting and compliance percentage calculation
- **Evidence collection** — report generation aligned to audit and compliance workflows

---

## Author

**Jasar Jibran Manjula**
MS Cybersecurity, University of Houston | CompTIA Security+ | ISC2 CC
[LinkedIn](https://linkedin.com/in/jasarjibran) | [GitHub](https://github.com/jasarjibran)

---

## License

MIT License — free to use, modify, and distribute.
