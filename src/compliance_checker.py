"""
Security Compliance Checker
Automated assessment tool for NIST CSF and CIS Benchmark controls.
Author: Jasar Jibran Manjula
GitHub: https://github.com/jasarjibran
"""

import json
import csv
import os
import platform
import subprocess
import datetime
from pathlib import Path


# ─────────────────────────────────────────────
# NIST CSF + CIS BENCHMARK CONTROL DEFINITIONS
# ─────────────────────────────────────────────

CONTROLS = {
    # ── IDENTIFY ──────────────────────────────
    "ID.AM-1": {
        "name": "Asset Inventory",
        "framework": "NIST CSF",
        "category": "Identify",
        "description": "Physical devices and systems are inventoried",
        "severity": "High",
        "cis_mapping": "CIS Control 1.1",
    },
    "ID.AM-2": {
        "name": "Software Inventory",
        "framework": "NIST CSF",
        "category": "Identify",
        "description": "Software platforms and applications are inventoried",
        "severity": "High",
        "cis_mapping": "CIS Control 2.1",
    },
    "ID.RA-1": {
        "name": "Vulnerability Identification",
        "framework": "NIST CSF",
        "category": "Identify",
        "description": "Asset vulnerabilities are identified and documented",
        "severity": "High",
        "cis_mapping": "CIS Control 7.1",
    },

    # ── PROTECT ───────────────────────────────
    "PR.AC-1": {
        "name": "Identity Management",
        "framework": "NIST CSF",
        "category": "Protect",
        "description": "Identities and credentials are managed for authorized devices and users",
        "severity": "Critical",
        "cis_mapping": "CIS Control 5.1",
    },
    "PR.AC-3": {
        "name": "Remote Access Management",
        "framework": "NIST CSF",
        "category": "Protect",
        "description": "Remote access is managed",
        "severity": "High",
        "cis_mapping": "CIS Control 12.3",
    },
    "PR.DS-1": {
        "name": "Data at Rest Protection",
        "framework": "NIST CSF",
        "category": "Protect",
        "description": "Data-at-rest is protected",
        "severity": "High",
        "cis_mapping": "CIS Control 3.4",
    },
    "PR.DS-2": {
        "name": "Data in Transit Protection",
        "framework": "NIST CSF",
        "category": "Protect",
        "description": "Data-in-transit is protected",
        "severity": "High",
        "cis_mapping": "CIS Control 3.5",
    },
    "PR.IP-1": {
        "name": "Baseline Configuration",
        "framework": "NIST CSF",
        "category": "Protect",
        "description": "A baseline configuration of IT systems is maintained",
        "severity": "Medium",
        "cis_mapping": "CIS Control 4.1",
    },
    "PR.IP-12": {
        "name": "Vulnerability Management Plan",
        "framework": "NIST CSF",
        "category": "Protect",
        "description": "A vulnerability management plan is developed and implemented",
        "severity": "High",
        "cis_mapping": "CIS Control 7.4",
    },

    # ── DETECT ────────────────────────────────
    "DE.AE-1": {
        "name": "Network Baseline",
        "framework": "NIST CSF",
        "category": "Detect",
        "description": "A baseline of network operations is established",
        "severity": "Medium",
        "cis_mapping": "CIS Control 13.1",
    },
    "DE.CM-1": {
        "name": "Network Monitoring",
        "framework": "NIST CSF",
        "category": "Detect",
        "description": "The network is monitored to detect potential cybersecurity events",
        "severity": "Critical",
        "cis_mapping": "CIS Control 13.6",
    },
    "DE.CM-3": {
        "name": "Personnel Activity Monitoring",
        "framework": "NIST CSF",
        "category": "Detect",
        "description": "Personnel activity is monitored to detect potential cybersecurity events",
        "severity": "High",
        "cis_mapping": "CIS Control 16.6",
    },
    "DE.CM-7": {
        "name": "Unauthorized Activity Detection",
        "framework": "NIST CSF",
        "category": "Detect",
        "description": "Monitoring for unauthorized personnel, connections, and software is performed",
        "severity": "High",
        "cis_mapping": "CIS Control 13.8",
    },

    # ── RESPOND ───────────────────────────────
    "RS.RP-1": {
        "name": "Response Plan",
        "framework": "NIST CSF",
        "category": "Respond",
        "description": "Response plan is executed during or after a cybersecurity incident",
        "severity": "Critical",
        "cis_mapping": "CIS Control 17.1",
    },
    "RS.CO-2": {
        "name": "Incident Reporting",
        "framework": "NIST CSF",
        "category": "Respond",
        "description": "Incidents are reported consistent with established criteria",
        "severity": "High",
        "cis_mapping": "CIS Control 17.3",
    },
    "RS.AN-1": {
        "name": "Investigation Notifications",
        "framework": "NIST CSF",
        "category": "Respond",
        "description": "Notifications from detection systems are investigated",
        "severity": "High",
        "cis_mapping": "CIS Control 17.4",
    },

    # ── RECOVER ───────────────────────────────
    "RC.RP-1": {
        "name": "Recovery Plan",
        "framework": "NIST CSF",
        "category": "Recover",
        "description": "Recovery plan is executed during or after a cybersecurity incident",
        "severity": "High",
        "cis_mapping": "CIS Control 17.1",
    },
    "RC.IM-1": {
        "name": "Recovery Plan Improvement",
        "framework": "NIST CSF",
        "category": "Recover",
        "description": "Recovery plans incorporate lessons learned",
        "severity": "Medium",
        "cis_mapping": "CIS Control 17.8",
    },
}


REMEDIATION = {
    "ID.AM-1": "Deploy asset discovery tools (e.g., Nmap, Qualys). Maintain a CMDB updated quarterly.",
    "ID.AM-2": "Implement software inventory via SCCM or similar. Run automated scans monthly.",
    "ID.RA-1": "Deploy Nessus or Qualys for weekly vulnerability scans. Document findings in a risk register.",
    "PR.AC-1": "Enforce MFA across all accounts. Review privileged access quarterly. Use Entra ID PIM.",
    "PR.AC-3": "Enforce VPN with MFA. Log all remote sessions. Review access logs weekly.",
    "PR.DS-1": "Enable BitLocker/FileVault for endpoint encryption. Encrypt databases at rest.",
    "PR.DS-2": "Enforce TLS 1.2+ for all data in transit. Disable legacy protocols (SSL, TLS 1.0/1.1).",
    "PR.IP-1": "Document and enforce CIS hardening benchmarks. Use SCM tools for drift detection.",
    "PR.IP-12": "Establish a formal VM program with SLAs: Critical=24hr, High=7days, Medium=30days.",
    "DE.AE-1": "Document network topology. Establish baseline traffic patterns using SIEM dashboards.",
    "DE.CM-1": "Deploy SIEM (Splunk/Sentinel). Configure alerts for anomalous traffic and IOCs.",
    "DE.CM-3": "Enable user behavior analytics (UEBA). Monitor privileged account activity in SIEM.",
    "DE.CM-7": "Configure IDS/IPS. Alert on unauthorized software installs and lateral movement.",
    "RS.RP-1": "Develop and test an Incident Response Plan aligned to NIST SP 800-61. Tabletop annually.",
    "RS.CO-2": "Define incident classification criteria. Establish escalation paths and notification SLAs.",
    "RS.AN-1": "Configure SIEM alert triage workflows. Document investigation steps in runbooks.",
    "RC.RP-1": "Develop a Business Continuity and Disaster Recovery plan. Test restoration quarterly.",
    "RC.IM-1": "Conduct post-incident reviews after every significant incident. Update playbooks.",
}


# ─────────────────────────────────────────────
# AUTOMATED SYSTEM CHECKS
# ─────────────────────────────────────────────

def check_windows():
    """Run automated checks on Windows systems."""
    results = {}
    try:
        # Check if BitLocker is enabled
        bl = subprocess.run(
            ["manage-bde", "-status"],
            capture_output=True, text=True, timeout=10
        )
        results["PR.DS-1"] = "Protection On" in bl.stdout

        # Check Windows Firewall
        fw = subprocess.run(
            ["netsh", "advfirewall", "show", "allprofiles", "state"],
            capture_output=True, text=True, timeout=10
        )
        results["DE.CM-1"] = "ON" in fw.stdout.upper()

        # Check Windows Defender status
        wd = subprocess.run(
            ["powershell", "-Command",
             "Get-MpComputerStatus | Select-Object -ExpandProperty RealTimeProtectionEnabled"],
            capture_output=True, text=True, timeout=10
        )
        results["DE.CM-7"] = "True" in wd.stdout

        # Check password policy
        pp = subprocess.run(
            ["net", "accounts"],
            capture_output=True, text=True, timeout=10
        )
        results["PR.AC-1"] = "Minimum password length" in pp.stdout

    except Exception:
        pass
    return results


def check_linux():
    """Run automated checks on Linux systems."""
    results = {}
    try:
        # Check UFW/iptables firewall
        ufw = subprocess.run(
            ["ufw", "status"],
            capture_output=True, text=True, timeout=10
        )
        results["DE.CM-1"] = "active" in ufw.stdout.lower()

        # Check SSH config - password auth disabled
        ssh_conf = Path("/etc/ssh/sshd_config")
        if ssh_conf.exists():
            content = ssh_conf.read_text()
            results["PR.AC-3"] = "PasswordAuthentication no" in content

        # Check if auditd is running
        audit = subprocess.run(
            ["systemctl", "is-active", "auditd"],
            capture_output=True, text=True, timeout=10
        )
        results["DE.CM-3"] = "active" in audit.stdout

        # Check automatic updates
        apt_conf = Path("/etc/apt/apt.conf.d/20auto-upgrades")
        if apt_conf.exists():
            content = apt_conf.read_text()
            results["PR.IP-12"] = 'APT::Periodic::Unattended-Upgrade "1"' in content

    except Exception:
        pass
    return results


def run_automated_checks():
    """Run OS-appropriate automated checks."""
    system = platform.system()
    print(f"  [*] Running automated checks on {system}...")
    if system == "Windows":
        return check_windows()
    elif system == "Linux":
        return check_linux()
    return {}


# ─────────────────────────────────────────────
# INTERACTIVE ASSESSMENT
# ─────────────────────────────────────────────

def run_interactive_assessment(auto_results):
    """Prompt user for manual assessment of controls."""
    findings = {}
    print("\n" + "="*60)
    print("  MANUAL CONTROL ASSESSMENT")
    print("  Answer Y/N for each control (or Enter to skip)")
    print("="*60 + "\n")

    current_category = ""
    for control_id, control in CONTROLS.items():
        # Print category header
        if control["category"] != current_category:
            current_category = control["category"]
            print(f"\n  ── {current_category.upper()} ──────────────────────")

        # Use automated result if available
        if control_id in auto_results:
            status = auto_results[control_id]
            status_str = "PASS (auto)" if status else "FAIL (auto)"
            print(f"  [{control_id}] {control['name']}: {status_str}")
            findings[control_id] = status
            continue

        # Manual prompt
        print(f"\n  [{control_id}] {control['name']}")
        print(f"  Severity: {control['severity']} | {control['cis_mapping']}")
        print(f"  Check: {control['description']}")
        answer = input("  Status [Y=Pass / N=Fail / S=Skip]: ").strip().upper()

        if answer == "Y":
            findings[control_id] = True
        elif answer == "N":
            findings[control_id] = False
        else:
            findings[control_id] = None  # skipped

    return findings


# ─────────────────────────────────────────────
# SCORING ENGINE
# ─────────────────────────────────────────────

def calculate_scores(findings):
    """Calculate compliance scores by category and overall."""
    category_scores = {}
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0}
    severity_fails = {"Critical": 0, "High": 0, "Medium": 0}

    for control_id, status in findings.items():
        if status is None:
            continue
        control = CONTROLS[control_id]
        cat = control["category"]
        sev = control["severity"]

        if cat not in category_scores:
            category_scores[cat] = {"pass": 0, "fail": 0, "total": 0}

        category_scores[cat]["total"] += 1
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

        if status:
            category_scores[cat]["pass"] += 1
        else:
            category_scores[cat]["fail"] += 1
            severity_fails[sev] = severity_fails.get(sev, 0) + 1

    # Calculate percentages
    for cat in category_scores:
        total = category_scores[cat]["total"]
        passed = category_scores[cat]["pass"]
        category_scores[cat]["pct"] = round((passed / total) * 100, 1) if total > 0 else 0

    # Overall
    total_assessed = sum(1 for v in findings.values() if v is not None)
    total_pass = sum(1 for v in findings.values() if v is True)
    overall_pct = round((total_pass / total_assessed) * 100, 1) if total_assessed > 0 else 0

    return category_scores, overall_pct, severity_fails


def get_risk_rating(score):
    """Map compliance score to risk rating."""
    if score >= 90:
        return "LOW"
    elif score >= 70:
        return "MEDIUM"
    elif score >= 50:
        return "HIGH"
    else:
        return "CRITICAL"


# ─────────────────────────────────────────────
# REPORT GENERATION
# ─────────────────────────────────────────────

def generate_text_report(org_name, findings, category_scores, overall_pct, severity_fails):
    """Generate a formatted text compliance report."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    risk_rating = get_risk_rating(overall_pct)
    report_lines = []

    report_lines.append("=" * 70)
    report_lines.append("  SECURITY COMPLIANCE ASSESSMENT REPORT")
    report_lines.append("  Frameworks: NIST CSF | CIS Benchmarks v8")
    report_lines.append("=" * 70)
    report_lines.append(f"  Organization : {org_name}")
    report_lines.append(f"  Date         : {timestamp}")
    report_lines.append(f"  Assessor     : Security Compliance Checker v1.0")
    report_lines.append(f"  Platform     : {platform.system()} {platform.release()}")
    report_lines.append("=" * 70)

    # Executive Summary
    report_lines.append("\n  EXECUTIVE SUMMARY")
    report_lines.append("  " + "-" * 50)
    report_lines.append(f"  Overall Compliance Score : {overall_pct}%")
    report_lines.append(f"  Risk Rating              : {risk_rating}")
    report_lines.append(f"  Critical Failures        : {severity_fails.get('Critical', 0)}")
    report_lines.append(f"  High Failures            : {severity_fails.get('High', 0)}")
    report_lines.append(f"  Medium Failures          : {severity_fails.get('Medium', 0)}")

    # Category Breakdown
    report_lines.append("\n  NIST CSF CATEGORY BREAKDOWN")
    report_lines.append("  " + "-" * 50)
    for cat, scores in category_scores.items():
        bar_filled = int(scores["pct"] / 5)
        bar = "█" * bar_filled + "░" * (20 - bar_filled)
        report_lines.append(
            f"  {cat:<12} [{bar}] {scores['pct']:>5}% "
            f"({scores['pass']}/{scores['total']} controls passed)"
        )

    # Findings — Failures Only
    report_lines.append("\n  FINDINGS — FAILED CONTROLS")
    report_lines.append("  " + "-" * 50)

    failures = [
        (cid, findings[cid])
        for cid in findings
        if findings[cid] is False
    ]

    if not failures:
        report_lines.append("  ✓ No failed controls detected.")
    else:
        # Sort by severity
        sev_order = {"Critical": 0, "High": 1, "Medium": 2}
        failures.sort(key=lambda x: sev_order.get(CONTROLS[x[0]]["severity"], 3))

        for control_id, _ in failures:
            control = CONTROLS[control_id]
            report_lines.append(f"\n  [{control['severity'].upper()}] {control_id} — {control['name']}")
            report_lines.append(f"  Framework : {control['framework']} | {control['cis_mapping']}")
            report_lines.append(f"  Gap       : {control['description']}")
            report_lines.append(f"  Remediate : {REMEDIATION.get(control_id, 'Review and implement applicable controls.')}")

    # Passed Controls
    report_lines.append("\n  PASSED CONTROLS")
    report_lines.append("  " + "-" * 50)
    passes = [cid for cid, v in findings.items() if v is True]
    for cid in passes:
        report_lines.append(f"  ✓ {cid} — {CONTROLS[cid]['name']}")

    report_lines.append("\n" + "=" * 70)
    report_lines.append("  END OF REPORT")
    report_lines.append("=" * 70 + "\n")

    return "\n".join(report_lines)


def save_csv_report(org_name, findings, output_dir):
    """Save findings to CSV for import into GRC platforms."""
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = output_dir / f"compliance_{org_name.replace(' ', '_')}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Control ID", "Control Name", "Framework", "CIS Mapping",
            "Category", "Severity", "Status", "Gap Description", "Remediation"
        ])
        for control_id, status in findings.items():
            if status is None:
                status_str = "Not Assessed"
            elif status:
                status_str = "PASS"
            else:
                status_str = "FAIL"
            control = CONTROLS[control_id]
            writer.writerow([
                control_id,
                control["name"],
                control["framework"],
                control["cis_mapping"],
                control["category"],
                control["severity"],
                status_str,
                control["description"],
                REMEDIATION.get(control_id, "N/A") if not status else "N/A"
            ])

    return filename


def save_json_report(org_name, findings, category_scores, overall_pct, severity_fails, output_dir):
    """Save full assessment results as JSON."""
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = output_dir / f"compliance_{org_name.replace(' ', '_')}_{timestamp}.json"

    report_data = {
        "metadata": {
            "organization": org_name,
            "timestamp": datetime.datetime.now().isoformat(),
            "frameworks": ["NIST CSF", "CIS Benchmarks v8"],
            "tool": "Security Compliance Checker v1.0",
            "platform": f"{platform.system()} {platform.release()}"
        },
        "summary": {
            "overall_score": overall_pct,
            "risk_rating": get_risk_rating(overall_pct),
            "severity_failures": severity_fails,
            "category_scores": category_scores
        },
        "findings": {
            cid: {
                "status": "PASS" if v is True else ("FAIL" if v is False else "NOT_ASSESSED"),
                "control_name": CONTROLS[cid]["name"],
                "severity": CONTROLS[cid]["severity"],
                "framework": CONTROLS[cid]["framework"],
                "cis_mapping": CONTROLS[cid]["cis_mapping"],
                "remediation": REMEDIATION.get(cid, "N/A") if v is False else "N/A"
            }
            for cid, v in findings.items()
        }
    }

    with open(filename, "w") as f:
        json.dump(report_data, f, indent=2)

    return filename


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def main():
    print("\n" + "=" * 60)
    print("  SECURITY COMPLIANCE CHECKER")
    print("  NIST CSF | CIS Benchmarks v8")
    print("  github.com/jasarjibran")
    print("=" * 60)

    # Get organization name
    org_name = input("\n  Enter organization name: ").strip()
    if not org_name:
        org_name = "Unknown Organization"

    # Run automated checks
    print("\n  Running automated system checks...")
    auto_results = run_automated_checks()
    print(f"  [+] Automated checks complete: {len(auto_results)} controls assessed automatically")

    # Run interactive assessment
    findings = run_interactive_assessment(auto_results)

    # Calculate scores
    category_scores, overall_pct, severity_fails = calculate_scores(findings)

    # Generate reports
    output_dir = Path("reports")
    output_dir.mkdir(exist_ok=True)

    text_report = generate_text_report(
        org_name, findings, category_scores, overall_pct, severity_fails
    )

    # Print to console
    print("\n" + text_report)

    # Save reports
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    txt_file = output_dir / f"compliance_{org_name.replace(' ', '_')}_{timestamp}.txt"
    txt_file.write_text(text_report)

    csv_file = save_csv_report(org_name, findings, output_dir)
    json_file = save_json_report(
        org_name, findings, category_scores, overall_pct, severity_fails, output_dir
    )

    print(f"  Reports saved:")
    print(f"    Text : {txt_file}")
    print(f"    CSV  : {csv_file}")
    print(f"    JSON : {json_file}")
    print("\n  Assessment complete.\n")


if __name__ == "__main__":
    main()
