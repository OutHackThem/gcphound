#!/usr/bin/env python3
"""
GCP Security Command Center (SCC) Security Tests
Consolidated security checks for Security Command Center configuration
"""

import json
import argparse
import subprocess
import csv
from datetime import datetime

# =============================================================================
# TEST CATALOG - EXPLOITABLE SECURITY FINDINGS ONLY
# =============================================================================
TESTS = {
    "scc_critical_findings": {
        "id": "SCC-001",
        "name": "Active Critical Findings",
        "description": "List active critical severity findings from SCC",
        "severity": "CRITICAL",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Critical findings represent actively exploitable vulnerabilities - RCE, privilege escalation, data exposure"
    },
    "scc_high_findings": {
        "id": "SCC-002",
        "name": "Active High Findings",
        "description": "List active high severity findings from SCC",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: High severity findings indicate significant attack vectors - misconfigs, exposed services, weak auth"
    },
    "scc_vulnerability_findings": {
        "id": "SCC-003",
        "name": "Active Vulnerability Findings",
        "description": "List active vulnerability class findings (CVEs, software vulnerabilities)",
        "severity": "CRITICAL",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Known CVEs and software vulnerabilities with public exploits available for immediate compromise"
    },
    "scc_public_resource_findings": {
        "id": "SCC-004",
        "name": "Public Resource Exposure",
        "description": "List findings related to publicly exposed resources",
        "severity": "CRITICAL",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Publicly accessible resources allow unauthenticated access - data theft, service abuse, lateral movement"
    },
    "scc_iam_findings": {
        "id": "SCC-005",
        "name": "IAM Misconfiguration Findings",
        "description": "List IAM-related findings including overprivileged accounts and toxic combinations",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: IAM misconfigs enable privilege escalation, lateral movement, and persistent access via compromised identities"
    },
    "scc_cryptomining_malware": {
        "id": "SCC-006",
        "name": "Cryptomining and Malware Findings",
        "description": "List active cryptomining or malware detection findings",
        "severity": "CRITICAL",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Active compromise detected - attacker already has execution in environment, immediate incident response required"
    },
    "scc_data_exfiltration_findings": {
        "id": "SCC-007",
        "name": "Data Exfiltration Findings",
        "description": "List findings related to potential data exfiltration or unusual data access",
        "severity": "CRITICAL",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Data exfiltration in progress or completed - indicates active breach with data leaving organization"
    },
    "scc_service_account_key_findings": {
        "id": "SCC-008",
        "name": "Service Account Key Findings",
        "description": "List findings related to exposed or leaked service account keys",
        "severity": "CRITICAL",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Exposed SA keys provide direct API access - attacker can impersonate service account for full resource access"
    },
    "scc_network_findings": {
        "id": "SCC-009",
        "name": "Network Security Findings",
        "description": "List network-related security findings (open ports, firewall issues)",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Network exposure allows direct attack paths - port scanning, service exploitation, network pivoting"
    },
    "scc_attack_path_findings": {
        "id": "SCC-010",
        "name": "Attack Path Findings",
        "description": "List attack path simulation findings showing exploitable paths",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Identified attack paths show how attacker can chain vulnerabilities to reach high-value targets"
    }
}

# =============================================================================
# UTILITY FUNCTIONS
# =============================================================================
def run_cmd(cmd):
    """Execute a shell command and return output"""
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else None

def print_banner():
    """Print script banner"""
    print("=" * 70)
    print("GCP SECURITY COMMAND CENTER SCANNER")
    print(f"Scan Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)

def print_tests():
    """Print all tests that will be executed"""
    print("\nTESTS TO BE EXECUTED:")
    print("-" * 70)
    for test_key, test_info in TESTS.items():
        print(f"  [{test_info['id']}] {test_info['name']}")
        print(f"         Severity: {test_info['severity']} | CIS: {test_info['cis_benchmark']}")
        print(f"         {test_info['description']}")
        print()
    print("-" * 70)

def get_organization():
    """Get organization ID"""
    org_output = run_cmd("gcloud organizations list --format='value(ID)' --limit=1")
    return org_output if org_output else None

def get_projects(specific_project=None):
    """Get list of projects to scan"""
    if specific_project:
        return [specific_project]
    projects_output = run_cmd("gcloud projects list --format='value(projectId)'")
    if not projects_output:
        return []
    return projects_output.strip().split("\n")

# =============================================================================
# SECURITY TEST FUNCTIONS - EXPLOITABLE FINDINGS ONLY
# =============================================================================

def _parse_scc_finding(finding_data):
    """Helper to parse SCC finding structure"""
    finding = finding_data.get("finding", {})
    return {
        "name": finding.get("name", ""),
        "finding_id": finding.get("name", "").split("/")[-1],
        "category": finding.get("category", ""),
        "resource_name": finding.get("resourceName", ""),
        "severity": finding.get("severity", ""),
        "state": finding.get("state", ""),
        "finding_class": finding.get("findingClass", ""),
        "description": finding.get("description", ""),
        "external_uri": finding.get("externalUri", ""),
    }

def test_scc_critical_findings(org_id):
    """SCC-001: List active critical severity findings from SCC"""
    findings = []
    
    critical_json = run_cmd(
        f"gcloud scc findings list {org_id} "
        f'--filter="state=\\"ACTIVE\\" AND severity=\\"CRITICAL\\"" '
        f"--format=json --limit=50 2>/dev/null"
    )
    
    if critical_json:
        critical_findings = json.loads(critical_json)
        for f in critical_findings:
            parsed = _parse_scc_finding(f)
            findings.append({
                "resource": parsed["resource_name"],
                "resource_id": parsed["name"],
                "finding_id": parsed["finding_id"],
                "category": parsed["category"],
                "finding_class": parsed["finding_class"],
                "organization": org_id,
                "issue": f"CRITICAL: {parsed['category']} - {parsed['description'][:100]}" if parsed['description'] else f"CRITICAL: {parsed['category']}"
            })
    return findings

def test_scc_high_findings(org_id):
    """SCC-002: List active high severity findings from SCC"""
    findings = []
    
    high_json = run_cmd(
        f"gcloud scc findings list {org_id} "
        f'--filter="state=\\"ACTIVE\\" AND severity=\\"HIGH\\"" '
        f"--format=json --limit=50 2>/dev/null"
    )
    
    if high_json:
        high_findings = json.loads(high_json)
        for f in high_findings:
            parsed = _parse_scc_finding(f)
            findings.append({
                "resource": parsed["resource_name"],
                "resource_id": parsed["name"],
                "finding_id": parsed["finding_id"],
                "category": parsed["category"],
                "finding_class": parsed["finding_class"],
                "organization": org_id,
                "issue": f"HIGH: {parsed['category']} - {parsed['description'][:100]}" if parsed['description'] else f"HIGH: {parsed['category']}"
            })
    return findings

def test_scc_vulnerability_findings(org_id):
    """SCC-003: List active vulnerability class findings (CVEs, software vulnerabilities)"""
    findings = []
    
    vuln_json = run_cmd(
        f"gcloud scc findings list {org_id} "
        f'--filter="state=\\"ACTIVE\\" AND findingClass=\\"VULNERABILITY\\"" '
        f"--format=json --limit=50 2>/dev/null"
    )
    
    if vuln_json:
        vuln_findings = json.loads(vuln_json)
        for f in vuln_findings:
            parsed = _parse_scc_finding(f)
            findings.append({
                "resource": parsed["resource_name"],
                "resource_id": parsed["name"],
                "finding_id": parsed["finding_id"],
                "category": parsed["category"],
                "vulnerability_severity": parsed["severity"],
                "external_uri": parsed["external_uri"],
                "organization": org_id,
                "issue": f"VULNERABILITY: {parsed['category']} ({parsed['severity']})"
            })
    return findings

def test_scc_public_resource_findings(org_id):
    """SCC-004: List findings related to publicly exposed resources"""
    findings = []
    
    # Categories related to public exposure
    public_categories = [
        "PUBLIC_BUCKET_ACL",
        "PUBLIC_COMPUTE_IMAGE",
        "PUBLIC_DATASET",
        "PUBLIC_IP_ADDRESS",
        "PUBLIC_LOG_BUCKET",
        "PUBLIC_SQL_INSTANCE",
        "OPEN_FIREWALL",
        "OPEN_SSH_PORT",
        "OPEN_RDP_PORT",
    ]
    
    for category in public_categories:
        cat_json = run_cmd(
            f"gcloud scc findings list {org_id} "
            f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
            f"--format=json --limit=20 2>/dev/null"
        )
        
        if cat_json:
            cat_findings = json.loads(cat_json)
            for f in cat_findings:
                parsed = _parse_scc_finding(f)
                findings.append({
                    "resource": parsed["resource_name"],
                    "resource_id": parsed["name"],
                    "finding_id": parsed["finding_id"],
                    "category": parsed["category"],
                    "organization": org_id,
                    "issue": f"PUBLIC EXPOSURE: {parsed['category']} - resource publicly accessible"
                })
    return findings

def test_scc_iam_findings(org_id):
    """SCC-005: List IAM-related findings including overprivileged accounts"""
    findings = []
    
    # IAM-related categories
    iam_categories = [
        "ADMIN_SERVICE_ACCOUNT",
        "OVER_PRIVILEGED_SERVICE_ACCOUNT",
        "OVER_PRIVILEGED_ACCOUNT",
        "SERVICE_ACCOUNT_KEY_NOT_ROTATED",
        "USER_MANAGED_SERVICE_ACCOUNT_KEY",
        "PRIMITIVE_ROLES_USED",
        "KMS_KEY_NOT_ROTATED",
        "MFA_NOT_ENFORCED",
    ]
    
    for category in iam_categories:
        cat_json = run_cmd(
            f"gcloud scc findings list {org_id} "
            f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
            f"--format=json --limit=20 2>/dev/null"
        )
        
        if cat_json:
            cat_findings = json.loads(cat_json)
            for f in cat_findings:
                parsed = _parse_scc_finding(f)
                findings.append({
                    "resource": parsed["resource_name"],
                    "resource_id": parsed["name"],
                    "finding_id": parsed["finding_id"],
                    "category": parsed["category"],
                    "organization": org_id,
                    "issue": f"IAM RISK: {parsed['category']} - privilege escalation vector"
                })
    return findings

def test_scc_cryptomining_malware(org_id):
    """SCC-006: List active cryptomining or malware detection findings"""
    findings = []
    
    # Threat detection categories
    threat_categories = [
        "CRYPTOMINING_POOL",
        "MALWARE",
        "BACKDOOR",
        "SUSPICIOUS_BINARY",
        "REVERSE_SHELL",
        "EXECUTION_IN_CONTAINER",
    ]
    
    for category in threat_categories:
        cat_json = run_cmd(
            f"gcloud scc findings list {org_id} "
            f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
            f"--format=json --limit=20 2>/dev/null"
        )
        
        if cat_json:
            cat_findings = json.loads(cat_json)
            for f in cat_findings:
                parsed = _parse_scc_finding(f)
                findings.append({
                    "resource": parsed["resource_name"],
                    "resource_id": parsed["name"],
                    "finding_id": parsed["finding_id"],
                    "category": parsed["category"],
                    "organization": org_id,
                    "issue": f"ACTIVE THREAT: {parsed['category']} - immediate response required"
                })
    return findings

def test_scc_data_exfiltration_findings(org_id):
    """SCC-007: List findings related to potential data exfiltration"""
    findings = []
    
    exfil_categories = [
        "DATA_EXFILTRATION",
        "EXFILTRATION_TO_EXTERNAL_IP",
        "UNUSUAL_DATA_ACCESS",
        "ANOMALOUS_ACCESS",
    ]
    
    for category in exfil_categories:
        cat_json = run_cmd(
            f"gcloud scc findings list {org_id} "
            f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
            f"--format=json --limit=20 2>/dev/null"
        )
        
        if cat_json:
            cat_findings = json.loads(cat_json)
            for f in cat_findings:
                parsed = _parse_scc_finding(f)
                findings.append({
                    "resource": parsed["resource_name"],
                    "resource_id": parsed["name"],
                    "finding_id": parsed["finding_id"],
                    "category": parsed["category"],
                    "organization": org_id,
                    "issue": f"DATA EXFILTRATION: {parsed['category']} - active data breach"
                })
    return findings

def test_scc_service_account_key_findings(org_id):
    """SCC-008: List findings related to exposed or leaked service account keys"""
    findings = []
    
    sa_key_categories = [
        "SERVICE_ACCOUNT_KEY_EXPOSED",
        "LEAKED_CREDENTIALS",
        "CREDENTIALS_LEAKED",
        "API_KEY_LEAKED",
    ]
    
    for category in sa_key_categories:
        cat_json = run_cmd(
            f"gcloud scc findings list {org_id} "
            f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
            f"--format=json --limit=20 2>/dev/null"
        )
        
        if cat_json:
            cat_findings = json.loads(cat_json)
            for f in cat_findings:
                parsed = _parse_scc_finding(f)
                findings.append({
                    "resource": parsed["resource_name"],
                    "resource_id": parsed["name"],
                    "finding_id": parsed["finding_id"],
                    "category": parsed["category"],
                    "organization": org_id,
                    "issue": f"CREDENTIAL EXPOSURE: {parsed['category']} - rotate immediately"
                })
    return findings

def test_scc_network_findings(org_id):
    """SCC-009: List network-related security findings"""
    findings = []
    
    network_categories = [
        "OPEN_FIREWALL",
        "OPEN_SSH_PORT",
        "OPEN_RDP_PORT",
        "OPEN_DATABASE_PORT",
        "FLOW_LOGS_DISABLED",
        "VPC_FLOW_LOGS_SETTINGS_NOT_RECOMMENDED",
        "SSL_NOT_ENFORCED",
        "WEAK_SSL_POLICY",
    ]
    
    for category in network_categories:
        cat_json = run_cmd(
            f"gcloud scc findings list {org_id} "
            f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
            f"--format=json --limit=20 2>/dev/null"
        )
        
        if cat_json:
            cat_findings = json.loads(cat_json)
            for f in cat_findings:
                parsed = _parse_scc_finding(f)
                findings.append({
                    "resource": parsed["resource_name"],
                    "resource_id": parsed["name"],
                    "finding_id": parsed["finding_id"],
                    "category": parsed["category"],
                    "organization": org_id,
                    "issue": f"NETWORK EXPOSURE: {parsed['category']} - attack surface"
                })
    return findings

def test_scc_attack_path_findings(org_id):
    """SCC-010: List attack path simulation findings"""
    findings = []
    
    # Attack path and toxic combination findings
    attack_json = run_cmd(
        f"gcloud scc findings list {org_id} "
        f'--filter="state=\\"ACTIVE\\" AND findingClass=\\"TOXIC_COMBINATION\\"" '
        f"--format=json --limit=20 2>/dev/null"
    )
    
    if attack_json:
        attack_findings = json.loads(attack_json)
        for f in attack_findings:
            parsed = _parse_scc_finding(f)
            findings.append({
                "resource": parsed["resource_name"],
                "resource_id": parsed["name"],
                "finding_id": parsed["finding_id"],
                "category": parsed["category"],
                "organization": org_id,
                "issue": f"ATTACK PATH: {parsed['category']} - chained exploitation possible"
            })
    
    # Also check for threat findings
    threat_json = run_cmd(
        f"gcloud scc findings list {org_id} "
        f'--filter="state=\\"ACTIVE\\" AND findingClass=\\"THREAT\\"" '
        f"--format=json --limit=20 2>/dev/null"
    )
    
    if threat_json:
        threat_findings = json.loads(threat_json)
        for f in threat_findings:
            parsed = _parse_scc_finding(f)
            findings.append({
                "resource": parsed["resource_name"],
                "resource_id": parsed["name"],
                "finding_id": parsed["finding_id"],
                "category": parsed["category"],
                "organization": org_id,
                "issue": f"THREAT DETECTED: {parsed['category']} - active threat"
            })
    return findings

# =============================================================================
# MAIN EXECUTION
# =============================================================================

def save_findings_to_csv(all_results, csv_file):
    """Save all findings to a CSV file"""
    csv_rows = []
    for test_key, findings in all_results["findings"].items():
        test_info = TESTS.get(test_key, {})
        for finding in findings:
            csv_rows.append({
                "scan_time": all_results["scan_time"],
                "test_id": test_info.get("id", ""),
                "test_name": test_info.get("name", ""),
                "severity": test_info.get("severity", ""),
                "cis_benchmark": test_info.get("cis_benchmark", ""),
                "organization": finding.get("organization", ""),
                "resource": finding.get("resource", ""),
                "resource_id": finding.get("resource_id", ""),
                "finding_id": finding.get("finding_id", ""),
                "category": finding.get("category", ""),
                "finding_class": finding.get("finding_class", ""),
                "external_uri": finding.get("external_uri", ""),
                "issue": finding.get("issue", ""),
                "risk_reason": test_info.get("risk_reason", ""),
            })
    if csv_rows:
        fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
                      "organization", "resource", "resource_id", "finding_id", "category",
                      "finding_class", "external_uri", "issue", "risk_reason"]
        with open(csv_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(csv_rows)
        print(f"\n[+] Results saved to: {csv_file}")
    else:
        print(f"\n[+] No findings to save")

def main():
    parser = argparse.ArgumentParser(
        description="GCP Security Command Center Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scc_security.py
  python scc_security.py --project my-project
  python scc_security.py --test scc_active_findings
  python scc_security.py --list-tests

Note: Most SCC tests require organization-level access.
        """
    )
    parser.add_argument("--project", help="Specific GCP project ID for project-level tests")
    parser.add_argument("--organization", help="Organization ID (auto-detected if not provided)")
    parser.add_argument("--test", help="Run specific test only")
    parser.add_argument("--list-tests", action="store_true", help="List all available tests")
    parser.add_argument("--output", choices=["text", "json"], default="text", help="Output format")
    parser.add_argument("--csv", help="Save results to CSV file (e.g., results.csv)")
    args = parser.parse_args()

    if args.list_tests:
        print_tests()
        return

    print_banner()
    print_tests()
    
    # Get organization ID
    org_id = args.organization or get_organization()
    if not org_id:
        print("ERROR: Could not determine organization ID. Use --organization flag.")
        return

    print(f"\nScanning organization: {org_id}")
    
    projects = get_projects(args.project)
    if projects:
        print(f"Projects for project-level tests: {len(projects)}")

    all_results = {
        "scan_time": datetime.now().isoformat(),
        "organization": org_id,
        "findings": {}
    }

    print(f"\n{'='*70}")
    print(f"ORGANIZATION: {org_id}")
    print(f"{'='*70}")

    # Organization-level tests - exploitable findings only
    org_tests = {
        "scc_critical_findings": (test_scc_critical_findings, [org_id]),
        "scc_high_findings": (test_scc_high_findings, [org_id]),
        "scc_vulnerability_findings": (test_scc_vulnerability_findings, [org_id]),
        "scc_public_resource_findings": (test_scc_public_resource_findings, [org_id]),
        "scc_iam_findings": (test_scc_iam_findings, [org_id]),
        "scc_cryptomining_malware": (test_scc_cryptomining_malware, [org_id]),
        "scc_data_exfiltration_findings": (test_scc_data_exfiltration_findings, [org_id]),
        "scc_service_account_key_findings": (test_scc_service_account_key_findings, [org_id]),
        "scc_network_findings": (test_scc_network_findings, [org_id]),
        "scc_attack_path_findings": (test_scc_attack_path_findings, [org_id]),
    }

    for test_key, (test_func, test_args) in org_tests.items():
        if args.test and args.test != test_key:
            continue
            
        test_info = TESTS[test_key]
        print(f"\n  [{test_info['id']}] Running: {test_info['name']}...")
        
        findings = test_func(*test_args)
        
        if findings:
            print(f"      FAIL: {len(findings)} finding(s)")
            for f in findings:
                print(f"        - {f.get('resource', 'N/A')}: {f.get('issue', '')}")
        else:
            print(f"      PASS: No issues found")
        
        if test_key not in all_results["findings"]:
            all_results["findings"][test_key] = []
        all_results["findings"][test_key].extend(findings)

    # Final Summary
    print("\n" + "=" * 70)
    print("SCAN SUMMARY")
    print("=" * 70)
    
    total_findings = sum(len(f) for f in all_results["findings"].values())
    print(f"\nTotal Findings: {total_findings}")
    print(f"Organization Scanned: {org_id}")
    print()
    
    for test_key, findings in all_results["findings"].items():
        if findings:
            test_info = TESTS[test_key]
            print(f"  [{test_info['id']}] {test_info['name']}: {len(findings)} finding(s) [{test_info['severity']}]")

    if args.output == "json":
        print("\n" + json.dumps(all_results, indent=2))

    if args.csv:
        save_findings_to_csv(all_results, args.csv)

if __name__ == "__main__":
    main()
