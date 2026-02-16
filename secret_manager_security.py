#!/usr/bin/env python3
"""
GCP Secret Manager Security Tests
Consolidated security checks for Secret Manager resources
"""

import json
import argparse
import subprocess
import csv
from datetime import datetime, timezone

# =============================================================================
# TEST CATALOG - EXPLOITABLE SECURITY FINDINGS ONLY
# =============================================================================
TESTS = {
    "secret_public_access": {
        "id": "SM-001",
        "name": "Secret Public Access",
        "description": "Check for secrets allowing allUsers or allAuthenticatedUsers",
        "severity": "CRITICAL",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Publicly accessible secrets allow unauthenticated credential theft - immediate full compromise"
    },
    "secret_broad_access": {
        "id": "SM-002",
        "name": "Broad Secret Access",
        "description": "Check for secrets with domain-wide or group-based accessor permissions",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Domain/group access to secrets enables any compromised user to steal credentials"
    },
    "secret_external_project_access": {
        "id": "SM-003",
        "name": "External Project Access",
        "description": "Check for secrets accessible by service accounts from other projects",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Compromised external project can access secrets via cross-project SA binding"
    },
    "secret_default_sa_access": {
        "id": "SM-004",
        "name": "Default Service Account Access",
        "description": "Check for secrets accessible by compute/app engine default service accounts",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Default SAs are commonly compromised via SSRF/metadata - grants instant secret access"
    },
    "secret_editor_owner_access": {
        "id": "SM-005",
        "name": "Editor/Owner Secret Access",
        "description": "Check for secrets with project editor/owner having accessor role",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Editor/Owner roles inherit secret access, expanding blast radius of IAM compromise"
    },
    "secret_public_manager_access": {
        "id": "SM-006",
        "name": "Public Secret Management",
        "description": "Check for secrets where allUsers or allAuthenticatedUsers can manage versions",
        "severity": "CRITICAL",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Public management access allows attacker to inject malicious secret values"
    },
    "secret_accessor_and_version_manager": {
        "id": "SM-007",
        "name": "Combined Accessor and Manager",
        "description": "Check for principals with both secret accessor and version manager roles",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Combined roles allow reading current secrets AND injecting backdoor values"
    },
    "secret_latest_alias_enabled": {
        "id": "SM-008",
        "name": "Latest Version Alias Accessible",
        "description": "Check for secrets where latest alias can be accessed by broad principals",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Latest alias access combined with broad permissions enables credential harvesting"
    },
    "secret_no_iam_conditions": {
        "id": "SM-009",
        "name": "Secret Access Without Conditions",
        "description": "Check for sensitive secrets with accessor bindings lacking IAM conditions",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Unconditional access enables credential theft from any location/time"
    },
    "secret_service_account_key_access": {
        "id": "SM-010",
        "name": "SA Key with Secret Access",
        "description": "Check for service accounts with user-managed keys that can access secrets",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "EXPLOIT: Leaked SA keys with secret access provide permanent credential exfiltration path"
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
    print("GCP SECRET MANAGER SECURITY SCANNER")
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

def test_secret_public_access(project, secrets):
    """SM-001: Check for secrets allowing allUsers or allAuthenticatedUsers"""
    findings = []
    
    for secret in secrets:
        secret_full_name = secret.get("name", "")
        secret_name = secret_full_name.split("/")[-1]
        
        policy_json = run_cmd(
            f"gcloud secrets get-iam-policy {secret_name} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                for member in binding.get("members", []):
                    if member in ["allUsers", "allAuthenticatedUsers"]:
                        findings.append({
                            "resource": secret_name,
                            "resource_id": secret_full_name,
                            "project": project,
                            "member": member,
                            "role": role,
                            "issue": f"Secret publicly accessible via {member} with {role} - credential theft possible"
                        })
    return findings

def test_secret_broad_access(project, secrets):
    """SM-002: Check for secrets with domain-wide or group-based accessor permissions"""
    findings = []
    accessor_roles = ["roles/secretmanager.secretAccessor", "roles/secretmanager.admin"]
    
    for secret in secrets:
        secret_full_name = secret.get("name", "")
        secret_name = secret_full_name.split("/")[-1]
        
        policy_json = run_cmd(
            f"gcloud secrets get-iam-policy {secret_name} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                if role in accessor_roles:
                    for member in binding.get("members", []):
                        if member.startswith("domain:") or member.startswith("group:"):
                            findings.append({
                                "resource": secret_name,
                                "resource_id": secret_full_name,
                                "project": project,
                                "role": role,
                                "member": member,
                                "issue": f"Secret has broad access via {member} - any member can access credentials"
                            })
    return findings

def test_secret_external_project_access(project, secrets):
    """SM-003: Check for secrets accessible by service accounts from other projects"""
    findings = []
    accessor_roles = [
        "roles/secretmanager.secretAccessor",
        "roles/secretmanager.admin",
        "roles/secretmanager.viewer"
    ]
    
    for secret in secrets:
        secret_full_name = secret.get("name", "")
        secret_name = secret_full_name.split("/")[-1]
        
        policy_json = run_cmd(
            f"gcloud secrets get-iam-policy {secret_name} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                if role in accessor_roles:
                    for member in binding.get("members", []):
                        if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
                            sa_email = member.replace("serviceAccount:", "")
                            sa_project = sa_email.split("@")[1].split(".")[0] if "@" in sa_email else ""
                            if sa_project and sa_project != project:
                                findings.append({
                                    "resource": secret_name,
                                    "resource_id": secret_full_name,
                                    "project": project,
                                    "member": member,
                                    "external_project": sa_project,
                                    "role": role,
                                    "issue": f"Secret accessible by external project {sa_project} SA - cross-project credential theft"
                                })
    return findings

def test_secret_default_sa_access(project, secrets):
    """SM-004: Check for secrets accessible by compute/app engine default service accounts"""
    findings = []
    accessor_roles = ["roles/secretmanager.secretAccessor", "roles/secretmanager.admin"]
    
    # Default SA patterns
    default_sa_patterns = [
        f"{project}@appspot.gserviceaccount.com",  # App Engine default
        f"{project}@developer.gserviceaccount.com",  # APIs default
        "-compute@developer.gserviceaccount.com",  # Compute Engine default
    ]
    
    for secret in secrets:
        secret_full_name = secret.get("name", "")
        secret_name = secret_full_name.split("/")[-1]
        
        policy_json = run_cmd(
            f"gcloud secrets get-iam-policy {secret_name} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                if role in accessor_roles:
                    for member in binding.get("members", []):
                        if member.startswith("serviceAccount:"):
                            sa_email = member.replace("serviceAccount:", "")
                            is_default = any(pattern in sa_email for pattern in default_sa_patterns)
                            if is_default:
                                findings.append({
                                    "resource": secret_name,
                                    "resource_id": secret_full_name,
                                    "project": project,
                                    "member": member,
                                    "role": role,
                                    "issue": f"Secret accessible by default SA {sa_email} - SSRF/metadata attacks can steal credentials"
                                })
    return findings

def test_secret_editor_owner_access(project, secrets):
    """SM-005: Check for secrets with project editor/owner having accessor role"""
    findings = []
    
    # Get project IAM policy to find editors/owners
    project_policy_json = run_cmd(
        f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
    )
    
    editors_owners = set()
    if project_policy_json:
        policy = json.loads(project_policy_json)
        for binding in policy.get("bindings", []):
            role = binding.get("role", "")
            if role in ["roles/owner", "roles/editor"]:
                for member in binding.get("members", []):
                    editors_owners.add(member)
    
    if not editors_owners:
        return findings
    
    for secret in secrets:
        secret_full_name = secret.get("name", "")
        secret_name = secret_full_name.split("/")[-1]
        
        policy_json = run_cmd(
            f"gcloud secrets get-iam-policy {secret_name} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                if "secretAccessor" in role or "secretmanager.admin" in role:
                    for member in binding.get("members", []):
                        if member in editors_owners:
                            findings.append({
                                "resource": secret_name,
                                "resource_id": secret_full_name,
                                "project": project,
                                "member": member,
                                "role": role,
                                "issue": f"Editor/Owner {member} has explicit secret access - expanded blast radius"
                            })
    return findings

def test_secret_public_manager_access(project, secrets):
    """SM-006: Check for secrets where allUsers or allAuthenticatedUsers can manage versions"""
    findings = []
    manager_roles = [
        "roles/secretmanager.admin",
        "roles/secretmanager.secretVersionManager",
        "roles/secretmanager.secretVersionAdder"
    ]
    
    for secret in secrets:
        secret_full_name = secret.get("name", "")
        secret_name = secret_full_name.split("/")[-1]
        
        policy_json = run_cmd(
            f"gcloud secrets get-iam-policy {secret_name} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                if role in manager_roles:
                    for member in binding.get("members", []):
                        if member in ["allUsers", "allAuthenticatedUsers"]:
                            findings.append({
                                "resource": secret_name,
                                "resource_id": secret_full_name,
                                "project": project,
                                "member": member,
                                "role": role,
                                "issue": f"Anyone can manage secret versions via {member} - backdoor injection possible"
                            })
    return findings

def test_secret_accessor_and_version_manager(project, secrets):
    """SM-007: Check for principals with both secret accessor and version manager roles"""
    findings = []
    
    for secret in secrets:
        secret_full_name = secret.get("name", "")
        secret_name = secret_full_name.split("/")[-1]
        
        policy_json = run_cmd(
            f"gcloud secrets get-iam-policy {secret_name} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            
            # Track which members have which roles
            member_roles = {}
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                for member in binding.get("members", []):
                    if member not in member_roles:
                        member_roles[member] = []
                    member_roles[member].append(role)
            
            # Check for dangerous combinations
            for member, roles in member_roles.items():
                has_accessor = any("Accessor" in r or "admin" in r.lower() for r in roles)
                has_manager = any("Manager" in r or "Adder" in r or "admin" in r.lower() for r in roles)
                
                if has_accessor and has_manager and "admin" not in str(roles).lower():
                    findings.append({
                        "resource": secret_name,
                        "resource_id": secret_full_name,
                        "project": project,
                        "member": member,
                        "roles": ", ".join(roles),
                        "issue": f"{member} can read AND write secrets - full credential control"
                    })
    return findings

def test_secret_latest_alias_enabled(project, secrets):
    """SM-008: Check for secrets where latest alias can be accessed by broad principals"""
    findings = []
    
    for secret in secrets:
        secret_full_name = secret.get("name", "")
        secret_name = secret_full_name.split("/")[-1]
        
        # Check version aliases
        versions_json = run_cmd(
            f"gcloud secrets versions list {secret_name} --project={project} --format=json 2>/dev/null"
        )
        
        if versions_json:
            versions = json.loads(versions_json)
            # Check if there's an enabled latest version
            has_latest = any(
                v.get("state") == "ENABLED" 
                for v in versions
            )
            
            if has_latest:
                # Check if broad access exists
                policy_json = run_cmd(
                    f"gcloud secrets get-iam-policy {secret_name} --project={project} --format=json 2>/dev/null"
                )
                if policy_json:
                    policy = json.loads(policy_json)
                    for binding in policy.get("bindings", []):
                        role = binding.get("role", "")
                        if "Accessor" in role or "admin" in role.lower():
                            for member in binding.get("members", []):
                                if member.startswith("domain:") or member.startswith("group:"):
                                    findings.append({
                                        "resource": secret_name,
                                        "resource_id": secret_full_name,
                                        "project": project,
                                        "member": member,
                                        "role": role,
                                        "issue": f"Latest secret version accessible by {member} - active credential exposure"
                                    })
                                    break
    return findings

def test_secret_no_iam_conditions(project, secrets):
    """SM-009: Check for sensitive secrets with accessor bindings lacking IAM conditions"""
    findings = []
    
    # Patterns suggesting sensitive secrets
    sensitive_patterns = ["prod", "api", "key", "password", "token", "credential", "auth", "db"]
    
    for secret in secrets:
        secret_full_name = secret.get("name", "")
        secret_name = secret_full_name.split("/")[-1]
        
        # Check if secret name suggests sensitivity
        is_sensitive = any(p in secret_name.lower() for p in sensitive_patterns)
        if not is_sensitive:
            continue
        
        policy_json = run_cmd(
            f"gcloud secrets get-iam-policy {secret_name} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                condition = binding.get("condition", {})
                
                if "Accessor" in role or "admin" in role.lower():
                    # Skip if condition exists
                    if condition:
                        continue
                    
                    members = binding.get("members", [])
                    # Only flag if there are user/SA accessors (not just owner inherited)
                    for member in members:
                        if member.startswith("user:") or member.startswith("serviceAccount:"):
                            findings.append({
                                "resource": secret_name,
                                "resource_id": secret_full_name,
                                "project": project,
                                "member": member,
                                "role": role,
                                "issue": f"Sensitive secret '{secret_name}' has unconditional access for {member}"
                            })
    return findings

def test_secret_service_account_key_access(project, secrets):
    """SM-010: Check for service accounts with user-managed keys that can access secrets"""
    findings = []
    
    # Get list of SAs with user-managed keys
    sas_with_keys = set()
    sa_list_json = run_cmd(
        f"gcloud iam service-accounts list --project={project} --format=json 2>/dev/null"
    )
    
    if sa_list_json:
        sa_list = json.loads(sa_list_json)
        for sa in sa_list:
            sa_email = sa.get("email", "")
            # Check if SA has user-managed keys
            keys_json = run_cmd(
                f"gcloud iam service-accounts keys list --iam-account={sa_email} "
                f"--managed-by=user --format=json 2>/dev/null"
            )
            if keys_json:
                keys = json.loads(keys_json)
                if keys:
                    sas_with_keys.add(sa_email)
    
    if not sas_with_keys:
        return findings
    
    # Check which secrets these SAs can access
    for secret in secrets:
        secret_full_name = secret.get("name", "")
        secret_name = secret_full_name.split("/")[-1]
        
        policy_json = run_cmd(
            f"gcloud secrets get-iam-policy {secret_name} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                if "Accessor" in role or "admin" in role.lower():
                    for member in binding.get("members", []):
                        if member.startswith("serviceAccount:"):
                            sa_email = member.replace("serviceAccount:", "")
                            if sa_email in sas_with_keys:
                                findings.append({
                                    "resource": secret_name,
                                    "resource_id": secret_full_name,
                                    "project": project,
                                    "member": member,
                                    "role": role,
                                    "issue": f"SA with user-managed keys can access secret - leaked key = credential theft"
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
                "project": finding.get("project", ""),
                "resource": finding.get("resource", ""),
                "resource_id": finding.get("resource_id", ""),
                "member": finding.get("member", ""),
                "role": finding.get("role", ""),
                "external_project": finding.get("external_project", ""),
                "issue": finding.get("issue", ""),
                "risk_reason": test_info.get("risk_reason", ""),
            })
    if csv_rows:
        fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
                      "project", "resource", "resource_id", "member", "role", 
                      "external_project", "issue", "risk_reason"]
        with open(csv_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(csv_rows)
        print(f"\n[+] Results saved to: {csv_file}")
    else:
        print(f"\n[+] No findings to save")

def main():
    parser = argparse.ArgumentParser(
        description="GCP Secret Manager Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python secret_manager_security.py --project my-project
  python secret_manager_security.py --project my-project --test secret_public_access
  python secret_manager_security.py --list-tests
        """
    )
    parser.add_argument("--project", help="Specific GCP project ID to scan")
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
    
    projects = get_projects(args.project)
    if not projects:
        print("ERROR: No projects found.")
        return

    print(f"\nScanning {len(projects)} project(s)...\n")

    all_results = {
        "scan_time": datetime.now().isoformat(),
        "projects_scanned": len(projects),
        "findings": {}
    }

    for project in projects:
        print(f"\n{'='*70}")
        print(f"PROJECT: {project}")
        print(f"{'='*70}")

        # Fetch secrets
        secrets_json = run_cmd(f"gcloud secrets list --project={project} --format=json 2>/dev/null")
        secrets = json.loads(secrets_json) if secrets_json else []
        print(f"  Found {len(secrets)} secret(s)")

        if not secrets:
            print("  No secrets to scan")
            continue

        # Run tests - exploitable security checks only
        test_functions = {
            "secret_public_access": (test_secret_public_access, [project, secrets]),
            "secret_broad_access": (test_secret_broad_access, [project, secrets]),
            "secret_external_project_access": (test_secret_external_project_access, [project, secrets]),
            "secret_default_sa_access": (test_secret_default_sa_access, [project, secrets]),
            "secret_editor_owner_access": (test_secret_editor_owner_access, [project, secrets]),
            "secret_public_manager_access": (test_secret_public_manager_access, [project, secrets]),
            "secret_accessor_and_version_manager": (test_secret_accessor_and_version_manager, [project, secrets]),
            "secret_latest_alias_enabled": (test_secret_latest_alias_enabled, [project, secrets]),
            "secret_no_iam_conditions": (test_secret_no_iam_conditions, [project, secrets]),
            "secret_service_account_key_access": (test_secret_service_account_key_access, [project, secrets]),
        }

        for test_key, (test_func, test_args) in test_functions.items():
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
    print(f"Projects Scanned: {all_results['projects_scanned']}")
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
