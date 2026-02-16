#!/usr/bin/env python3
"""
GCP Logging and Monitoring Security Tests
Consolidated security checks for Cloud Logging and Monitoring resources
"""

import json
import argparse
import subprocess
import csv
from datetime import datetime

# =============================================================================
# TEST CATALOG
# =============================================================================
TESTS = {
    "admin_activity_log_exemptions": {
        "id": "LOG-001",
        "name": "Admin Activity Log Exemptions",
        "description": "Check for members exempted from Admin Activity audit logs",
        "severity": "HIGH",
        "cis_benchmark": "2.1",
        "risk_reason": "Exempted members can perform administrative actions without audit trail, enabling undetected privilege escalation and persistence"
    },
    "data_access_log_exemptions": {
        "id": "LOG-002",
        "name": "Data Access Log Exemptions",
        "description": "Check for members exempted from Data Access audit logs",
        "severity": "HIGH",
        "cis_benchmark": "2.2",
        "risk_reason": "Exempted members can access sensitive data without audit trail, enabling undetected data exfiltration"
    },
    "log_exclusion_filters": {
        "id": "LOG-003",
        "name": "Log Exclusion Filters",
        "description": "Check for log exclusion filters that may hide malicious activity",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Log exclusion filters can be used by attackers to hide their activities from security monitoring and incident response"
    },
    "log_bucket_public_access": {
        "id": "LOG-004",
        "name": "Log Bucket Public Access",
        "description": "Check for log buckets with public or overly permissive access",
        "severity": "CRITICAL",
        "cis_benchmark": "N/A",
        "risk_reason": "Publicly accessible log buckets expose sensitive operational data, credentials, and PII to attackers"
    },
    "vpc_flow_logs_disabled": {
        "id": "LOG-005",
        "name": "VPC Flow Logs Disabled",
        "description": "Check for subnets without VPC Flow Logs enabled",
        "severity": "MEDIUM",
        "cis_benchmark": "2.16",
        "risk_reason": "Without VPC flow logs, lateral movement, data exfiltration, and C2 traffic cannot be detected or investigated"
    },
    "dns_logging_disabled": {
        "id": "LOG-006",
        "name": "DNS Logging Disabled",
        "description": "Check if Cloud DNS logging is disabled",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Without DNS logging, C2 domains, DNS tunneling for data exfiltration, and malware beaconing cannot be detected"
    },
    "log_bucket_unlocked": {
        "id": "LOG-007",
        "name": "Log Bucket Not Locked",
        "description": "Check for log buckets that are not locked against deletion",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Unlocked log buckets can be deleted by attackers to destroy forensic evidence and cover their tracks"
    },
    "sink_to_external_project": {
        "id": "LOG-008",
        "name": "Sink to External Project",
        "description": "Check for log sinks exporting to external/unknown projects",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Log sinks to external projects could be exfiltrating sensitive log data to attacker-controlled destinations"
    },
    "log_router_iam_overly_permissive": {
        "id": "LOG-009",
        "name": "Log Router IAM Overly Permissive",
        "description": "Check for overly permissive logging configuration access",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Broad logging admin access allows attackers to disable logging, create exclusions, or delete logs after compromise"
    },
    "data_access_logs_not_enabled": {
        "id": "LOG-010",
        "name": "Data Access Logs Not Enabled",
        "description": "Check if Data Access logs are enabled for sensitive services",
        "severity": "MEDIUM",
        "cis_benchmark": "2.2",
        "risk_reason": "Without data access logging for storage, BigQuery, and KMS, data theft and key usage cannot be detected"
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
    print("GCP LOGGING & MONITORING SECURITY SCANNER")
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
# SECURITY TEST FUNCTIONS
# =============================================================================

def test_admin_activity_log_exemptions(project):
    """LOG-001: Check for members exempted from Admin Activity audit logs"""
    findings = []
    
    policy_json = run_cmd(
        f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
    )
    
    if policy_json:
        policy = json.loads(policy_json)
        audit_configs = policy.get("auditConfigs", [])
        
        for config in audit_configs:
            service = config.get("service", "")
            for log_config in config.get("auditLogConfigs", []):
                exempted = log_config.get("exemptedMembers", [])
                log_type = log_config.get("logType", "")
                if exempted and log_type in ["ADMIN_READ", "ADMIN_WRITE"]:
                    for member in exempted:
                        findings.append({
                            "resource": project,
                            "project": project,
                            "service": service,
                            "member": member,
                            "log_type": log_type,
                            "issue": f"Member {member} exempted from {log_type} logs - can perform admin actions without audit trail"
                        })
    return findings

def test_data_access_log_exemptions(project):
    """LOG-002: Check for members exempted from Data Access audit logs"""
    findings = []
    
    policy_json = run_cmd(
        f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
    )
    
    if policy_json:
        policy = json.loads(policy_json)
        audit_configs = policy.get("auditConfigs", [])
        
        for config in audit_configs:
            service = config.get("service", "")
            for log_config in config.get("auditLogConfigs", []):
                exempted = log_config.get("exemptedMembers", [])
                log_type = log_config.get("logType", "")
                if exempted and log_type in ["DATA_READ", "DATA_WRITE"]:
                    for member in exempted:
                        findings.append({
                            "resource": project,
                            "project": project,
                            "service": service,
                            "member": member,
                            "log_type": log_type,
                            "issue": f"Member {member} exempted from {log_type} logs - can access data without audit trail"
                        })
    return findings

def test_log_exclusion_filters(project):
    """LOG-003: Check for log exclusion filters that may hide malicious activity"""
    findings = []
    
    # Suspicious filter patterns that could hide attacker activity
    suspicious_patterns = [
        "protoPayload.authenticationInfo",
        "protoPayload.authorizationInfo",
        "severity>=ERROR",
        "severity=CRITICAL",
        "resource.type=\"iam\"",
        "resource.type=\"project\"",
        "resource.type=\"service_account\"",
        "methodName=\"SetIamPolicy\"",
        "methodName=\"CreateServiceAccountKey\"",
        "admin_activity",
        "data_access"
    ]
    
    exclusions_json = run_cmd(
        f"gcloud logging sinks list --project={project} --format=json 2>/dev/null"
    )
    
    # Get exclusion filters
    exclusions_cmd = run_cmd(
        f"gcloud logging sinks describe _Default --project={project} --format=json 2>/dev/null"
    )
    
    # List all exclusions
    all_exclusions_json = run_cmd(
        f"gcloud alpha logging exclusions list --project={project} --format=json 2>/dev/null"
    )
    
    if all_exclusions_json:
        try:
            exclusions = json.loads(all_exclusions_json)
            for exclusion in exclusions:
                name = exclusion.get("name", "").split("/")[-1]
                filter_expr = exclusion.get("filter", "")
                disabled = exclusion.get("disabled", False)
                
                if disabled:
                    continue
                
                # Check for suspicious patterns
                for pattern in suspicious_patterns:
                    if pattern.lower() in filter_expr.lower():
                        findings.append({
                            "resource": name,
                            "project": project,
                            "filter": filter_expr[:100],
                            "suspicious_pattern": pattern,
                            "issue": f"Exclusion filter may hide security events: {pattern}"
                        })
                        break
                
                # Flag any exclusion that affects audit logs
                if "audit" in filter_expr.lower() or "admin" in filter_expr.lower():
                    findings.append({
                        "resource": name,
                        "project": project,
                        "filter": filter_expr[:100],
                        "issue": "Exclusion filter affects audit logs - review for security impact"
                    })
        except json.JSONDecodeError:
            pass
    
    return findings

def test_log_bucket_public_access(project):
    """LOG-004: Check for log buckets with public or overly permissive access"""
    findings = []
    
    buckets_json = run_cmd(
        f"gcloud logging buckets list --project={project} --format=json 2>/dev/null"
    )
    buckets = json.loads(buckets_json) if buckets_json else []
    
    for bucket in buckets:
        bucket_name = bucket.get("name", "")
        short_name = bucket_name.split("/")[-1]
        
        # Get IAM policy for the bucket
        policy_json = run_cmd(
            f"gcloud logging buckets get-iam-policy {bucket_name} --format=json 2>/dev/null"
        )
        
        if policy_json:
            try:
                policy = json.loads(policy_json)
                for binding in policy.get("bindings", []):
                    role = binding.get("role", "")
                    for member in binding.get("members", []):
                        if member in ["allUsers", "allAuthenticatedUsers"]:
                            findings.append({
                                "resource": short_name,
                                "project": project,
                                "role": role,
                                "member": member,
                                "issue": f"Log bucket has public access via {member} - logs exposed to everyone"
                            })
                        elif member.startswith("domain:"):
                            findings.append({
                                "resource": short_name,
                                "project": project,
                                "role": role,
                                "member": member,
                                "issue": f"Log bucket has domain-wide access - all domain users can read logs"
                            })
            except json.JSONDecodeError:
                pass
    
    return findings

def test_vpc_flow_logs_disabled(project):
    """LOG-005: Check for subnets without VPC Flow Logs enabled"""
    findings = []
    
    subnets_json = run_cmd(
        f"gcloud compute networks subnets list --project={project} --format=json 2>/dev/null"
    )
    subnets = json.loads(subnets_json) if subnets_json else []
    
    # Track unique subnets to avoid duplicates
    seen_subnets = set()
    
    for subnet in subnets:
        subnet_name = subnet.get("name", "")
        subnet_id = subnet.get("id", "")  # GCP unique numeric ID
        self_link = subnet.get("selfLink", "")  # Full resource URL
        region = subnet.get("region", "").split("/")[-1]
        network = subnet.get("network", "").split("/")[-1]
        ip_range = subnet.get("ipCidrRange", "")
        enable_flow_logs = subnet.get("enableFlowLogs", False)
        log_config = subnet.get("logConfig", {})
        purpose = subnet.get("purpose", "")
        
        # Skip proxy-only and internal subnets
        if purpose in ["INTERNAL_HTTPS_LOAD_BALANCER", "REGIONAL_MANAGED_PROXY"]:
            continue
        
        # Use GCP unique ID for deduplication
        if subnet_id in seen_subnets:
            continue
        seen_subnets.add(subnet_id)
        
        if not enable_flow_logs or not log_config:
            findings.append({
                "resource": f"{network}/{subnet_name}",
                "resource_id": subnet_id,
                "self_link": self_link,
                "subnet": subnet_name,
                "network": network,
                "region": region,
                "ip_range": ip_range,
                "project": project,
                "issue": f"VPC Flow Logs disabled on {network}/{subnet_name} ({region}) - cannot detect lateral movement"
            })
    return findings

def test_dns_logging_disabled(project):
    """LOG-006: Check if Cloud DNS logging is disabled"""
    findings = []
    
    policies_json = run_cmd(
        f"gcloud dns policies list --project={project} --format=json 2>/dev/null"
    )
    policies = json.loads(policies_json) if policies_json else []
    
    # Check if any DNS policy has logging enabled
    has_logging = any(
        policy.get("enableLogging", False) 
        for policy in policies
    )
    
    # Get managed zones to see if DNS is being used
    zones_json = run_cmd(
        f"gcloud dns managed-zones list --project={project} --format=json 2>/dev/null"
    )
    zones = json.loads(zones_json) if zones_json else []
    
    if zones and not has_logging:
        findings.append({
            "resource": project,
            "project": project,
            "zones_count": len(zones),
            "issue": f"DNS logging disabled for {len(zones)} zone(s) - cannot detect C2 or DNS tunneling"
        })
    return findings

def test_log_bucket_unlocked(project):
    """LOG-007: Check for log buckets that are not locked against deletion"""
    findings = []
    
    buckets_json = run_cmd(
        f"gcloud logging buckets list --project={project} --format=json 2>/dev/null"
    )
    buckets = json.loads(buckets_json) if buckets_json else []
    
    for bucket in buckets:
        bucket_name = bucket.get("name", "").split("/")[-1]
        locked = bucket.get("locked", False)
        retention_days = bucket.get("retentionDays", 30)
        
        # Skip default buckets that can't be locked
        if bucket_name in ["_Required", "_Default"]:
            continue
        
        # Only flag unlocked buckets with significant retention (important logs)
        if not locked and retention_days > 30:
            findings.append({
                "resource": bucket_name,
                "project": project,
                "retention_days": retention_days,
                "issue": f"Log bucket with {retention_days}-day retention is not locked - can be deleted to destroy evidence"
            })
    return findings

def test_sink_to_external_project(project):
    """LOG-008: Check for log sinks exporting to external/unknown projects"""
    findings = []
    
    sinks_json = run_cmd(
        f"gcloud logging sinks list --project={project} --format=json 2>/dev/null"
    )
    sinks = json.loads(sinks_json) if sinks_json else []
    
    for sink in sinks:
        sink_name = sink.get("name", "")
        destination = sink.get("destination", "")
        
        # Skip default sinks
        if sink_name.startswith("_"):
            continue
        
        # Check if destination is in a different project
        if "bigquery.googleapis.com" in destination:
            # Extract project from BigQuery destination
            # Format: bigquery.googleapis.com/projects/PROJECT/datasets/DATASET
            if "/projects/" in destination:
                dest_project = destination.split("/projects/")[1].split("/")[0]
                if dest_project != project:
                    findings.append({
                        "resource": sink_name,
                        "project": project,
                        "destination_project": dest_project,
                        "destination": destination,
                        "issue": f"Logs exported to external project {dest_project} - verify this is authorized"
                    })
        
        elif "storage.googleapis.com" in destination:
            # Format: storage.googleapis.com/BUCKET_NAME
            bucket_name = destination.split("/")[-1]
            # Can't easily determine project from bucket name, but flag cross-project by checking bucket
            bucket_info = run_cmd(f"gsutil ls -L -b gs://{bucket_name} 2>/dev/null | grep 'Location'")
            if not bucket_info:
                findings.append({
                    "resource": sink_name,
                    "project": project,
                    "destination": destination,
                    "issue": f"Logs exported to bucket {bucket_name} - verify ownership and access"
                })
        
        elif "pubsub.googleapis.com" in destination:
            # Format: pubsub.googleapis.com/projects/PROJECT/topics/TOPIC
            if "/projects/" in destination:
                dest_project = destination.split("/projects/")[1].split("/")[0]
                if dest_project != project:
                    findings.append({
                        "resource": sink_name,
                        "project": project,
                        "destination_project": dest_project,
                        "destination": destination,
                        "issue": f"Logs exported to external Pub/Sub in {dest_project} - verify this is authorized"
                    })
    
    return findings

def test_log_router_iam_overly_permissive(project):
    """LOG-009: Check for overly permissive logging configuration access"""
    findings = []
    
    policy_json = run_cmd(
        f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
    )
    
    if not policy_json:
        return findings
    
    policy = json.loads(policy_json)
    
    # Dangerous logging roles
    dangerous_roles = [
        "roles/logging.admin",
        "roles/logging.configWriter",
        "roles/owner",
        "roles/editor"
    ]
    
    for binding in policy.get("bindings", []):
        role = binding.get("role", "")
        if role not in dangerous_roles:
            continue
        
        for member in binding.get("members", []):
            # Flag public access
            if member in ["allUsers", "allAuthenticatedUsers"]:
                findings.append({
                    "resource": project,
                    "project": project,
                    "role": role,
                    "member": member,
                    "issue": f"Public access to logging config via {role} - anyone can disable logging"
                })
            # Flag domain-wide access to logging admin
            elif member.startswith("domain:") and role == "roles/logging.admin":
                findings.append({
                    "resource": project,
                    "project": project,
                    "role": role,
                    "member": member,
                    "issue": f"Domain-wide logging admin access - any domain user can modify logging"
                })
            # Flag external service accounts with logging access
            elif member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
                sa_email = member.replace("serviceAccount:", "")
                sa_project = sa_email.split("@")[1].split(".")[0]
                if sa_project not in ["cloudservices", "developer", "system", project]:
                    findings.append({
                        "resource": project,
                        "project": project,
                        "role": role,
                        "member": member,
                        "external_project": sa_project,
                        "issue": f"External SA from {sa_project} has {role} - can modify logging config"
                    })
    
    return findings

def test_data_access_logs_not_enabled(project):
    """LOG-010: Check if Data Access logs are enabled for sensitive services"""
    findings = []
    
    sensitive_services = [
        "storage.googleapis.com",
        "bigquery.googleapis.com",
        "cloudkms.googleapis.com",
        "secretmanager.googleapis.com",
        "sqladmin.googleapis.com"
    ]
    
    policy_json = run_cmd(
        f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
    )
    
    if not policy_json:
        return findings
    
    policy = json.loads(policy_json)
    audit_configs = policy.get("auditConfigs", [])
    
    # Get list of services with audit logging
    configured_services = set()
    all_services_configured = False
    
    for config in audit_configs:
        service = config.get("service", "")
        if service == "allServices":
            all_services_configured = True
            break
        configured_services.add(service)
    
    if not all_services_configured:
        for service in sensitive_services:
            if service not in configured_services:
                service_short = service.replace(".googleapis.com", "")
                findings.append({
                    "resource": project,
                    "project": project,
                    "service": service,
                    "issue": f"Data Access logs not enabled for {service_short} - cannot detect data theft"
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
                "network": finding.get("network", ""),
                "region": finding.get("region", ""),
                "service": finding.get("service", ""),
                "member": finding.get("member", ""),
                "issue": finding.get("issue", ""),
                "risk_reason": test_info.get("risk_reason", ""),
            })
    if csv_rows:
        fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
                      "project", "resource", "resource_id", "network", "region", "service", "member", "issue", "risk_reason"]
        with open(csv_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(csv_rows)
        print(f"\n[+] Results saved to: {csv_file}")
    else:
        print(f"\n[+] No findings to save")

def main():
    parser = argparse.ArgumentParser(
        description="GCP Logging & Monitoring Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python logging_monitoring_security.py --project my-project
  python logging_monitoring_security.py --project my-project --test vpc_flow_logs
  python logging_monitoring_security.py --list-tests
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

        # Run tests
        test_functions = {
            "admin_activity_log_exemptions": (test_admin_activity_log_exemptions, [project]),
            "data_access_log_exemptions": (test_data_access_log_exemptions, [project]),
            "log_exclusion_filters": (test_log_exclusion_filters, [project]),
            "log_bucket_public_access": (test_log_bucket_public_access, [project]),
            "vpc_flow_logs_disabled": (test_vpc_flow_logs_disabled, [project]),
            "dns_logging_disabled": (test_dns_logging_disabled, [project]),
            "log_bucket_unlocked": (test_log_bucket_unlocked, [project]),
            "sink_to_external_project": (test_sink_to_external_project, [project]),
            "log_router_iam_overly_permissive": (test_log_router_iam_overly_permissive, [project]),
            "data_access_logs_not_enabled": (test_data_access_logs_not_enabled, [project]),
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
