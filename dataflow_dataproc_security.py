#!/usr/bin/env python3
"""
GCP Dataflow and Dataproc Security Tests
Consolidated security checks for Dataflow and Dataproc resources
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
    # Dataflow Security Tests
    "dataflow_public_ip": {
        "id": "DF-001",
        "name": "Dataflow Public IP",
        "description": "Check for Dataflow jobs with public IP enabled",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Public IPs expose Dataflow workers to the internet, increasing attack surface for data processing workloads"
    },
    "dataflow_default_sa": {
        "id": "DF-002",
        "name": "Dataflow Default Service Account",
        "description": "Check for Dataflow jobs using default service account",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Default service accounts have excessive permissions enabling privilege escalation and lateral movement"
    },
    "dataflow_cmek_disabled": {
        "id": "DF-003",
        "name": "Dataflow CMEK Encryption",
        "description": "Check for Dataflow jobs without CMEK encryption",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Without CMEK, data processed by Dataflow is encrypted with Google-managed keys, reducing customer control"
    },
    "dataflow_no_vpc": {
        "id": "DF-004",
        "name": "Dataflow VPC Network",
        "description": "Check for Dataflow jobs not using a VPC network",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Dataflow jobs outside a VPC cannot benefit from network security controls and private connectivity"
    },
    "dataflow_vpc_sc_missing": {
        "id": "DF-005",
        "name": "Dataflow VPC Service Controls",
        "description": "Check if project with Dataflow jobs is protected by VPC Service Controls",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Without VPC-SC, data exfiltration via authorized credentials is possible from Dataflow processing"
    },
    "dataflow_admin_permissions": {
        "id": "DF-006",
        "name": "Dataflow Overly Permissive IAM",
        "description": "Check for overly permissive Dataflow IAM bindings",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "dataflow.admin or dataflow.developer roles allow job creation that can exfiltrate data"
    },
    "dataflow_streaming_no_drain": {
        "id": "DF-007",
        "name": "Dataflow Streaming Without Drain Protection",
        "description": "Check for streaming jobs without proper drain/update controls",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Streaming jobs without drain protection can lose in-flight data during updates or attacks"
    },
    # Dataproc Security Tests
    "dataproc_public_ip": {
        "id": "DP-001",
        "name": "Dataproc Public IP",
        "description": "Check for Dataproc clusters with public IP enabled",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Public IPs expose Dataproc cluster nodes to the internet, enabling direct SSH/Spark attacks"
    },
    "dataproc_default_sa": {
        "id": "DP-002",
        "name": "Dataproc Default Service Account",
        "description": "Check for Dataproc clusters using default service account",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Default service accounts have excessive permissions enabling privilege escalation from compromised nodes"
    },
    "dataproc_cmek_disabled": {
        "id": "DP-003",
        "name": "Dataproc CMEK Encryption",
        "description": "Check for Dataproc clusters without CMEK encryption",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Without CMEK, cluster disks are encrypted with Google-managed keys, reducing customer control over data"
    },
    "dataproc_shielded_vm": {
        "id": "DP-004",
        "name": "Dataproc Shielded VM",
        "description": "Check for Dataproc clusters without Shielded VMs",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Non-shielded VMs are vulnerable to boot-level and kernel-level malware and rootkits"
    },
    "dataproc_secure_boot": {
        "id": "DP-005",
        "name": "Dataproc Secure Boot",
        "description": "Check for Dataproc clusters without Secure Boot enabled",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Without Secure Boot, cluster VMs cannot verify that boot software is signed and unmodified"
    },
    "dataproc_kerberos": {
        "id": "DP-006",
        "name": "Dataproc Kerberos",
        "description": "Check for Dataproc clusters without Kerberos authentication",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Without Kerberos, cluster services lack strong authentication, allowing unauthorized job submission"
    },
    "dataproc_component_gateway": {
        "id": "DP-007",
        "name": "Dataproc Component Gateway Enabled",
        "description": "Check for Dataproc clusters with Component Gateway exposing web UIs",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Component Gateway exposes Spark/Hadoop UIs externally, potentially leaking job details and credentials"
    },
    "dataproc_os_login_disabled": {
        "id": "DP-008",
        "name": "Dataproc OS Login Disabled",
        "description": "Check for Dataproc clusters without OS Login enabled",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Without OS Login, SSH access uses project-wide keys enabling unauthorized cluster access"
    },
    "dataproc_staging_bucket_public": {
        "id": "DP-009",
        "name": "Dataproc Staging Bucket Public",
        "description": "Check for Dataproc staging buckets with public access",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Public staging buckets expose job JARs, configs, and potentially credentials to internet"
    },
    "dataproc_personal_auth_enabled": {
        "id": "DP-010",
        "name": "Dataproc Personal Auth Mode",
        "description": "Check for Dataproc clusters with personal authentication mode",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Personal auth mode allows users to act as themselves, enabling lateral movement with stolen credentials"
    },
    "dataproc_vpc_sc_missing": {
        "id": "DP-011",
        "name": "Dataproc VPC Service Controls",
        "description": "Check if project with Dataproc clusters is protected by VPC Service Controls",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Without VPC-SC, data exfiltration via authorized credentials is possible from Dataproc clusters"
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
    print("GCP DATAFLOW & DATAPROC SECURITY SCANNER")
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
# DATAFLOW SECURITY TEST FUNCTIONS
# =============================================================================

def test_dataflow_public_ip(project, jobs):
    """DF-001: Check for Dataflow jobs with public IP enabled"""
    findings = []
    
    for job in jobs:
        job_name = job.get("name", "")
        job_id = job.get("id", "")
        environment = job.get("environment", {})
        worker_pools = environment.get("workerPools", [])
        
        for pool in worker_pools:
            ip_config = pool.get("ipConfiguration", "")
            if ip_config != "WORKER_IP_PRIVATE":
                findings.append({
                    "resource": job_name,
                    "job_id": job_id,
                    "project": project,
                    "ip_config": ip_config or "PUBLIC (default)",
                    "issue": "Dataflow job uses public IP addresses"
                })
    return findings

def test_dataflow_default_sa(project, jobs):
    """DF-002: Check for Dataflow jobs using default service account"""
    findings = []
    
    for job in jobs:
        job_name = job.get("name", "")
        job_id = job.get("id", "")
        environment = job.get("environment", {})
        
        service_account = environment.get("serviceAccountEmail", "")
        if "-compute@developer.gserviceaccount.com" in service_account or not service_account:
            findings.append({
                "resource": job_name,
                "job_id": job_id,
                "project": project,
                "service_account": service_account or "default",
                "issue": "Dataflow job uses default compute service account"
            })
    return findings

def test_dataflow_cmek_disabled(project, jobs):
    """DF-003: Check for Dataflow jobs without CMEK encryption"""
    findings = []
    
    for job in jobs:
        job_name = job.get("name", "")
        job_id = job.get("id", "")
        environment = job.get("environment", {})
        
        kms_key = environment.get("serviceKmsKeyName", "")
        if not kms_key:
            findings.append({
                "resource": job_name,
                "job_id": job_id,
                "project": project,
                "issue": "Dataflow job does not use CMEK encryption"
            })
    return findings

def test_dataflow_no_vpc(project, jobs):
    """DF-004: Check for Dataflow jobs not using a VPC network"""
    findings = []
    
    for job in jobs:
        job_name = job.get("name", "")
        job_id = job.get("id", "")
        environment = job.get("environment", {})
        worker_pools = environment.get("workerPools", [])
        
        for pool in worker_pools:
            network = pool.get("network", "")
            subnetwork = pool.get("subnetwork", "")
            
            if not network and not subnetwork:
                findings.append({
                    "resource": job_name,
                    "job_id": job_id,
                    "project": project,
                    "issue": "Dataflow job does not specify VPC network"
                })
    return findings

# =============================================================================
# DATAPROC SECURITY TEST FUNCTIONS
# =============================================================================

def test_dataproc_public_ip(project, clusters):
    """DP-001: Check for Dataproc clusters with public IP enabled"""
    findings = []
    
    for cluster in clusters:
        cluster_name = cluster.get("clusterName", "")
        config = cluster.get("config", {})
        gce_config = config.get("gceClusterConfig", {})
        
        internal_only = gce_config.get("internalIpOnly", False)
        if not internal_only:
            findings.append({
                "resource": cluster_name,
                "project": project,
                "issue": "Dataproc cluster has public IP enabled"
            })
    return findings

def test_dataproc_default_sa(project, clusters):
    """DP-002: Check for Dataproc clusters using default service account"""
    findings = []
    
    for cluster in clusters:
        cluster_name = cluster.get("clusterName", "")
        config = cluster.get("config", {})
        gce_config = config.get("gceClusterConfig", {})
        
        service_account = gce_config.get("serviceAccount", "")
        if "-compute@developer.gserviceaccount.com" in service_account or not service_account:
            findings.append({
                "resource": cluster_name,
                "project": project,
                "service_account": service_account or "default",
                "issue": "Dataproc cluster uses default compute service account"
            })
    return findings

def test_dataproc_cmek_disabled(project, clusters):
    """DP-003: Check for Dataproc clusters without CMEK encryption"""
    findings = []
    
    for cluster in clusters:
        cluster_name = cluster.get("clusterName", "")
        config = cluster.get("config", {})
        encryption_config = config.get("encryptionConfig", {})
        
        kms_key = encryption_config.get("gcePdKmsKeyName", "")
        if not kms_key:
            findings.append({
                "resource": cluster_name,
                "project": project,
                "issue": "Dataproc cluster does not use CMEK encryption"
            })
    return findings

def test_dataproc_shielded_vm(project, clusters):
    """DP-004: Check for Dataproc clusters without Shielded VMs"""
    findings = []
    
    for cluster in clusters:
        cluster_name = cluster.get("clusterName", "")
        config = cluster.get("config", {})
        gce_config = config.get("gceClusterConfig", {})
        
        shielded_config = gce_config.get("shieldedInstanceConfig", {})
        vtpm_enabled = shielded_config.get("enableVtpm", False)
        integrity_monitoring = shielded_config.get("enableIntegrityMonitoring", False)
        
        if not vtpm_enabled or not integrity_monitoring:
            findings.append({
                "resource": cluster_name,
                "project": project,
                "vtpm": vtpm_enabled,
                "integrity_monitoring": integrity_monitoring,
                "issue": "Dataproc cluster does not have full Shielded VM enabled"
            })
    return findings

def test_dataproc_secure_boot(project, clusters):
    """DP-006: Check for Dataproc clusters without Secure Boot enabled"""
    findings = []
    
    for cluster in clusters:
        cluster_name = cluster.get("clusterName", "")
        config = cluster.get("config", {})
        gce_config = config.get("gceClusterConfig", {})
        
        shielded_config = gce_config.get("shieldedInstanceConfig", {})
        secure_boot = shielded_config.get("enableSecureBoot", False)
        
        if not secure_boot:
            findings.append({
                "resource": cluster_name,
                "project": project,
                "issue": "Dataproc cluster does not have Secure Boot enabled"
            })
    return findings

def test_dataproc_kerberos(project, clusters):
    """DP-007: Check for Dataproc clusters without Kerberos authentication"""
    findings = []
    
    for cluster in clusters:
        cluster_name = cluster.get("clusterName", "")
        config = cluster.get("config", {})
        security_config = config.get("securityConfig", {})
        
        kerberos_config = security_config.get("kerberosConfig", {})
        kerberos_enabled = kerberos_config.get("enableKerberos", False)
        
        if not kerberos_enabled:
            findings.append({
                "resource": cluster_name,
                "project": project,
                "issue": "Dataproc cluster does not have Kerberos authentication enabled"
            })
    return findings

# =============================================================================
# NEW DATAFLOW SECURITY TEST FUNCTIONS
# =============================================================================

def test_dataflow_vpc_sc_missing(project):
    """DF-005: Check if project with Dataflow is protected by VPC Service Controls"""
    findings = []
    
    # Check if project is in a VPC-SC perimeter
    perimeters_json = run_cmd(
        f"gcloud access-context-manager perimeters list --format=json 2>/dev/null"
    )
    
    project_in_perimeter = False
    if perimeters_json:
        try:
            perimeters = json.loads(perimeters_json)
            for perimeter in perimeters:
                resources = perimeter.get("status", {}).get("resources", [])
                for resource in resources:
                    if f"projects/{project}" in resource:
                        project_in_perimeter = True
                        break
        except json.JSONDecodeError:
            pass
    
    if not project_in_perimeter:
        findings.append({
            "resource": project,
            "project": project,
            "issue": "Project with Dataflow jobs is not protected by VPC Service Controls"
        })
    
    return findings

def test_dataflow_admin_permissions(project):
    """DF-006: Check for overly permissive Dataflow IAM bindings"""
    findings = []
    
    iam_json = run_cmd(
        f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
    )
    
    if iam_json:
        try:
            policy = json.loads(iam_json)
            bindings = policy.get("bindings", [])
            
            risky_roles = [
                "roles/dataflow.admin",
                "roles/dataflow.developer",
                "roles/editor",
                "roles/owner"
            ]
            
            for binding in bindings:
                role = binding.get("role", "")
                if role in risky_roles:
                    members = binding.get("members", [])
                    for member in members:
                        if "allUsers" in member or "allAuthenticatedUsers" in member:
                            findings.append({
                                "resource": project,
                                "project": project,
                                "role": role,
                                "member": member,
                                "issue": f"Public Dataflow access via {role} to {member}"
                            })
                        elif "user:" in member and role in ["roles/dataflow.admin", "roles/dataflow.developer"]:
                            # Individual users with dataflow admin/developer should be reviewed
                            findings.append({
                                "resource": project,
                                "project": project,
                                "role": role,
                                "member": member,
                                "issue": f"User has {role} - can create jobs to exfiltrate data"
                            })
        except json.JSONDecodeError:
            pass
    
    return findings

def test_dataflow_streaming_no_drain(project, jobs):
    """DF-007: Check for streaming jobs without drain protection"""
    findings = []
    
    for job in jobs:
        job_name = job.get("name", "")
        job_id = job.get("id", "")
        job_type = job.get("type", "")
        
        # Check if streaming job
        if job_type == "JOB_TYPE_STREAMING":
            # Streaming jobs should have update/drain considerations
            environment = job.get("environment", {})
            
            # Check if job has streaming engine (more resilient)
            streaming_engine = environment.get("flexResourceSchedulingGoal", "")
            
            findings.append({
                "resource": job_name,
                "job_id": job_id,
                "project": project,
                "job_type": job_type,
                "issue": "Streaming job - verify drain/update procedures protect in-flight data"
            })
    
    return findings

# =============================================================================
# NEW DATAPROC SECURITY TEST FUNCTIONS
# =============================================================================

def test_dataproc_component_gateway(project, clusters):
    """DP-007: Check for Dataproc clusters with Component Gateway exposing web UIs"""
    findings = []
    
    for cluster in clusters:
        cluster_name = cluster.get("clusterName", "")
        config = cluster.get("config", {})
        endpoint_config = config.get("endpointConfig", {})
        
        gateway_enabled = endpoint_config.get("enableHttpPortAccess", False)
        if gateway_enabled:
            findings.append({
                "resource": cluster_name,
                "project": project,
                "issue": "Dataproc Component Gateway enabled - Spark/Hadoop UIs exposed"
            })
    
    return findings

def test_dataproc_os_login_disabled(project, clusters):
    """DP-008: Check for Dataproc clusters without OS Login enabled"""
    findings = []
    
    for cluster in clusters:
        cluster_name = cluster.get("clusterName", "")
        config = cluster.get("config", {})
        gce_config = config.get("gceClusterConfig", {})
        
        metadata = gce_config.get("metadata", {})
        os_login = metadata.get("enable-oslogin", "false").lower()
        
        if os_login != "true":
            findings.append({
                "resource": cluster_name,
                "project": project,
                "issue": "Dataproc cluster does not have OS Login enabled"
            })
    
    return findings

def test_dataproc_staging_bucket_public(project, clusters):
    """DP-009: Check for Dataproc staging buckets with public access"""
    findings = []
    
    for cluster in clusters:
        cluster_name = cluster.get("clusterName", "")
        config = cluster.get("config", {})
        
        staging_bucket = config.get("configBucket", "")
        temp_bucket = config.get("tempBucket", "")
        
        for bucket_name in [staging_bucket, temp_bucket]:
            if bucket_name:
                # Check bucket IAM
                iam_json = run_cmd(
                    f"gsutil iam get gs://{bucket_name} 2>/dev/null"
                )
                
                if iam_json and ("allUsers" in iam_json or "allAuthenticatedUsers" in iam_json):
                    findings.append({
                        "resource": cluster_name,
                        "project": project,
                        "bucket": bucket_name,
                        "issue": f"Dataproc staging bucket {bucket_name} has public access"
                    })
    
    return findings

def test_dataproc_personal_auth_enabled(project, clusters):
    """DP-010: Check for Dataproc clusters with personal authentication mode"""
    findings = []
    
    for cluster in clusters:
        cluster_name = cluster.get("clusterName", "")
        config = cluster.get("config", {})
        security_config = config.get("securityConfig", {})
        
        identity_config = security_config.get("identityConfig", {})
        user_service_account_mapping = identity_config.get("userServiceAccountMapping", {})
        
        if user_service_account_mapping:
            findings.append({
                "resource": cluster_name,
                "project": project,
                "issue": "Dataproc cluster has personal authentication mode enabled"
            })
    
    return findings

def test_dataproc_vpc_sc_missing(project):
    """DP-011: Check if project with Dataproc is protected by VPC Service Controls"""
    findings = []
    
    # Check if project is in a VPC-SC perimeter
    perimeters_json = run_cmd(
        f"gcloud access-context-manager perimeters list --format=json 2>/dev/null"
    )
    
    project_in_perimeter = False
    if perimeters_json:
        try:
            perimeters = json.loads(perimeters_json)
            for perimeter in perimeters:
                resources = perimeter.get("status", {}).get("resources", [])
                for resource in resources:
                    if f"projects/{project}" in resource:
                        project_in_perimeter = True
                        break
        except json.JSONDecodeError:
            pass
    
    if not project_in_perimeter:
        findings.append({
            "resource": project,
            "project": project,
            "issue": "Project with Dataproc clusters is not protected by VPC Service Controls"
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
                "region": finding.get("region", finding.get("zone", "")),
                "issue": finding.get("issue", ""),
                "risk_reason": test_info.get("risk_reason", ""),
            })
    if csv_rows:
        fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
                      "project", "resource", "region", "issue", "risk_reason"]
        with open(csv_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(csv_rows)
        print(f"\n[+] Results saved to: {csv_file}")
    else:
        print(f"\n[+] No findings to save")

def main():
    parser = argparse.ArgumentParser(
        description="GCP Dataflow & Dataproc Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python dataflow_dataproc_security.py --project my-project
  python dataflow_dataproc_security.py --project my-project --test dataproc_cmek_disabled
  python dataflow_dataproc_security.py --list-tests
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

        # Fetch Dataflow jobs
        jobs_json = run_cmd(
            f"gcloud dataflow jobs list --project={project} --format=json --status=active 2>/dev/null"
        )
        jobs = json.loads(jobs_json) if jobs_json else []
        print(f"  Found {len(jobs)} active Dataflow job(s)")

        # Fetch Dataproc clusters
        clusters_json = run_cmd(
            f"gcloud dataproc clusters list --project={project} --format=json 2>/dev/null"
        )
        clusters = json.loads(clusters_json) if clusters_json else []
        print(f"  Found {len(clusters)} Dataproc cluster(s)")

        # Run Dataflow tests
        dataflow_tests = {
            "dataflow_public_ip": (test_dataflow_public_ip, [project, jobs]),
            "dataflow_default_sa": (test_dataflow_default_sa, [project, jobs]),
            "dataflow_cmek_disabled": (test_dataflow_cmek_disabled, [project, jobs]),
            "dataflow_no_vpc": (test_dataflow_no_vpc, [project, jobs]),
            "dataflow_vpc_sc_missing": (test_dataflow_vpc_sc_missing, [project]),
            "dataflow_admin_permissions": (test_dataflow_admin_permissions, [project]),
            "dataflow_streaming_no_drain": (test_dataflow_streaming_no_drain, [project, jobs]),
        }

        # Run Dataproc tests
        dataproc_tests = {
            "dataproc_public_ip": (test_dataproc_public_ip, [project, clusters]),
            "dataproc_default_sa": (test_dataproc_default_sa, [project, clusters]),
            "dataproc_cmek_disabled": (test_dataproc_cmek_disabled, [project, clusters]),
            "dataproc_shielded_vm": (test_dataproc_shielded_vm, [project, clusters]),
            "dataproc_secure_boot": (test_dataproc_secure_boot, [project, clusters]),
            "dataproc_kerberos": (test_dataproc_kerberos, [project, clusters]),
            "dataproc_component_gateway": (test_dataproc_component_gateway, [project, clusters]),
            "dataproc_os_login_disabled": (test_dataproc_os_login_disabled, [project, clusters]),
            "dataproc_staging_bucket_public": (test_dataproc_staging_bucket_public, [project, clusters]),
            "dataproc_personal_auth_enabled": (test_dataproc_personal_auth_enabled, [project, clusters]),
            "dataproc_vpc_sc_missing": (test_dataproc_vpc_sc_missing, [project]),
        }

        all_tests = {**dataflow_tests, **dataproc_tests}

        for test_key, (test_func, test_args) in all_tests.items():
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
