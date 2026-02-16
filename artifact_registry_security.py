#!/usr/bin/env python3
"""
GCP Artifact Registry Security Tests
Consolidated security checks for Artifact Registry resources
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
    "repo_public_access": {
        "id": "AR-001",
        "name": "Repository Public Access",
        "description": "Check for repositories allowing allUsers or allAuthenticatedUsers",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Public repositories allow anyone to pull images, potentially exposing proprietary code or vulnerable images"
    },
    "repo_vuln_scanning": {
        "id": "AR-002",
        "name": "Vulnerability Scanning",
        "description": "Check if Container Scanning is enabled for Docker repositories",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Without vulnerability scanning, images with known CVEs may be deployed to production environments"
    },
    "repo_cmek_disabled": {
        "id": "AR-003",
        "name": "CMEK Encryption",
        "description": "Check for repositories without CMEK encryption",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Without CMEK, encryption keys are managed by Google, reducing customer control over artifact protection"
    },
    "repo_immutable_tags": {
        "id": "AR-004",
        "name": "Immutable Tags",
        "description": "Check if repositories enforce immutable tags",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Without immutable tags, image versions can be overwritten, causing supply chain attacks or version confusion"
    },
    "repo_cleanup_policies": {
        "id": "AR-005",
        "name": "Cleanup Policies",
        "description": "Check for repositories without cleanup policies",
        "severity": "LOW",
        "cis_benchmark": "N/A",
        "risk_reason": "Without cleanup policies, old vulnerable images accumulate, increasing attack surface and storage costs"
    },
    "repo_labels_missing": {
        "id": "AR-006",
        "name": "Repository Labels",
        "description": "Check for repositories without labels for governance",
        "severity": "LOW",
        "cis_benchmark": "N/A",
        "risk_reason": "Missing labels hinder resource organization, cost tracking, and enforcement of governance policies"
    },
    "repo_broad_writer_access": {
        "id": "AR-007",
        "name": "Broad Writer Access",
        "description": "Check for repositories with overly broad writer permissions",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Broad writer access allows unauthorized users to push malicious images, enabling supply chain attacks"
    },
    "repo_virtual_config": {
        "id": "AR-008",
        "name": "Virtual Repository Config",
        "description": "Check virtual repository upstream configurations",
        "severity": "LOW",
        "cis_benchmark": "N/A",
        "risk_reason": "Virtual repositories with misconfigured upstreams may pull from untrusted or vulnerable sources"
    },
    "repo_remote_public_upstream": {
        "id": "AR-009",
        "name": "Remote Repository Public Upstream",
        "description": "Check for remote repositories pulling from public registries",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Remote repos proxying Docker Hub or public registries can pull typosquatted or compromised images (supply chain attack)"
    },
    "repo_sa_admin_access": {
        "id": "AR-010",
        "name": "Service Account Admin Access",
        "description": "Check for service accounts with admin/writer access to repositories",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Compromised service accounts with write access can push malicious images that get deployed to production"
    },
    "repo_cross_project_access": {
        "id": "AR-011",
        "name": "Cross-Project Access",
        "description": "Check for repositories accessible by external projects",
        "severity": "MEDIUM",
        "cis_benchmark": "N/A",
        "risk_reason": "Cross-project access may allow unauthorized external projects to pull proprietary images or push malicious ones"
    },
    "repo_images_with_vulnerabilities": {
        "id": "AR-012",
        "name": "Images with Critical Vulnerabilities",
        "description": "Check for container images with critical or high severity CVEs",
        "severity": "CRITICAL",
        "cis_benchmark": "N/A",
        "risk_reason": "Images with known critical CVEs provide attackers with documented exploit paths into production systems"
    },
    "repo_audit_logging_disabled": {
        "id": "AR-013",
        "name": "Audit Logging Disabled",
        "description": "Check if Data Access audit logs are enabled for Artifact Registry",
        "severity": "MEDIUM",
        "cis_benchmark": "2.1",
        "risk_reason": "Without audit logs, unauthorized image pulls/pushes cannot be detected or investigated"
    },
    "repo_vpc_sc_not_configured": {
        "id": "AR-014",
        "name": "VPC Service Controls Missing",
        "description": "Check if Artifact Registry is protected by VPC Service Controls",
        "severity": "HIGH",
        "cis_benchmark": "N/A",
        "risk_reason": "Without VPC-SC, images can be exfiltrated to attacker-controlled external projects"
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
    print("GCP ARTIFACT REGISTRY SECURITY SCANNER")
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

def test_repo_public_access(project, repositories):
    """AR-001: Check for repositories allowing allUsers or allAuthenticatedUsers"""
    findings = []
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        location = repo.get("name", "").split("/")[3]
        
        # Get IAM policy
        policy_json = run_cmd(
            f"gcloud artifacts repositories get-iam-policy {repo_name} "
            f"--location={location} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                for member in binding.get("members", []):
                    if member in ["allUsers", "allAuthenticatedUsers"]:
                        findings.append({
                            "resource": repo_name,
                            "location": location,
                            "project": project,
                            "member": member,
                            "role": role,
                            "issue": f"Repository allows {member} with role {role}"
                        })
    return findings

def test_repo_vuln_scanning(project, repositories):
    """AR-002: Check if Container Scanning is enabled for Docker repositories"""
    findings = []
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        repo_format = repo.get("format", "")
        
        if repo_format == "DOCKER":
            # Check if Container Scanning API is enabled
            # This is a project-level setting
            services_json = run_cmd(
                f"gcloud services list --project={project} --format=json 2>/dev/null"
            )
            services = json.loads(services_json) if services_json else []
            
            scanning_enabled = any(
                "containerscanning.googleapis.com" in s.get("config", {}).get("name", "")
                for s in services
            )
            
            if not scanning_enabled:
                findings.append({
                    "resource": repo_name,
                    "project": project,
                    "format": repo_format,
                    "issue": "Container Scanning API not enabled for Docker repository"
                })
    return findings

def test_repo_cmek_disabled(project, repositories):
    """AR-003: Check for repositories without CMEK encryption"""
    findings = []
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        kms_key = repo.get("kmsKeyName", "")
        
        if not kms_key:
            findings.append({
                "resource": repo_name,
                "project": project,
                "issue": "Repository does not use CMEK encryption"
            })
    return findings

def test_repo_immutable_tags(project, repositories):
    """AR-004: Check if repositories enforce immutable tags"""
    findings = []
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        repo_format = repo.get("format", "")
        
        # Immutable tags mainly apply to Docker repositories
        if repo_format == "DOCKER":
            # Note: Artifact Registry doesn't have native immutable tag support
            # You need to use Binary Authorization or custom policies
            # This is informational
            findings.append({
                "resource": repo_name,
                "project": project,
                "format": repo_format,
                "issue": "Docker repository - verify immutable tag policies are in place"
            })
    return findings

def test_repo_cleanup_policies(project, repositories):
    """AR-005: Check for repositories without cleanup policies"""
    findings = []
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        location = repo.get("name", "").split("/")[3]
        cleanup_policies = repo.get("cleanupPolicies", {})
        
        if not cleanup_policies:
            findings.append({
                "resource": repo_name,
                "location": location,
                "project": project,
                "issue": "Repository has no cleanup policies configured"
            })
    return findings

def test_repo_labels_missing(project, repositories):
    """AR-006: Check for repositories without labels for governance"""
    findings = []
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        labels = repo.get("labels", {})
        
        if not labels:
            findings.append({
                "resource": repo_name,
                "project": project,
                "issue": "Repository has no labels configured"
            })
    return findings

def test_repo_broad_writer_access(project, repositories):
    """AR-007: Check for repositories with overly broad writer permissions"""
    findings = []
    writer_roles = [
        "roles/artifactregistry.writer",
        "roles/artifactregistry.admin",
        "roles/artifactregistry.repoAdmin"
    ]
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        location = repo.get("name", "").split("/")[3]
        
        # Get IAM policy
        policy_json = run_cmd(
            f"gcloud artifacts repositories get-iam-policy {repo_name} "
            f"--location={location} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                members = binding.get("members", [])
                
                if role in writer_roles:
                    # Check for domain-wide access
                    for member in members:
                        if member.startswith("domain:"):
                            findings.append({
                                "resource": repo_name,
                                "location": location,
                                "project": project,
                                "role": role,
                                "member": member,
                                "issue": f"Repository has domain-wide {role} access"
                            })
    return findings

def test_repo_virtual_config(project, repositories):
    """AR-008: Check virtual repository upstream configurations"""
    findings = []
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        mode = repo.get("mode", "")
        
        if mode == "VIRTUAL_REPOSITORY":
            virtual_config = repo.get("virtualRepositoryConfig", {})
            upstream_policies = virtual_config.get("upstreamPolicies", [])
            
            if not upstream_policies:
                findings.append({
                    "resource": repo_name,
                    "project": project,
                    "mode": mode,
                    "issue": "Virtual repository has no upstream policies configured"
                })
            else:
                # Check for external upstreams
                for policy in upstream_policies:
                    upstream = policy.get("repository", "")
                    if "external" in upstream.lower():
                        findings.append({
                            "resource": repo_name,
                            "project": project,
                            "upstream": upstream,
                            "issue": "Virtual repository has external upstream configured"
                        })
    return findings

def test_repo_remote_public_upstream(project, repositories):
    """AR-009: Check for remote repositories pulling from public registries"""
    findings = []
    public_registries = [
        "docker.io", "dockerhub", "registry.hub.docker.com",
        "gcr.io", "ghcr.io", "quay.io", "mcr.microsoft.com",
        "public.ecr.aws", "registry.k8s.io"
    ]
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        mode = repo.get("mode", "")
        
        if mode == "REMOTE_REPOSITORY":
            remote_config = repo.get("remoteRepositoryConfig", {})
            
            # Check Docker Hub upstream
            docker_repo = remote_config.get("dockerRepository", {})
            if docker_repo:
                public_repo = docker_repo.get("publicRepository", "")
                if public_repo:
                    findings.append({
                        "resource": repo_name,
                        "project": project,
                        "upstream": public_repo,
                        "issue": f"Remote repository proxies public registry: {public_repo}"
                    })
            
            # Check for custom upstream URL
            upstream_uri = remote_config.get("upstreamUri", "")
            if upstream_uri:
                for registry in public_registries:
                    if registry in upstream_uri.lower():
                        findings.append({
                            "resource": repo_name,
                            "project": project,
                            "upstream": upstream_uri,
                            "issue": f"Remote repository proxies public registry: {upstream_uri}"
                        })
                        break
    return findings

def test_repo_sa_admin_access(project, repositories):
    """AR-010: Check for service accounts with admin/writer access to repositories"""
    findings = []
    sensitive_roles = [
        "roles/artifactregistry.admin",
        "roles/artifactregistry.repoAdmin",
        "roles/artifactregistry.writer"
    ]
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        location = repo.get("name", "").split("/")[3]
        
        # Get IAM policy
        policy_json = run_cmd(
            f"gcloud artifacts repositories get-iam-policy {repo_name} "
            f"--location={location} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                if role in sensitive_roles:
                    for member in binding.get("members", []):
                        if member.startswith("serviceAccount:"):
                            sa_email = member.replace("serviceAccount:", "")
                            # Flag default service accounts or broad SA access
                            if ("-compute@developer.gserviceaccount.com" in sa_email or
                                "@appspot.gserviceaccount.com" in sa_email or
                                "@cloudservices.gserviceaccount.com" in sa_email):
                                findings.append({
                                    "resource": repo_name,
                                    "location": location,
                                    "project": project,
                                    "service_account": sa_email,
                                    "role": role,
                                    "issue": f"Default/broad service account has {role} access"
                                })
    return findings

def test_repo_cross_project_access(project, repositories):
    """AR-011: Check for repositories accessible by external projects"""
    findings = []
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        location = repo.get("name", "").split("/")[3]
        
        # Get IAM policy
        policy_json = run_cmd(
            f"gcloud artifacts repositories get-iam-policy {repo_name} "
            f"--location={location} --project={project} --format=json 2>/dev/null"
        )
        if policy_json:
            policy = json.loads(policy_json)
            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                for member in binding.get("members", []):
                    # Check for cross-project service accounts
                    if member.startswith("serviceAccount:"):
                        sa_email = member.replace("serviceAccount:", "")
                        # Extract project from SA email
                        if "@" in sa_email:
                            sa_project = sa_email.split("@")[1].split(".")[0]
                            if sa_project != project and sa_project not in ["cloudservices", "developer"]:
                                findings.append({
                                    "resource": repo_name,
                                    "location": location,
                                    "project": project,
                                    "external_project": sa_project,
                                    "member": member,
                                    "role": role,
                                    "issue": f"Repository accessible by external project: {sa_project}"
                                })
                    # Check for cross-project users
                    elif member.startswith("project"):
                        findings.append({
                            "resource": repo_name,
                            "location": location,
                            "project": project,
                            "member": member,
                            "role": role,
                            "issue": f"Repository has cross-project binding: {member}"
                        })
    return findings

def test_repo_images_with_vulnerabilities(project, repositories):
    """AR-012: Check for container images with critical or high severity CVEs"""
    findings = []
    
    for repo in repositories:
        repo_name = repo.get("name", "").split("/")[-1]
        location = repo.get("name", "").split("/")[3]
        repo_format = repo.get("format", "")
        
        # Only check Docker repositories
        if repo_format != "DOCKER":
            continue
        
        # List images in the repository
        images_json = run_cmd(
            f"gcloud artifacts docker images list {location}-docker.pkg.dev/{project}/{repo_name} "
            f"--format=json --include-tags 2>/dev/null"
        )
        if not images_json:
            continue
            
        images = json.loads(images_json)
        
        # Check vulnerability occurrences for each image
        for image in images[:10]:  # Limit to first 10 images to avoid API quota issues
            image_uri = image.get("package", "")
            if not image_uri:
                continue
            
            # Get vulnerability scan results
            vuln_json = run_cmd(
                f"gcloud artifacts vulnerabilities list --occurrence-filter='resource_uri=\"{image_uri}\"' "
                f"--format=json 2>/dev/null"
            )
            if vuln_json:
                vulns = json.loads(vuln_json)
                critical_count = 0
                high_count = 0
                
                for vuln in vulns:
                    severity = vuln.get("vulnerability", {}).get("effectiveSeverity", "")
                    if severity == "CRITICAL":
                        critical_count += 1
                    elif severity == "HIGH":
                        high_count += 1
                
                if critical_count > 0 or high_count > 0:
                    findings.append({
                        "resource": repo_name,
                        "location": location,
                        "project": project,
                        "image": image_uri.split("/")[-1] if "/" in image_uri else image_uri,
                        "critical_cves": critical_count,
                        "high_cves": high_count,
                        "issue": f"Image has {critical_count} CRITICAL and {high_count} HIGH vulnerabilities"
                    })
    return findings

def test_repo_audit_logging_disabled(project, repositories):
    """AR-013: Check if Data Access audit logs are enabled for Artifact Registry"""
    findings = []
    
    # Get project IAM policy with audit configs
    policy_json = run_cmd(
        f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
    )
    
    if not policy_json:
        return findings
    
    policy = json.loads(policy_json)
    audit_configs = policy.get("auditConfigs", [])
    
    # Check if Artifact Registry audit logging is enabled
    ar_audit_enabled = False
    for config in audit_configs:
        service = config.get("service", "")
        if service in ["artifactregistry.googleapis.com", "allServices"]:
            log_types = [lc.get("logType", "") for lc in config.get("auditLogConfigs", [])]
            if "DATA_READ" in log_types or "DATA_WRITE" in log_types:
                ar_audit_enabled = True
                break
    
    if not ar_audit_enabled:
        # Report once per project, not per repo
        findings.append({
            "resource": "Project-level setting",
            "project": project,
            "issue": "Data Access audit logs not enabled for Artifact Registry"
        })
    
    return findings

def test_repo_vpc_sc_not_configured(project, repositories):
    """AR-014: Check if Artifact Registry is protected by VPC Service Controls"""
    findings = []
    
    # Get access policy
    policies_json = run_cmd(
        f"gcloud access-context-manager policies list --format=json 2>/dev/null"
    )
    
    if not policies_json:
        # No VPC-SC policies exist
        if repositories:
            findings.append({
                "resource": "Project-level setting",
                "project": project,
                "issue": "No VPC Service Controls policy found - Artifact Registry not protected"
            })
        return findings
    
    policies = json.loads(policies_json)
    if not policies:
        if repositories:
            findings.append({
                "resource": "Project-level setting",
                "project": project,
                "issue": "No VPC Service Controls policy found - Artifact Registry not protected"
            })
        return findings
    
    # Check if project is in a service perimeter
    for policy in policies:
        policy_name = policy.get("name", "").split("/")[-1]
        
        perimeters_json = run_cmd(
            f"gcloud access-context-manager perimeters list "
            f"--policy={policy_name} --format=json 2>/dev/null"
        )
        
        if perimeters_json:
            perimeters = json.loads(perimeters_json)
            project_in_perimeter = False
            ar_protected = False
            
            for perimeter in perimeters:
                resources = perimeter.get("status", {}).get("resources", [])
                restricted_services = perimeter.get("status", {}).get("restrictedServices", [])
                
                if f"projects/{project}" in resources or project in str(resources):
                    project_in_perimeter = True
                    if "artifactregistry.googleapis.com" in restricted_services:
                        ar_protected = True
                        break
            
            if not project_in_perimeter:
                findings.append({
                    "resource": "Project-level setting",
                    "project": project,
                    "issue": "Project not in any VPC Service Controls perimeter"
                })
            elif not ar_protected:
                findings.append({
                    "resource": "Project-level setting",
                    "project": project,
                    "issue": "Artifact Registry not in VPC-SC restricted services list"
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
                "region": finding.get("region", ""),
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
        description="GCP Artifact Registry Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python artifact_registry_security.py --project my-project
  python artifact_registry_security.py --project my-project --test repo_public_access
  python artifact_registry_security.py --list-tests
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

        # Fetch Artifact Registry repositories
        repos_json = run_cmd(
            f"gcloud artifacts repositories list --project={project} --format=json 2>/dev/null"
        )
        repositories = json.loads(repos_json) if repos_json else []
        print(f"  Found {len(repositories)} repository(ies)")

        if not repositories:
            print("  No repositories to scan")
            continue

        # Run tests
        test_functions = {
            "repo_public_access": (test_repo_public_access, [project, repositories]),
            "repo_vuln_scanning": (test_repo_vuln_scanning, [project, repositories]),
            "repo_cmek_disabled": (test_repo_cmek_disabled, [project, repositories]),
            "repo_immutable_tags": (test_repo_immutable_tags, [project, repositories]),
            "repo_cleanup_policies": (test_repo_cleanup_policies, [project, repositories]),
            "repo_labels_missing": (test_repo_labels_missing, [project, repositories]),
            "repo_broad_writer_access": (test_repo_broad_writer_access, [project, repositories]),
            "repo_virtual_config": (test_repo_virtual_config, [project, repositories]),
            "repo_remote_public_upstream": (test_repo_remote_public_upstream, [project, repositories]),
            "repo_sa_admin_access": (test_repo_sa_admin_access, [project, repositories]),
            "repo_cross_project_access": (test_repo_cross_project_access, [project, repositories]),
            "repo_images_with_vulnerabilities": (test_repo_images_with_vulnerabilities, [project, repositories]),
            "repo_audit_logging_disabled": (test_repo_audit_logging_disabled, [project, repositories]),
            "repo_vpc_sc_not_configured": (test_repo_vpc_sc_not_configured, [project, repositories]),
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
