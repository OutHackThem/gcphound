#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime
# Optional progress bar - falls back to no-op if tqdm not installed
try:
	from tqdm import tqdm
except ImportError:
	def tqdm(iterable, **kwargs):
		return iterable
	tqdm.write = print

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

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP ARTIFACT REGISTRY SECURITY SCANNER")
	print(f"Scan Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
	print("=" * 70)

# Print all tests that will be executed
def printTests():
	print("\nTESTS TO BE EXECUTED:")
	print("-" * 70)
	for testKey, testInfo in TESTS.items():
		print(f"  [{testInfo['id']}] {testInfo['name']}")
		print(f"		 Severity: {testInfo['severity']} | CIS: {testInfo['cis_benchmark']}")
		print(f"		 {testInfo['description']}")
		print()
	print("-" * 70)

# Get list of projects to scan
def getProjects(specificProject=None):
	if specificProject:
		return [specificProject]
	projectsOutput = runCmd("gcloud projects list --format='value(projectId)'")
	if not projectsOutput:
		return []
	return projectsOutput.strip().split("\n")

# AR-001: Check for repositories allowing allUsers or allAuthenticatedUsers
def testRepoPublicAccess(project, repositories):
	findings = []
	
	for repo in repositories:
		repoName = repo.get("name", "").split("/")[-1]
		location = repo.get("name", "").split("/")[3]
		
		policyJson = runCmd(
			f"gcloud artifacts repositories get-iam-policy {repoName} "
			f"--location={location} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member in ["allUsers", "allAuthenticatedUsers"]:
						findings.append({
							"resource": repoName,
							"location": location,
							"project": project,
							"member": member,
							"role": role,
							"issue": f"Repository allows {member} with role {role}"
						})
	return findings

# AR-002: Check if Container Scanning is enabled for Docker repositories
def testRepoVulnScanning(project, repositories):
	findings = []
	
	for repo in repositories:
		repoName   = repo.get("name", "").split("/")[-1]
		repoFormat = repo.get("format", "")
		
		if repoFormat == "DOCKER":
			servicesJson = runCmd(
				f"gcloud services list --project={project} --format=json 2>/dev/null"
			)
			services = json.loads(servicesJson) if servicesJson else []
			
			scanningEnabled = any(
				"containerscanning.googleapis.com" in s.get("config", {}).get("name", "")
				for s in services
			)
			
			if not scanningEnabled:
				findings.append({
					"resource": repoName,
					"project": project,
					"format": repoFormat,
					"issue": "Container Scanning API not enabled for Docker repository"
				})
	return findings

# AR-003: Check for repositories without CMEK encryption
def testRepoCmekDisabled(project, repositories):
	findings = []
	
	for repo in repositories:
		repoName = repo.get("name", "").split("/")[-1]
		kmsKey   = repo.get("kmsKeyName", "")
		
		if not kmsKey:
			findings.append({
				"resource": repoName,
				"project": project,
				"issue": "Repository does not use CMEK encryption"
			})
	return findings

# AR-004: Check if repositories enforce immutable tags
def testRepoImmutableTags(project, repositories):
	findings = []
	
	for repo in repositories:
		repoName   = repo.get("name", "").split("/")[-1]
		repoFormat = repo.get("format", "")
		
		if repoFormat == "DOCKER":
			findings.append({
				"resource": repoName,
				"project": project,
				"format": repoFormat,
				"issue": "Docker repository - verify immutable tag policies are in place"
			})
	return findings

# AR-005: Check for repositories without cleanup policies
def testRepoCleanupPolicies(project, repositories):
	findings = []
	
	for repo in repositories:
		repoName        = repo.get("name", "").split("/")[-1]
		location        = repo.get("name", "").split("/")[3]
		cleanupPolicies = repo.get("cleanupPolicies", {})
		
		if not cleanupPolicies:
			findings.append({
				"resource": repoName,
				"location": location,
				"project": project,
				"issue": "Repository has no cleanup policies configured"
			})
	return findings

# AR-006: Check for repositories without labels for governance
def testRepoLabelsMissing(project, repositories):
	findings = []
	
	for repo in repositories:
		repoName = repo.get("name", "").split("/")[-1]
		labels   = repo.get("labels", {})
		
		if not labels:
			findings.append({
				"resource": repoName,
				"project": project,
				"issue": "Repository has no labels configured"
			})
	return findings

# AR-007: Check for repositories with overly broad writer permissions
def testRepoBroadWriterAccess(project, repositories):
	findings 	= []
	writerRoles = [
		"roles/artifactregistry.writer",
		"roles/artifactregistry.admin",
		"roles/artifactregistry.repoAdmin"
	]
	
	for repo in repositories:
		repoName = repo.get("name", "").split("/")[-1]
		location = repo.get("name", "").split("/")[3]
		
		policyJson = runCmd(
			f"gcloud artifacts repositories get-iam-policy {repoName} "
			f"--location={location} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role    = binding.get("role", "")
				members = binding.get("members", [])
				
				if role in writerRoles:
					for member in members:
						if member.startswith("domain:"):
							findings.append({
								"resource": repoName,
								"location": location,
								"project": project,
								"role": role,
								"member": member,
								"issue": f"Repository has domain-wide {role} access"
							})
	return findings

# AR-008: Check virtual repository upstream configurations
def testRepoVirtualConfig(project, repositories):
	findings = []
	
	for repo in repositories:
		repoName = repo.get("name", "").split("/")[-1]
		mode     = repo.get("mode", "")
		
		if mode == "VIRTUAL_REPOSITORY":
			virtualConfig    = repo.get("virtualRepositoryConfig", {})
			upstreamPolicies = virtualConfig.get("upstreamPolicies", [])
			
			if not upstreamPolicies:
				findings.append({
					"resource": repoName,
					"project": project,
					"mode": mode,
					"issue": "Virtual repository has no upstream policies configured"
				})
			else:
				for policy in upstreamPolicies:
					upstream = policy.get("repository", "")
					if "external" in upstream.lower():
						findings.append({
							"resource": repoName,
							"project": project,
							"upstream": upstream,
							"issue": "Virtual repository has external upstream configured"
						})
	return findings

# AR-009: Check for remote repositories pulling from public registries
def testRepoRemotePublicUpstream(project, repositories):
	findings 		 = []
	publicRegistries = [
		"docker.io", "dockerhub", "registry.hub.docker.com",
		"gcr.io", "ghcr.io", "quay.io", "mcr.microsoft.com",
		"public.ecr.aws", "registry.k8s.io"
	]
	
	for repo in repositories:
		repoName = repo.get("name", "").split("/")[-1]
		mode     = repo.get("mode", "")
		
		if mode == "REMOTE_REPOSITORY":
			remoteConfig = repo.get("remoteRepositoryConfig", {})
			
			dockerRepo = remoteConfig.get("dockerRepository", {})
			if dockerRepo:
				publicRepo = dockerRepo.get("publicRepository", "")
				if publicRepo:
					findings.append({
						"resource": repoName,
						"project": project,
						"upstream": publicRepo,
						"issue": f"Remote repository proxies public registry: {publicRepo}"
					})
			
			upstreamUri = remoteConfig.get("upstreamUri", "")
			if upstreamUri:
				for registry in publicRegistries:
					if registry in upstreamUri.lower():
						findings.append({
							"resource": repoName,
							"project": project,
							"upstream": upstreamUri,
							"issue": f"Remote repository proxies public registry: {upstreamUri}"
						})
						break
	return findings

# AR-010: Check for service accounts with admin/writer access to repositories
def testRepoSaAdminAccess(project, repositories):
	findings 		= []
	sensitiveRoles 	= [
		"roles/artifactregistry.admin",
		"roles/artifactregistry.repoAdmin",
		"roles/artifactregistry.writer"
	]
	
	for repo in repositories:
		repoName = repo.get("name", "").split("/")[-1]
		location = repo.get("name", "").split("/")[3]
		
		policyJson = runCmd(
			f"gcloud artifacts repositories get-iam-policy {repoName} "
			f"--location={location} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if role in sensitiveRoles:
					for member in binding.get("members", []):
						if member.startswith("serviceAccount:"):
							saEmail = member.replace("serviceAccount:", "")
							if ("-compute@developer.gserviceaccount.com" in saEmail or
								"@appspot.gserviceaccount.com" in saEmail or
								"@cloudservices.gserviceaccount.com" in saEmail):
								findings.append({
									"resource": repoName,
									"location": location,
									"project": project,
									"service_account": saEmail,
									"role": role,
									"issue": f"Default/broad service account has {role} access"
								})
	return findings

# AR-011: Check for repositories accessible by external projects
def testRepoCrossProjectAccess(project, repositories):
	findings = []
	
	for repo in repositories:
		repoName = repo.get("name", "").split("/")[-1]
		location = repo.get("name", "").split("/")[3]
		
		policyJson = runCmd(
			f"gcloud artifacts repositories get-iam-policy {repoName} "
			f"--location={location} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member.startswith("serviceAccount:"):
						saEmail = member.replace("serviceAccount:", "")
						if "@" in saEmail:
							saProject = saEmail.split("@")[1].split(".")[0]
							if saProject != project and saProject not in ["cloudservices", "developer"]:
								findings.append({
									"resource": repoName,
									"location": location,
									"project": project,
									"external_project": saProject,
									"member": member,
									"role": role,
									"issue": f"Repository accessible by external project: {saProject}"
								})
					elif member.startswith("project"):
						findings.append({
							"resource": repoName,
							"location": location,
							"project": project,
							"member": member,
							"role": role,
							"issue": f"Repository has cross-project binding: {member}"
						})
	return findings

# AR-012: Check for container images with critical or high severity CVEs
def testRepoImagesWithVulnerabilities(project, repositories):
	findings = []
	
	for repo in repositories:
		repoName   = repo.get("name", "").split("/")[-1]
		location   = repo.get("name", "").split("/")[3]
		repoFormat = repo.get("format", "")
		
		if repoFormat != "DOCKER":
			continue
		
		imagesJson = runCmd(
			f"gcloud artifacts docker images list {location}-docker.pkg.dev/{project}/{repoName} "
			f"--format=json --include-tags 2>/dev/null"
		)
		if not imagesJson:
			continue
			
		images = json.loads(imagesJson)
		
		for image in images[:10]:
			imageUri = image.get("package", "")
			if not imageUri:
				continue
			
			vulnJson = runCmd(
				f"gcloud artifacts vulnerabilities list --occurrence-filter='resource_uri=\"{imageUri}\"' "
				f"--format=json 2>/dev/null"
			)
			if vulnJson:
				vulns         = json.loads(vulnJson)
				criticalCount = 0
				highCount     = 0
				
				for vuln in vulns:
					severity = vuln.get("vulnerability", {}).get("effectiveSeverity", "")
					if severity == "CRITICAL":
						criticalCount += 1
					elif severity == "HIGH":
						highCount += 1
				
				if criticalCount > 0 or highCount > 0:
					findings.append({
						"resource": repoName,
						"location": location,
						"project": project,
						"image": imageUri.split("/")[-1] if "/" in imageUri else imageUri,
						"critical_cves": criticalCount,
						"high_cves": highCount,
						"issue": f"Image has {criticalCount} CRITICAL and {highCount} HIGH vulnerabilities"
					})
	return findings

# AR-013: Check if Data Access audit logs are enabled for Artifact Registry
def testRepoAuditLoggingDisabled(project, repositories):
	findings = []
	
	policyJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	if not policyJson:
		return findings
	
	policy       = json.loads(policyJson)
	auditConfigs = policy.get("auditConfigs", [])
	
	arAuditEnabled = False
	for config in auditConfigs:
		service = config.get("service", "")
		if service in ["artifactregistry.googleapis.com", "allServices"]:
			logTypes = [lc.get("logType", "") for lc in config.get("auditLogConfigs", [])]
			if "DATA_READ" in logTypes or "DATA_WRITE" in logTypes:
				arAuditEnabled = True
				break
	
	if not arAuditEnabled:
		findings.append({
			"resource": "Project-level setting",
			"project": project,
			"issue": "Data Access audit logs not enabled for Artifact Registry"
		})
	
	return findings

# AR-014: Check if Artifact Registry is protected by VPC Service Controls
def testRepoVpcScNotConfigured(project, repositories):
	findings = []
	
	policiesJson = runCmd(
		f"gcloud access-context-manager policies list --format=json 2>/dev/null"
	)
	
	if not policiesJson:
		if repositories:
			findings.append({
				"resource": "Project-level setting",
				"project": project,
				"issue": "No VPC Service Controls policy found - Artifact Registry not protected"
			})
		return findings
	
	policies = json.loads(policiesJson)
	if not policies:
		if repositories:
			findings.append({
				"resource": "Project-level setting",
				"project": project,
				"issue": "No VPC Service Controls policy found - Artifact Registry not protected"
			})
		return findings
	
	for policy in policies:
		policyName = policy.get("name", "").split("/")[-1]
		
		perimetersJson = runCmd(
			f"gcloud access-context-manager perimeters list "
			f"--policy={policyName} --format=json 2>/dev/null"
		)
		
		if perimetersJson:
			perimeters          = json.loads(perimetersJson)
			projectInPerimeter  = False
			arProtected         = False
			
			for perimeter in perimeters:
				resources          = perimeter.get("status", {}).get("resources", [])
				restrictedServices = perimeter.get("status", {}).get("restrictedServices", [])
				
				if f"projects/{project}" in resources or project in str(resources):
					projectInPerimeter = True
					if "artifactregistry.googleapis.com" in restrictedServices:
						arProtected = True
						break
			
			if not projectInPerimeter:
				findings.append({
					"resource": "Project-level setting",
					"project": project,
					"issue": "Project not in any VPC Service Controls perimeter"
				})
			elif not arProtected:
				findings.append({
					"resource": "Project-level setting",
					"project": project,
					"issue": "Artifact Registry not in VPC-SC restricted services list"
				})
	
	return findings

# Save all findings to a CSV file
def saveFindingsToCsv(allResults, csvFile):
	csvRows = []
	for testKey, findings in allResults["findings"].items():
		testInfo = TESTS.get(testKey, {})
		for finding in findings:
			csvRows.append({
				"scan_time": allResults["scan_time"],
				"test_id": testInfo.get("id", ""),
				"test_name": testInfo.get("name", ""),
				"severity": testInfo.get("severity", ""),
				"cis_benchmark": testInfo.get("cis_benchmark", ""),
				"project": finding.get("project", ""),
				"resource": finding.get("resource", ""),
				"region": finding.get("region", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
					  "project", "resource", "region", "issue", "risk_reason"]
		with open(csvFile, 'w', newline='') as f:
			writer = csv.DictWriter(f, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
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
		printTests()
		return

	printBanner()
	printTests()
	
	projects = getProjects(args.project)
	if not projects:
		print("ERROR: No projects found.")
		return

	print(f"\nScanning {len(projects)} project(s)...\n")

	allResults = {
		"scan_time": datetime.now().isoformat(),
		"projects_scanned": len(projects),
		"findings": {}
	}

	for project in projects:
		print(f"\n{'='*70}")
		print(f"PROJECT: {project}")
		print(f"{'='*70}")

		reposJson    = runCmd(
			f"gcloud artifacts repositories list --project={project} --format=json 2>/dev/null"
		)
		repositories = json.loads(reposJson) if reposJson else []
		print(f"  Found {len(repositories)} repository(ies)")

		if not repositories:
			print("  No repositories to scan")
			continue

		testFunctions = {
			"repo_public_access": (testRepoPublicAccess, [project, repositories]),
			"repo_vuln_scanning": (testRepoVulnScanning, [project, repositories]),
			"repo_cmek_disabled": (testRepoCmekDisabled, [project, repositories]),
			"repo_immutable_tags": (testRepoImmutableTags, [project, repositories]),
			"repo_cleanup_policies": (testRepoCleanupPolicies, [project, repositories]),
			"repo_labels_missing": (testRepoLabelsMissing, [project, repositories]),
			"repo_broad_writer_access": (testRepoBroadWriterAccess, [project, repositories]),
			"repo_virtual_config": (testRepoVirtualConfig, [project, repositories]),
			"repo_remote_public_upstream": (testRepoRemotePublicUpstream, [project, repositories]),
			"repo_sa_admin_access": (testRepoSaAdminAccess, [project, repositories]),
			"repo_cross_project_access": (testRepoCrossProjectAccess, [project, repositories]),
			"repo_images_with_vulnerabilities": (testRepoImagesWithVulnerabilities, [project, repositories]),
			"repo_audit_logging_disabled": (testRepoAuditLoggingDisabled, [project, repositories]),
			"repo_vpc_sc_not_configured": (testRepoVpcScNotConfigured, [project, repositories]),
		}

		testsToRun = [(k, v) for k, v in testFunctions.items() if not args.test or k == args.test]
		
		for testKey, (testFunc, testArgs) in testsToRun:
			testInfo = TESTS[testKey]
			print(f"\n  [{testInfo['id']}] Running: {testInfo['name']}...")
			
			# Progress bar over repositories
			findings = []
			for repo in tqdm(testArgs[1], desc="    Scanning repos", unit="repo", leave=False):
				result = testFunc(testArgs[0], [repo])
				findings.extend(result)
			
			if findings:
				print(f"      FAIL: {len(findings)} finding(s)")
				for f in findings:
					print(f"        - {f.get('resource', 'N/A')}: {f.get('issue', '')}")
			else:
				print(f"      PASS: No issues found")
			
			if testKey not in allResults["findings"]:
				allResults["findings"][testKey] = []
			allResults["findings"][testKey].extend(findings)

	print("\n" + "=" * 70)
	print("SCAN SUMMARY")
	print("=" * 70)
	
	totalFindings = sum(len(f) for f in allResults["findings"].values())
	print(f"\nTotal Findings: {totalFindings}")
	print(f"Projects Scanned: {allResults['projects_scanned']}")
	print()
	
	for testKey, findings in allResults["findings"].items():
		if findings:
			testInfo = TESTS[testKey]
			print(f"  [{testInfo['id']}] {testInfo['name']}: {len(findings)} finding(s) [{testInfo['severity']}]")

	if args.output == "json":
		print("\n" + json.dumps(allResults, indent=2))

	if args.csv:
		saveFindingsToCsv(allResults, args.csv)

if __name__ == "__main__":
	main()
