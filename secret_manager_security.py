#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime, timezone
from tqdm import tqdm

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

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP SECRET MANAGER SECURITY SCANNER")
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

# SM-001: Check for secrets allowing allUsers or allAuthenticatedUsers
def testSecretPublicAccess(project, secrets):
	findings = []
	
	for secret in secrets:
		secretFullName = secret.get("name", "")
		secretName     = secretFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud secrets get-iam-policy {secretName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member in ["allUsers", "allAuthenticatedUsers"]:
						findings.append({
							"resource": secretName,
							"resource_id": secretFullName,
							"project": project,
							"member": member,
							"role": role,
							"issue": f"Secret publicly accessible via {member} with {role} - credential theft possible"
						})
	return findings

# SM-002: Check for secrets with domain-wide or group-based accessor permissions
def testSecretBroadAccess(project, secrets):
	findings     = []
	accessorRoles = ["roles/secretmanager.secretAccessor", "roles/secretmanager.admin"]
	
	for secret in secrets:
		secretFullName = secret.get("name", "")
		secretName     = secretFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud secrets get-iam-policy {secretName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if role in accessorRoles:
					for member in binding.get("members", []):
						if member.startswith("domain:") or member.startswith("group:"):
							findings.append({
								"resource": secretName,
								"resource_id": secretFullName,
								"project": project,
								"role": role,
								"member": member,
								"issue": f"Secret has broad access via {member} - any member can access credentials"
							})
	return findings

# SM-003: Check for secrets accessible by service accounts from other projects
def testSecretExternalProjectAccess(project, secrets):
	findings      = []
	accessorRoles = [
		"roles/secretmanager.secretAccessor",
		"roles/secretmanager.admin",
		"roles/secretmanager.viewer"
	]
	
	for secret in secrets:
		secretFullName = secret.get("name", "")
		secretName     = secretFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud secrets get-iam-policy {secretName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if role in accessorRoles:
					for member in binding.get("members", []):
						if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
							saEmail   = member.replace("serviceAccount:", "")
							saProject = saEmail.split("@")[1].split(".")[0] if "@" in saEmail else ""
							if saProject and saProject != project:
								findings.append({
									"resource": secretName,
									"resource_id": secretFullName,
									"project": project,
									"member": member,
									"external_project": saProject,
									"role": role,
									"issue": f"Secret accessible by external project {saProject} SA - cross-project credential theft"
								})
	return findings

# SM-004: Check for secrets accessible by compute/app engine default service accounts
def testSecretDefaultSaAccess(project, secrets):
	findings      = []
	accessorRoles = ["roles/secretmanager.secretAccessor", "roles/secretmanager.admin"]
	
	# Default SA patterns
	defaultSaPatterns = [
		f"{project}@appspot.gserviceaccount.com",
		f"{project}@developer.gserviceaccount.com",
		"-compute@developer.gserviceaccount.com",
	]
	
	for secret in secrets:
		secretFullName = secret.get("name", "")
		secretName     = secretFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud secrets get-iam-policy {secretName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if role in accessorRoles:
					for member in binding.get("members", []):
						if member.startswith("serviceAccount:"):
							saEmail   = member.replace("serviceAccount:", "")
							isDefault = any(pattern in saEmail for pattern in defaultSaPatterns)
							if isDefault:
								findings.append({
									"resource": secretName,
									"resource_id": secretFullName,
									"project": project,
									"member": member,
									"role": role,
									"issue": f"Secret accessible by default SA {saEmail} - SSRF/metadata attacks can steal credentials"
								})
	return findings

# SM-005: Check for secrets with project editor/owner having accessor role
def testSecretEditorOwnerAccess(project, secrets):
	findings = []
	
	# Get project IAM policy to find editors/owners
	projectPolicyJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	editorsOwners = set()
	if projectPolicyJson:
		policy = json.loads(projectPolicyJson)
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role in ["roles/owner", "roles/editor"]:
				for member in binding.get("members", []):
					editorsOwners.add(member)
	
	if not editorsOwners:
		return findings
	
	for secret in secrets:
		secretFullName = secret.get("name", "")
		secretName     = secretFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud secrets get-iam-policy {secretName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if "secretAccessor" in role or "secretmanager.admin" in role:
					for member in binding.get("members", []):
						if member in editorsOwners:
							findings.append({
								"resource": secretName,
								"resource_id": secretFullName,
								"project": project,
								"member": member,
								"role": role,
								"issue": f"Editor/Owner {member} has explicit secret access - expanded blast radius"
							})
	return findings

# SM-006: Check for secrets where allUsers or allAuthenticatedUsers can manage versions
def testSecretPublicManagerAccess(project, secrets):
	findings     = []
	managerRoles = [
		"roles/secretmanager.admin",
		"roles/secretmanager.secretVersionManager",
		"roles/secretmanager.secretVersionAdder"
	]
	
	for secret in secrets:
		secretFullName = secret.get("name", "")
		secretName     = secretFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud secrets get-iam-policy {secretName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if role in managerRoles:
					for member in binding.get("members", []):
						if member in ["allUsers", "allAuthenticatedUsers"]:
							findings.append({
								"resource": secretName,
								"resource_id": secretFullName,
								"project": project,
								"member": member,
								"role": role,
								"issue": f"Anyone can manage secret versions via {member} - backdoor injection possible"
							})
	return findings

# SM-007: Check for principals with both secret accessor and version manager roles
def testSecretAccessorAndVersionManager(project, secrets):
	findings = []
	
	for secret in secrets:
		secretFullName = secret.get("name", "")
		secretName     = secretFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud secrets get-iam-policy {secretName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			
			# Track which members have which roles
			memberRoles = {}
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member not in memberRoles:
						memberRoles[member] = []
					memberRoles[member].append(role)
			
			# Check for dangerous combinations
			for member, roles in memberRoles.items():
				hasAccessor = any("Accessor" in r or "admin" in r.lower() for r in roles)
				hasManager  = any("Manager" in r or "Adder" in r or "admin" in r.lower() for r in roles)
				
				if hasAccessor and hasManager and "admin" not in str(roles).lower():
					findings.append({
						"resource": secretName,
						"resource_id": secretFullName,
						"project": project,
						"member": member,
						"roles": ", ".join(roles),
						"issue": f"{member} can read AND write secrets - full credential control"
					})
	return findings

# SM-008: Check for secrets where latest alias can be accessed by broad principals
def testSecretLatestAliasEnabled(project, secrets):
	findings = []
	
	for secret in secrets:
		secretFullName = secret.get("name", "")
		secretName     = secretFullName.split("/")[-1]
		
		# Check version aliases
		versionsJson = runCmd(
			f"gcloud secrets versions list {secretName} --project={project} --format=json 2>/dev/null"
		)
		
		if versionsJson:
			versions  = json.loads(versionsJson)
			hasLatest = any(
				v.get("state") == "ENABLED" 
				for v in versions
			)
			
			if hasLatest:
				# Check if broad access exists
				policyJson = runCmd(
					f"gcloud secrets get-iam-policy {secretName} --project={project} --format=json 2>/dev/null"
				)
				if policyJson:
					policy = json.loads(policyJson)
					for binding in policy.get("bindings", []):
						role = binding.get("role", "")
						if "Accessor" in role or "admin" in role.lower():
							for member in binding.get("members", []):
								if member.startswith("domain:") or member.startswith("group:"):
									findings.append({
										"resource": secretName,
										"resource_id": secretFullName,
										"project": project,
										"member": member,
										"role": role,
										"issue": f"Latest secret version accessible by {member} - active credential exposure"
									})
									break
	return findings

# SM-009: Check for sensitive secrets with accessor bindings lacking IAM conditions
def testSecretNoIamConditions(project, secrets):
	findings = []
	
	# Patterns suggesting sensitive secrets
	sensitivePatterns = ["prod", "api", "key", "password", "token", "credential", "auth", "db"]
	
	for secret in secrets:
		secretFullName = secret.get("name", "")
		secretName     = secretFullName.split("/")[-1]
		
		# Check if secret name suggests sensitivity
		isSensitive = any(p in secretName.lower() for p in sensitivePatterns)
		if not isSensitive:
			continue
		
		policyJson = runCmd(
			f"gcloud secrets get-iam-policy {secretName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role      = binding.get("role", "")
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
								"resource": secretName,
								"resource_id": secretFullName,
								"project": project,
								"member": member,
								"role": role,
								"issue": f"Sensitive secret '{secretName}' has unconditional access for {member}"
							})
	return findings

# SM-010: Check for service accounts with user-managed keys that can access secrets
def testSecretServiceAccountKeyAccess(project, secrets):
	findings = []
	
	# Get list of SAs with user-managed keys
	sasWithKeys = set()
	saListJson  = runCmd(
		f"gcloud iam service-accounts list --project={project} --format=json 2>/dev/null"
	)
	
	if saListJson:
		saList = json.loads(saListJson)
		for sa in saList:
			saEmail = sa.get("email", "")
			# Check if SA has user-managed keys
			keysJson = runCmd(
				f"gcloud iam service-accounts keys list --iam-account={saEmail} "
				f"--managed-by=user --format=json 2>/dev/null"
			)
			if keysJson:
				keys = json.loads(keysJson)
				if keys:
					sasWithKeys.add(saEmail)
	
	if not sasWithKeys:
		return findings
	
	# Check which secrets these SAs can access
	for secret in secrets:
		secretFullName = secret.get("name", "")
		secretName     = secretFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud secrets get-iam-policy {secretName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if "Accessor" in role or "admin" in role.lower():
					for member in binding.get("members", []):
						if member.startswith("serviceAccount:"):
							saEmail = member.replace("serviceAccount:", "")
							if saEmail in sasWithKeys:
								findings.append({
									"resource": secretName,
									"resource_id": secretFullName,
									"project": project,
									"member": member,
									"role": role,
									"issue": f"SA with user-managed keys can access secret - leaked key = credential theft"
								})
	return findings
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
				"resource_id": finding.get("resource_id", ""),
				"member": finding.get("member", ""),
				"role": finding.get("role", ""),
				"external_project": finding.get("external_project", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
					  "project", "resource", "resource_id", "member", "role", 
					  "external_project", "issue", "risk_reason"]
		with open(csvFile, 'w', newline='') as f:
			writer = csv.DictWriter(f, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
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

	for project in tqdm(projects, desc="Scanning projects", unit="project"):
		print(f"\n{'='*70}")
		print(f"PROJECT: {project}")
		print(f"{'='*70}")

		# Fetch secrets
		secretsJson = runCmd(f"gcloud secrets list --project={project} --format=json 2>/dev/null")
		secrets     = json.loads(secretsJson) if secretsJson else []
		print(f"  Found {len(secrets)} secret(s)")

		if not secrets:
			print("  No secrets to scan")
			continue

		# Run tests - exploitable security checks only
		testFunctions = {
			"secret_public_access": (testSecretPublicAccess, [project, secrets]),
			"secret_broad_access": (testSecretBroadAccess, [project, secrets]),
			"secret_external_project_access": (testSecretExternalProjectAccess, [project, secrets]),
			"secret_default_sa_access": (testSecretDefaultSaAccess, [project, secrets]),
			"secret_editor_owner_access": (testSecretEditorOwnerAccess, [project, secrets]),
			"secret_public_manager_access": (testSecretPublicManagerAccess, [project, secrets]),
			"secret_accessor_and_version_manager": (testSecretAccessorAndVersionManager, [project, secrets]),
			"secret_latest_alias_enabled": (testSecretLatestAliasEnabled, [project, secrets]),
			"secret_no_iam_conditions": (testSecretNoIamConditions, [project, secrets]),
			"secret_service_account_key_access": (testSecretServiceAccountKeyAccess, [project, secrets]),
		}

		testsToRun = testFunctions.items() if not args.test else [(k, v) for k, v in testFunctions.items() if k == args.test]
		
		for testKey, (testFunc, testArgs) in tqdm(testsToRun, desc=f"  Running tests", unit="test", leave=False):
			testInfo = TESTS[testKey]
			
			findings = testFunc(*testArgs)
			
			if findings:
				tqdm.write(f"  [{testInfo['id']}] {testInfo['name']}: FAIL - {len(findings)} finding(s)")
				for f in findings:
					tqdm.write(f"    - {f.get('resource', 'N/A')}: {f.get('issue', '')}")
			else:
				tqdm.write(f"  [{testInfo['id']}] {testInfo['name']}: PASS")
			
			if testKey not in allResults["findings"]:
				allResults["findings"][testKey] = []
			allResults["findings"][testKey].extend(findings)

	# Final Summary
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
