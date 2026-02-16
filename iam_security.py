#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

TESTS = {
	"sa_admin_privileges": {
		"id": "IAM-001",
		"name": "Service Account Admin Privileges",
		"description": "Check for service accounts with admin/owner roles",
		"severity": "HIGH",
		"cis_benchmark": "1.5",
		"risk_reason": "Service accounts with admin privileges can be exploited to gain full control of all project resources if compromised"
	},
	"sa_user_managed_keys": {
		"id": "IAM-002",
		"name": "User-Managed SA Keys",
		"description": "Check for service accounts with user-managed keys",
		"severity": "HIGH",
		"cis_benchmark": "1.4",
		"risk_reason": "User-managed keys can be leaked in code repos, logs, or stolen from developer machines providing persistent unauthorized access"
	},
	"sa_domain_wide_delegation": {
		"id": "IAM-003",
		"name": "Domain-Wide Delegation Enabled",
		"description": "Check for service accounts with domain-wide delegation to Google Workspace",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Domain-wide delegation allows SA to impersonate ANY user in Google Workspace, enabling access to Gmail, Drive, and all Workspace data"
	},
	"separation_of_duties": {
		"id": "IAM-004",
		"name": "Separation of Duties Violation",
		"description": "Check for users with both SA Admin and SA User roles",
		"severity": "HIGH",
		"cis_benchmark": "1.8",
		"risk_reason": "Users who can both create and impersonate service accounts can create backdoor accounts and bypass audit trails"
	},
	"sa_impersonation_permissions": {
		"id": "IAM-005",
		"name": "SA Token Creator Permissions",
		"description": "Check for excessive service account token creator permissions",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Token creator permissions allow generating access tokens for SAs, enabling privilege escalation to any SA they can impersonate"
	},
	"external_users": {
		"id": "IAM-006",
		"name": "External Users with Access",
		"description": "Check for external (non-organization) users with project access",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "External users are outside organizational security controls (MFA, SSO) and can be used for persistent access after employee departure"
	},
	"default_sa_usage": {
		"id": "IAM-007",
		"name": "Default Service Account Usage",
		"description": "Check for default service accounts with IAM bindings",
		"severity": "HIGH",
		"cis_benchmark": "1.6",
		"risk_reason": "Default compute SA has Editor role by default - any compromised VM/function can escalate to project-wide access"
	},
	"overly_permissive_bindings": {
		"id": "IAM-008",
		"name": "Public IAM Bindings",
		"description": "Check for allUsers or allAuthenticatedUsers in IAM bindings",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "allUsers grants access to anyone on internet, allAuthenticatedUsers to any Google account - complete access control bypass"
	},
	"kms_admin_separation": {
		"id": "IAM-009",
		"name": "KMS Admin Separation Violation",
		"description": "Check for users with both KMS admin and encrypter/decrypter roles",
		"severity": "HIGH",
		"cis_benchmark": "1.11",
		"risk_reason": "KMS admin + encrypter allows creating keys and decrypting all data, bypassing key custody and audit controls"
	},
	"sa_cross_project_access": {
		"id": "IAM-010",
		"name": "Cross-Project SA Access",
		"description": "Check for service accounts from other projects with access",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "External project SAs can access resources, enabling lateral movement if another project is compromised"
	},
	"sa_token_creator_on_self": {
		"id": "IAM-011",
		"name": "SA Token Creator on Self",
		"description": "Check for service accounts that can create tokens for themselves",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "SAs with token creator on themselves can generate infinite access tokens, creating persistent access even if original key is rotated"
	},
	"org_level_admin_bindings": {
		"id": "IAM-012",
		"name": "Organization-Level Admin Bindings",
		"description": "Check for admin roles granted at organization level",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Organization-level admin roles grant access to ALL projects, enabling complete infrastructure takeover from single compromised identity"
	},
	"workload_identity_high_privilege": {
		"id": "IAM-013",
		"name": "Workload Identity High Privilege",
		"description": "Check for Kubernetes workload identity bindings to high-privilege SAs",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "GKE pods with workload identity to admin SAs can escalate from container compromise to full project access"
	}
}

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP IAM SECURITY SCANNER")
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

# Parse key creation date
def parseKeyDate(dateStr):
	try:
		return datetime.fromisoformat(dateStr.replace('Z', '+00:00'))
	except:
		return None

# IAM-001: Check for service accounts with admin/owner roles
def testSaAdminPrivileges(project, iamPolicy, serviceAccounts):
	findings   = []
	adminRoles = [
		"roles/owner",
		"roles/editor",
		"roles/iam.securityAdmin",
		"roles/iam.serviceAccountAdmin",
		"roles/resourcemanager.projectIamAdmin"
	]
	
	for binding in iamPolicy.get("bindings", []):
		role = binding.get("role", "")
		if role in adminRoles:
			for member in binding.get("members", []):
				if member.startswith("serviceAccount:"):
					findings.append({
						"resource": member.replace("serviceAccount:", ""),
						"project": project,
						"role": role,
						"issue": f"Service account has admin role: {role}"
					})
	return findings

# IAM-002: Check for service accounts with user-managed keys
def testSaUserManagedKeys(project, iamPolicy, serviceAccounts):
	findings = []
	for sa in serviceAccounts:
		email = sa.get("email", "")
		
		# Get keys for this service account
		keysJson = runCmd(f"gcloud iam service-accounts keys list --iam-account={email} --project={project} --format=json 2>/dev/null")
		if keysJson:
			keys            = json.loads(keysJson)
			userManagedKeys = [k for k in keys if k.get("keyType") == "USER_MANAGED"]
			
			if userManagedKeys:
				findings.append({
					"resource": email,
					"project": project,
					"key_count": len(userManagedKeys),
					"issue": f"Service account has {len(userManagedKeys)} user-managed key(s) - potential credential leak vector"
				})
	return findings

# IAM-003: Check for service accounts with domain-wide delegation enabled
def testSaDomainWideDelegation(project, iamPolicy, serviceAccounts):
	findings = []
	
	for sa in serviceAccounts:
		email = sa.get("email", "")
		
		# Get service account details to check for domain-wide delegation
		saDetailJson = runCmd(
			f"gcloud iam service-accounts describe {email} --project={project} --format=json 2>/dev/null"
		)
		
		if saDetailJson:
			saDetail = json.loads(saDetailJson)
			# Check oauth2ClientId - presence indicates potential DWD
			oauth2ClientId = saDetail.get("oauth2ClientId", "")
			
			if oauth2ClientId:
				# SA has OAuth client ID, check if it has any keys (indicating active use)
				keysJson = runCmd(
					f"gcloud iam service-accounts keys list --iam-account={email} --project={project} --format=json 2>/dev/null"
				)
				if keysJson:
					keys     = json.loads(keysJson)
					userKeys = [k for k in keys if k.get("keyType") == "USER_MANAGED"]
					if userKeys:
						findings.append({
							"resource": email,
							"project": project,
							"oauth2_client_id": oauth2ClientId,
							"issue": "SA has OAuth2 client ID and user-managed keys - check Workspace admin for domain-wide delegation grants"
						})
	
	return findings

# IAM-004: Check for users with both SA Admin and SA User roles
def testSeparationOfDuties(project, iamPolicy, serviceAccounts):
	findings = []
	
	saAdmins = set()
	saUsers  = set()
	
	for binding in iamPolicy.get("bindings", []):
		role    = binding.get("role", "")
		members = binding.get("members", [])
		
		if role == "roles/iam.serviceAccountAdmin":
			saAdmins.update(members)
		elif role == "roles/iam.serviceAccountUser":
			saUsers.update(members)
	
	# Find members with both roles
	violators = saAdmins.intersection(saUsers)
	for member in violators:
		findings.append({
			"resource": member,
			"project": project,
			"issue": "Member has both serviceAccountAdmin and serviceAccountUser roles"
		})
	return findings

# IAM-005: Check for excessive service account impersonation permissions
def testSaImpersonationPermissions(project, iamPolicy, serviceAccounts):
	findings = []
	
	impersonationRoles = [
		"roles/iam.serviceAccountTokenCreator",
		"roles/iam.serviceAccountUser"
	]
	
	for binding in iamPolicy.get("bindings", []):
		role = binding.get("role", "")
		if role in impersonationRoles:
			for member in binding.get("members", []):
				if member.startswith("user:") or member.startswith("serviceAccount:"):
					findings.append({
						"resource": member,
						"project": project,
						"role": role,
						"issue": f"Member has service account impersonation permission via {role}"
					})
	return findings

# IAM-006: Check for external (non-organization) users with access
def testExternalUsers(project, iamPolicy, serviceAccounts):
	findings = []
	
	# Get organization domain
	orgInfo    = runCmd("gcloud organizations list --format='value(displayName)' 2>/dev/null")
	orgDomains = orgInfo.split("\n") if orgInfo else []
	
	for binding in iamPolicy.get("bindings", []):
		role = binding.get("role", "")
		for member in binding.get("members", []):
			if member.startswith("user:"):
				email  = member.replace("user:", "")
				domain = email.split("@")[-1] if "@" in email else ""
				
				# If we have org domains, check if user is external
				if orgDomains and domain not in orgDomains:
					findings.append({
						"resource": email,
						"project": project,
						"role": role,
						"domain": domain,
						"issue": f"External user ({domain}) has {role} access"
					})
	return findings

# IAM-007: Check for resources using default service accounts
def testDefaultSaUsage(project, iamPolicy, serviceAccounts):
	findings = []
	
	for sa in serviceAccounts:
		email       = sa.get("email", "")
		displayName = sa.get("displayName", "")
		
		# Check for default service accounts
		if "-compute@developer.gserviceaccount.com" in email or \
		   "@appspot.gserviceaccount.com" in email or \
		   displayName == "Compute Engine default service account":
			
			# Check if this SA is used in bindings
			for binding in iamPolicy.get("bindings", []):
				if f"serviceAccount:{email}" in binding.get("members", []):
					findings.append({
						"resource": email,
						"project": project,
						"role": binding.get("role", ""),
						"issue": "Default service account is being used"
					})
					break
	return findings

# IAM-008: Check for allUsers or allAuthenticatedUsers in IAM bindings
def testOverlyPermissiveBindings(project, iamPolicy, serviceAccounts):
	findings = []
	
	for binding in iamPolicy.get("bindings", []):
		role = binding.get("role", "")
		for member in binding.get("members", []):
			if member in ["allUsers", "allAuthenticatedUsers"]:
				findings.append({
					"resource": member,
					"project": project,
					"role": role,
					"issue": f"Public access ({member}) granted for role {role}"
				})
	return findings

# IAM-009: Check for proper KMS admin/encrypter role separation
def testKmsAdminSeparation(project, iamPolicy, serviceAccounts):
	findings = []
	
	kmsAdmins     = set()
	kmsEncrypters = set()
	
	for binding in iamPolicy.get("bindings", []):
		role    = binding.get("role", "")
		members = binding.get("members", [])
		
		if role == "roles/cloudkms.admin":
			kmsAdmins.update(members)
		elif role in ["roles/cloudkms.cryptoKeyEncrypter", "roles/cloudkms.cryptoKeyEncrypterDecrypter", "roles/cloudkms.cryptoKeyDecrypter"]:
			kmsEncrypters.update(members)
	
	violators = kmsAdmins.intersection(kmsEncrypters)
	for member in violators:
		findings.append({
			"resource": member,
			"project": project,
			"issue": "Member has both KMS admin and encrypter/decrypter roles (can create keys and decrypt all data)"
		})
	return findings

# IAM-010: Check for service accounts from other projects with access
def testSaCrossProjectAccess(project, iamPolicy, serviceAccounts):
	findings = []
	
	for binding in iamPolicy.get("bindings", []):
		role = binding.get("role", "")
		for member in binding.get("members", []):
			if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
				saEmail = member.replace("serviceAccount:", "")
				# Extract project from SA email
				saProject = saEmail.split("@")[1].split(".")[0]
				
				# Skip Google-managed SAs
				if saProject in ["cloudservices", "developer", "system"]:
					continue
				
				if saProject != project:
					findings.append({
						"resource": saEmail,
						"project": project,
						"source_project": saProject,
						"role": role,
						"issue": f"External project SA ({saProject}) has {role} access - lateral movement risk"
					})
	return findings

# IAM-011: Check for service accounts that can create tokens for themselves
def testSaTokenCreatorOnSelf(project, iamPolicy, serviceAccounts):
	findings = []
	
	for sa in serviceAccounts:
		email = sa.get("email", "")
		
		# Get SA-level IAM policy
		saPolicyJson = runCmd(
			f"gcloud iam service-accounts get-iam-policy {email} --project={project} --format=json 2>/dev/null"
		)
		
		if saPolicyJson:
			saPolicy = json.loads(saPolicyJson)
			for binding in saPolicy.get("bindings", []):
				role = binding.get("role", "")
				if role == "roles/iam.serviceAccountTokenCreator":
					for member in binding.get("members", []):
						if member == f"serviceAccount:{email}":
							findings.append({
								"resource": email,
								"project": project,
								"issue": "SA can create tokens for itself - persistent access even after key rotation"
							})
	return findings

# IAM-012: Check for admin roles granted at organization level
def testOrgLevelAdminBindings(project, iamPolicy, serviceAccounts):
	findings = []
	
	# Get organization ID
	orgJson = runCmd("gcloud organizations list --format=json 2>/dev/null")
	if not orgJson:
		return findings
	
	orgs = json.loads(orgJson)
	if not orgs:
		return findings
	
	adminRoles = [
		"roles/owner",
		"roles/editor", 
		"roles/resourcemanager.organizationAdmin",
		"roles/iam.organizationRoleAdmin",
		"roles/resourcemanager.folderAdmin"
	]
	
	for org in orgs:
		orgId = org.get("name", "").replace("organizations/", "")
		
		orgPolicyJson = runCmd(
			f"gcloud organizations get-iam-policy {orgId} --format=json 2>/dev/null"
		)
		
		if orgPolicyJson:
			orgPolicy = json.loads(orgPolicyJson)
			for binding in orgPolicy.get("bindings", []):
				role = binding.get("role", "")
				if role in adminRoles:
					for member in binding.get("members", []):
						findings.append({
							"resource": member,
							"project": f"org:{orgId}",
							"role": role,
							"issue": f"Organization-level {role} grants access to ALL projects"
						})
	return findings

# IAM-013: Check for Kubernetes workload identity bindings to high-privilege SAs
def testWorkloadIdentityHighPrivilege(project, iamPolicy, serviceAccounts):
	findings = []
	
	highPrivilegeRoles = [
		"roles/owner", "roles/editor",
		"roles/storage.admin", "roles/bigquery.admin",
		"roles/compute.admin", "roles/container.admin"
	]
	
	# Get SAs with high privilege roles
	highPrivSas = set()
	for binding in iamPolicy.get("bindings", []):
		role = binding.get("role", "")
		if role in highPrivilegeRoles:
			for member in binding.get("members", []):
				if member.startswith("serviceAccount:"):
					highPrivSas.add(member.replace("serviceAccount:", ""))
	
	# Check each high-priv SA for workload identity bindings
	for saEmail in highPrivSas:
		if not saEmail.endswith(".iam.gserviceaccount.com"):
			continue
			
		saPolicyJson = runCmd(
			f"gcloud iam service-accounts get-iam-policy {saEmail} --project={project} --format=json 2>/dev/null"
		)
		
		if saPolicyJson:
			saPolicy = json.loads(saPolicyJson)
			for binding in saPolicy.get("bindings", []):
				role = binding.get("role", "")
				if role == "roles/iam.workloadIdentityUser":
					for member in binding.get("members", []):
						if "serviceAccount:" in member and ".svc.id.goog" in member:
							findings.append({
								"resource": saEmail,
								"project": project,
								"k8s_identity": member,
								"issue": f"High-privilege SA bound to K8s workload identity - pod escape = project admin"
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
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
					  "project", "resource", "issue", "risk_reason"]
		with open(csvFile, 'w', newline='') as f:
			writer = csv.DictWriter(f, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
	else:
		print(f"\n[+] No findings to save")

def main():
	parser = argparse.ArgumentParser(
		description="GCP IAM Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python iam_security.py --project my-project
  python iam_security.py --project my-project --test sa_admin_privileges
  python iam_security.py --list-tests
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

		# Fetch IAM policy
		policyJson = runCmd(f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null")
		iamPolicy  = json.loads(policyJson) if policyJson else {}
		
		# Fetch service accounts
		saJson          = runCmd(f"gcloud iam service-accounts list --project={project} --format=json 2>/dev/null")
		serviceAccounts = json.loads(saJson) if saJson else []
		
		print(f"  Found {len(serviceAccounts)} service account(s)")
		print(f"  Found {len(iamPolicy.get('bindings', []))} IAM binding(s)")

		# Run tests
		testFunctions = {
			"sa_admin_privileges": (testSaAdminPrivileges, [project, iamPolicy, serviceAccounts]),
			"sa_user_managed_keys": (testSaUserManagedKeys, [project, iamPolicy, serviceAccounts]),
			"sa_domain_wide_delegation": (testSaDomainWideDelegation, [project, iamPolicy, serviceAccounts]),
			"separation_of_duties": (testSeparationOfDuties, [project, iamPolicy, serviceAccounts]),
			"sa_impersonation_permissions": (testSaImpersonationPermissions, [project, iamPolicy, serviceAccounts]),
			"external_users": (testExternalUsers, [project, iamPolicy, serviceAccounts]),
			"default_sa_usage": (testDefaultSaUsage, [project, iamPolicy, serviceAccounts]),
			"overly_permissive_bindings": (testOverlyPermissiveBindings, [project, iamPolicy, serviceAccounts]),
			"kms_admin_separation": (testKmsAdminSeparation, [project, iamPolicy, serviceAccounts]),
			"sa_cross_project_access": (testSaCrossProjectAccess, [project, iamPolicy, serviceAccounts]),
			"sa_token_creator_on_self": (testSaTokenCreatorOnSelf, [project, iamPolicy, serviceAccounts]),
			"org_level_admin_bindings": (testOrgLevelAdminBindings, [project, iamPolicy, serviceAccounts]),
			"workload_identity_high_privilege": (testWorkloadIdentityHighPrivilege, [project, iamPolicy, serviceAccounts]),
		}

		for testKey, (testFunc, testArgs) in testFunctions.items():
			if args.test and args.test != testKey:
				continue
				
			testInfo = TESTS[testKey]
			print(f"\n	[{testInfo['id']}] Running: {testInfo['name']}...")
			
			findings = testFunc(*testArgs)
			
			if findings:
				print(f"	  FAIL: {len(findings)} finding(s)")
				for f in findings:
					print(f"		- {f.get('resource', 'N/A')}: {f.get('issue', '')}")
			else:
				print(f"	  PASS: No issues found")
			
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
