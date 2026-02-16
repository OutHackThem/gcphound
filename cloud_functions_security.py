#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

TESTS = {
	"function_public_access": {
		"id": "CF-001",
		"name": "Function Public Access",
		"description": "Check for functions allowing allUsers or allAuthenticatedUsers",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Publicly accessible functions can be invoked by anyone, exposing business logic and potentially sensitive operations"
	},
	"function_https_only": {
		"id": "CF-002",
		"name": "HTTPS Only Trigger",
		"description": "Check if HTTP-triggered functions require HTTPS",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions allowing HTTP can have credentials and data intercepted via man-in-the-middle attacks"
	},
	"function_ingress_all": {
		"id": "CF-003",
		"name": "Ingress All Traffic",
		"description": "Check for functions allowing all ingress traffic",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions allowing all ingress can be called from anywhere, bypassing network security controls"
	},
	"function_default_sa": {
		"id": "CF-004",
		"name": "Default Service Account",
		"description": "Check for functions using default service account",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Default service accounts have excessive permissions that violate least-privilege principles"
	},
	"function_secrets_in_env": {
		"id": "CF-005",
		"name": "Secrets in Environment",
		"description": "Check for potential secrets in environment variables",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Secrets in environment variables can be leaked via logs, error messages, or debugging interfaces"
	},
	"function_vpc_connector": {
		"id": "CF-006",
		"name": "VPC Connector",
		"description": "Check for functions without VPC connector",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions without VPC connector cannot access private resources and use public IPs for egress"
	},
	"function_admin_permissions": {
		"id": "CF-007",
		"name": "Admin Permissions",
		"description": "Check for functions with overly broad admin IAM permissions",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions with admin permissions can be exploited to compromise the entire project if the function is vulnerable"
	},
	"function_runtime_deprecated": {
		"id": "CF-008",
		"name": "Deprecated Runtime",
		"description": "Check for functions using deprecated runtimes",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Deprecated runtimes no longer receive security patches, exposing functions to known vulnerabilities"
	},
	"function_audit_logs": {
		"id": "CF-009",
		"name": "Function Audit Logging",
		"description": "Check if audit logging is enabled for Cloud Functions",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without audit logging, function invocations and modifications cannot be tracked for security investigation"
	},
	"function_cmek_missing": {
		"id": "CF-010",
		"name": "CMEK Encryption Missing",
		"description": "Check for functions not using customer-managed encryption keys",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Function code and data at rest uses Google-managed keys; if compromised, you cannot revoke access. CMEK provides control over encryption key lifecycle"
	},
	"function_vpc_sc_missing": {
		"id": "CF-011",
		"name": "VPC-SC Protection Missing",
		"description": "Check if functions are protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions not in VPC Service Controls perimeter can be exploited for data exfiltration even with VPC connector. Attackers could use function as pivot to reach protected APIs"
	},
	"function_cross_project_invoke": {
		"id": "CF-012",
		"name": "Cross-Project Invocation",
		"description": "Check if function service account can invoke functions in other projects",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Service account can invoke functions in other projects, enabling lateral movement if compromised. Attacker could call sensitive functions in production from dev"
	},
	"function_egress_unrestricted": {
		"id": "CF-013",
		"name": "Egress Settings Unrestricted",
		"description": "Check for functions without egress restrictions through VPC connector",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions with unrestricted egress can exfiltrate data to any external endpoint. Attacker could send stolen data to external C2 server"
	},
	"function_build_sa_overprivileged": {
		"id": "CF-014",
		"name": "Build Service Account Overprivileged",
		"description": "Check if Cloud Build SA used for function deployment has excessive permissions",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Cloud Build SA used for function deployment has excessive permissions. If source repo is compromised, attacker gains all permissions of build SA"
	},
	"function_secret_manager_not_used": {
		"id": "CF-015",
		"name": "Secret Manager Not Used",
		"description": "Check for functions with secrets in env vars instead of Secret Manager references",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Function accesses secrets via env vars instead of Secret Manager. Secrets in env vars are visible in logs, Cloud Console, and function metadata"
	},
	"function_gen1_legacy": {
		"id": "CF-016",
		"name": "Gen1 Function (Legacy)",
		"description": "Check for functions using Gen1 environment instead of Gen2",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Gen1 functions lack security features available in Gen2: concurrency controls, min instances without cold start security, and better network isolation"
	},
	"function_source_public": {
		"id": "CF-017",
		"name": "Source Repository Public",
		"description": "Check if function source is from a publicly accessible repository",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Function source is stored in a public Cloud Source Repository or connected to public GitHub repo. Attacker could view source code for vulnerabilities"
	}
}

DEPRECATED_RUNTIMES = [
	"nodejs8", "nodejs10", "nodejs12", "nodejs14",
	"python37", "python38",
	"go111", "go113",
	"java11",
	"dotnet3",
	"ruby26", "ruby27"
]

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP CLOUD FUNCTIONS SECURITY SCANNER")
	print(f"Scan Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
	print("=" * 70)

# Print all tests that will be executed
def printTests():
	print("\nTESTS TO BE EXECUTED:")
	print("-" * 70)
	for testKey, testInfo in TESTS.items():
		print(f"  [{testInfo['id']}] {testInfo['name']}")
		print(f"         Severity: {testInfo['severity']} | CIS: {testInfo['cis_benchmark']}")
		print(f"         {testInfo['description']}")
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

# CF-001: Check for functions allowing allUsers or allAuthenticatedUsers
def testFunctionPublicAccess(project, functions):
	findings = []
	
	for func in functions:
		funcName = func.get("name", "").split("/")[-1]
		region   = func.get("name", "").split("/")[3]
		
		policyJson = runCmd(
			f"gcloud functions get-iam-policy {funcName} --region={region} "
			f"--project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member in ["allUsers", "allAuthenticatedUsers"]:
						findings.append({
							"resource": funcName,
							"region": region,
							"project": project,
							"member": member,
							"role": role,
							"issue": f"Function allows {member} with role {role}"
						})
	return findings

# CF-002: Check if HTTP-triggered functions require HTTPS
def testFunctionHttpsOnly(project, functions):
	findings = []
	
	for func in functions:
		funcName = func.get("name", "").split("/")[-1]
		trigger  = func.get("httpsTrigger", {})
		
		if trigger:
			securityLevel = trigger.get("securityLevel", "")
			if securityLevel != "SECURE_ALWAYS":
				findings.append({
					"resource": funcName,
					"project": project,
					"security_level": securityLevel or "NOT_SET",
					"issue": "HTTP function does not enforce HTTPS"
				})
	return findings

# CF-003: Check for functions allowing all ingress traffic
def testFunctionIngressAll(project, functions):
	findings = []
	
	for func in functions:
		funcName        = func.get("name", "").split("/")[-1]
		ingressSettings = func.get("ingressSettings", "ALLOW_ALL")
		
		if ingressSettings == "ALLOW_ALL":
			findings.append({
				"resource": funcName,
				"project": project,
				"ingress": ingressSettings,
				"issue": "Function allows all ingress traffic"
			})
	return findings

# CF-004: Check for functions using default service account
def testFunctionDefaultSa(project, functions):
	findings = []
	
	for func in functions:
		funcName       = func.get("name", "").split("/")[-1]
		serviceAccount = func.get("serviceAccountEmail", "")
		
		if "@appspot.gserviceaccount.com" in serviceAccount or \
		   "-compute@developer.gserviceaccount.com" in serviceAccount:
			findings.append({
				"resource": funcName,
				"project": project,
				"service_account": serviceAccount,
				"issue": "Function uses default service account"
			})
	return findings

# CF-005: Check for potential secrets in environment variables
def testFunctionSecretsInEnv(project, functions):
	findings          = []
	sensitiveKeywords = ["password", "secret", "key", "token", "api_key", "apikey",
	                     "credential", "auth", "private", "access_key"]
	
	for func in functions:
		funcName = func.get("name", "").split("/")[-1]
		envVars  = func.get("environmentVariables", {})
		
		for envName, envValue in envVars.items():
			envLower = envName.lower()
			for keyword in sensitiveKeywords:
				if keyword in envLower:
					if not envValue.startswith("projects/") and \
					   not envValue.startswith("${"):
						findings.append({
							"resource": funcName,
							"project": project,
							"env_var": envName,
							"issue": f"Potentially sensitive env var '{envName}' may contain plaintext secret"
						})
					break
	return findings

# CF-006: Check for functions without VPC connector
def testFunctionVpcConnector(project, functions):
	findings = []
	
	for func in functions:
		funcName     = func.get("name", "").split("/")[-1]
		vpcConnector = func.get("vpcConnector", "")
		
		if not vpcConnector:
			findings.append({
				"resource": funcName,
				"project": project,
				"issue": "Function has no VPC connector configured"
			})
	return findings

# CF-007: Check for functions with overly broad admin IAM permissions
def testFunctionAdminPermissions(project, functions):
	findings   = []
	adminRoles = ["roles/owner", "roles/editor", "roles/cloudfunctions.admin"]
	
	for func in functions:
		funcName = func.get("name", "").split("/")[-1]
		region   = func.get("name", "").split("/")[3]
		
		policyJson = runCmd(
			f"gcloud functions get-iam-policy {funcName} --region={region} "
			f"--project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if role in adminRoles:
					members = binding.get("members", [])
					for member in members:
						if not member.startswith("serviceAccount:"):
							findings.append({
								"resource": funcName,
								"region": region,
								"project": project,
								"role": role,
								"member": member,
								"issue": f"Function has admin role {role} granted to {member}"
							})
	return findings

# CF-008: Check for functions using deprecated runtimes
def testFunctionRuntimeDeprecated(project, functions):
	findings = []
	
	for func in functions:
		funcName = func.get("name", "").split("/")[-1]
		runtime  = func.get("runtime", "")
		
		if runtime in DEPRECATED_RUNTIMES:
			findings.append({
				"resource": funcName,
				"project": project,
				"runtime": runtime,
				"issue": f"Function uses deprecated runtime ({runtime})"
			})
	return findings

# CF-009: Check if audit logging is enabled for Cloud Functions
def testFunctionAuditLogs(project):
	findings = []
	
	policyJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	if policyJson:
		policy       = json.loads(policyJson)
		auditConfigs = policy.get("auditConfigs", [])
		
		cfLogging = False
		for config in auditConfigs:
			service = config.get("service", "")
			if service in ["allServices", "cloudfunctions.googleapis.com"]:
				for logConfig in config.get("auditLogConfigs", []):
					if logConfig.get("logType") in ["DATA_READ", "DATA_WRITE"]:
						cfLogging = True
						break
		
		if not cfLogging:
			findings.append({
				"resource": project,
				"issue": "Data access audit logging not enabled for Cloud Functions"
			})
	return findings

# CF-010: Check for functions not using customer-managed encryption keys
def testFunctionCmekMissing(project, functions):
	findings = []
	
	for func in functions:
		funcName = func.get("name", "").split("/")[-1]
		kmsKey   = func.get("kmsKeyName", "")
		
		if not kmsKey:
			findings.append({
				"resource": funcName,
				"project": project,
				"issue": "Function does not use customer-managed encryption key (CMEK)"
			})
	return findings

# CF-011: Check if project is protected by VPC Service Controls
def testFunctionVpcScMissing(project):
	findings = []
	
	perimeterJson = runCmd(
		f"gcloud access-context-manager perimeters list --format=json 2>/dev/null"
	)
	
	projectProtected = False
	if perimeterJson:
		try:
			perimeters = json.loads(perimeterJson)
			for perimeter in perimeters:
				resources = perimeter.get("status", {}).get("resources", [])
				for resource in resources:
					if project in resource:
						projectProtected = True
						break
		except json.JSONDecodeError:
			pass
	
	if not projectProtected:
		findings.append({
			"resource": project,
			"issue": "Project is not protected by VPC Service Controls perimeter"
		})
	return findings

# CF-012: Check if function service accounts can invoke functions in other projects
def testFunctionCrossProjectInvoke(project, functions):
	findings = []
	
	for func in functions:
		funcName       = func.get("name", "").split("/")[-1]
		serviceAccount = func.get("serviceAccountEmail", "")
		
		if serviceAccount:
			rolesJson = runCmd(
				f"gcloud asset search-all-iam-policies "
				f"--query='policy:{serviceAccount}' "
				f"--format=json 2>/dev/null"
			)
			
			if rolesJson:
				try:
					policies = json.loads(rolesJson)
					for policy in policies:
						resource = policy.get("resource", "")
						if "cloudfunctions.googleapis.com" in resource and project not in resource:
							for binding in policy.get("policy", {}).get("bindings", []):
								if "invoker" in binding.get("role", "").lower():
									findings.append({
										"resource": funcName,
										"project": project,
										"service_account": serviceAccount,
										"target_resource": resource,
										"issue": f"Function SA can invoke functions in other projects: {resource}"
									})
				except json.JSONDecodeError:
					pass
	return findings

# CF-013: Check for functions with unrestricted egress
def testFunctionEgressUnrestricted(project, functions):
	findings = []
	
	for func in functions:
		funcName       = func.get("name", "").split("/")[-1]
		vpcConnector   = func.get("vpcConnector", "")
		egressSettings = func.get("vpcConnectorEgressSettings", "")
		
		if vpcConnector:
			if egressSettings != "PRIVATE_RANGES_ONLY":
				findings.append({
					"resource": funcName,
					"project": project,
					"egress_settings": egressSettings or "ALL_TRAFFIC",
					"issue": "Function with VPC connector allows egress to public internet"
				})
		else:
			findings.append({
				"resource": funcName,
				"project": project,
				"issue": "Function without VPC connector has unrestricted public egress"
			})
	return findings

# CF-014: Check if Cloud Build SA has excessive permissions
def testFunctionBuildSaOverprivileged(project):
	findings = []
	
	projectInfo = runCmd(
		f"gcloud projects describe {project} --format='value(projectNumber)' 2>/dev/null"
	)
	
	if projectInfo:
		buildSa = f"{projectInfo}@cloudbuild.gserviceaccount.com"
		
		policyJson = runCmd(
			f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
		)
		
		if policyJson:
			policy         = json.loads(policyJson)
			dangerousRoles = [
				"roles/owner", "roles/editor",
				"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator",
				"roles/cloudfunctions.admin", "roles/run.admin"
			]
			
			for binding in policy.get("bindings", []):
				role    = binding.get("role", "")
				members = binding.get("members", [])
				
				if f"serviceAccount:{buildSa}" in members and role in dangerousRoles:
					findings.append({
						"resource": buildSa,
						"project": project,
						"role": role,
						"issue": f"Cloud Build SA has dangerous role: {role}"
					})
	return findings

# CF-015: Check for functions with secrets in env vars instead of Secret Manager
def testFunctionSecretManagerNotUsed(project, functions):
	findings          = []
	sensitiveKeywords = ["password", "secret", "key", "token", "api_key", "apikey",
	                     "credential", "auth", "private", "access_key"]
	
	for func in functions:
		funcName      = func.get("name", "").split("/")[-1]
		envVars       = func.get("environmentVariables", {})
		secretEnvVars = func.get("secretEnvironmentVariables", [])
		
		for envName, envValue in envVars.items():
			envLower = envName.lower()
			for keyword in sensitiveKeywords:
				if keyword in envLower:
					hasSecretRef = any(
						sev.get("key") == envName
						for sev in secretEnvVars
					)
					isSecretRef = (
						envValue.startswith("projects/") and
						"/secrets/" in envValue
					)
					
					if not hasSecretRef and not isSecretRef:
						findings.append({
							"resource": funcName,
							"project": project,
							"env_var": envName,
							"issue": f"Sensitive env var '{envName}' should use Secret Manager instead of plaintext"
						})
					break
	return findings

# CF-016: Check for functions using Gen1 environment
def testFunctionGen1Legacy(project, functions):
	findings = []
	
	for func in functions:
		funcName    = func.get("name", "").split("/")[-1]
		environment = func.get("environment", "GEN_1")
		
		if environment != "GEN_2":
			findings.append({
				"resource": funcName,
				"project": project,
				"environment": environment or "GEN_1",
				"issue": "Function uses Gen1 environment - lacks Gen2 security features"
			})
	return findings

# CF-017: Check if function source is from a publicly accessible repository
def testFunctionSourcePublic(project, functions):
	findings = []
	
	for func in functions:
		funcName   = func.get("name", "").split("/")[-1]
		sourceRepo = func.get("sourceRepository", {})
		
		if sourceRepo:
			url = sourceRepo.get("url", "")
			if "github.com" in url.lower():
				findings.append({
					"resource": funcName,
					"project": project,
					"source_url": url,
					"issue": "Function source is from GitHub - verify repository is not public"
				})
		
		buildConfig = func.get("buildConfig", {})
		source      = buildConfig.get("source", {})
		repoSource  = source.get("repoSource", {})
		
		if repoSource:
			repoName = repoSource.get("repoName", "")
			if repoName:
				policyJson = runCmd(
					f"gcloud source repos get-iam-policy {repoName} "
					f"--project={project} --format=json 2>/dev/null"
				)
				if policyJson:
					try:
						policy = json.loads(policyJson)
						for binding in policy.get("bindings", []):
							members = binding.get("members", [])
							if "allUsers" in members or "allAuthenticatedUsers" in members:
								findings.append({
									"resource": funcName,
									"project": project,
									"repository": repoName,
									"issue": f"Function source repository '{repoName}' is publicly accessible"
								})
					except json.JSONDecodeError:
						pass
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
		description="GCP Cloud Functions Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python cloud_functions_security.py --project my-project
  python cloud_functions_security.py --project my-project --test function_public_access
  python cloud_functions_security.py --list-tests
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

		functionsJson = runCmd(
			f"gcloud functions list --project={project} --format=json 2>/dev/null"
		)
		functions = json.loads(functionsJson) if functionsJson else []
		print(f"  Found {len(functions)} function(s)")

		if not functions:
			print("  No functions to scan")
			projectLevelTests = {
				"function_audit_logs": testFunctionAuditLogs,
				"function_vpc_sc_missing": testFunctionVpcScMissing,
				"function_build_sa_overprivileged": testFunctionBuildSaOverprivileged,
			}
			for testKey, testFunc in projectLevelTests.items():
				if not args.test or args.test == testKey:
					testInfo = TESTS[testKey]
					print(f"\n  [{testInfo['id']}] Running: {testInfo['name']}...")
					findings = testFunc(project)
					if findings:
						print(f"      FAIL: {len(findings)} finding(s)")
						for f in findings:
							print(f"        - {f.get('resource', 'N/A')}: {f.get('issue', '')}")
					else:
						print(f"      PASS: No issues found")
					if testKey not in allResults["findings"]:
						allResults["findings"][testKey] = []
					allResults["findings"][testKey].extend(findings)
			continue

		testFunctions = {
			"function_public_access": (testFunctionPublicAccess, [project, functions]),
			"function_https_only": (testFunctionHttpsOnly, [project, functions]),
			"function_ingress_all": (testFunctionIngressAll, [project, functions]),
			"function_default_sa": (testFunctionDefaultSa, [project, functions]),
			"function_secrets_in_env": (testFunctionSecretsInEnv, [project, functions]),
			"function_vpc_connector": (testFunctionVpcConnector, [project, functions]),
			"function_admin_permissions": (testFunctionAdminPermissions, [project, functions]),
			"function_runtime_deprecated": (testFunctionRuntimeDeprecated, [project, functions]),
			"function_audit_logs": (testFunctionAuditLogs, [project]),
			"function_cmek_missing": (testFunctionCmekMissing, [project, functions]),
			"function_vpc_sc_missing": (testFunctionVpcScMissing, [project]),
			"function_cross_project_invoke": (testFunctionCrossProjectInvoke, [project, functions]),
			"function_egress_unrestricted": (testFunctionEgressUnrestricted, [project, functions]),
			"function_build_sa_overprivileged": (testFunctionBuildSaOverprivileged, [project]),
			"function_secret_manager_not_used": (testFunctionSecretManagerNotUsed, [project, functions]),
			"function_gen1_legacy": (testFunctionGen1Legacy, [project, functions]),
			"function_source_public": (testFunctionSourcePublic, [project, functions]),
		}

		for testKey, (testFunc, testArgs) in testFunctions.items():
			if args.test and args.test != testKey:
				continue

			testInfo = TESTS[testKey]
			print(f"\n  [{testInfo['id']}] Running: {testInfo['name']}...")

			findings = testFunc(*testArgs)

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
