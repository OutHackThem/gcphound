#!/usr/bin/env python3

import json
import csv
import argparse
import subprocess
from datetime import datetime

TESTS = {
	"service_public_access": {
		"id": "RUN-001",
		"name": "Service Public Access",
		"description": "Check for services allowing unauthenticated access",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Unauthenticated access allows anyone on the internet to invoke the service, potentially exposing sensitive functionality or data"
	},
	"service_ingress_all": {
		"id": "RUN-002",
		"name": "Ingress All Traffic",
		"description": "Check for services allowing all ingress traffic",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Allowing all ingress exposes the service to public internet traffic instead of restricting to internal or load balancer only"
	},
	"service_vpc_connector_missing": {
		"id": "RUN-003",
		"name": "VPC Connector Missing",
		"description": "Check for services without VPC connector for egress",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC connector, service cannot access private resources and egress uses public internet with no network controls"
	},
	"service_default_sa": {
		"id": "RUN-004",
		"name": "Default Service Account",
		"description": "Check for services using default compute service account",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Default service accounts have overly broad permissions, violating least privilege and enabling potential privilege escalation"
	},
	"service_cmek_disabled": {
		"id": "RUN-005",
		"name": "CMEK Encryption",
		"description": "Check for services without CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without CMEK, encryption keys are managed by Google, limiting control over key lifecycle and revocation capability"
	},
	"service_binary_auth_disabled": {
		"id": "RUN-006",
		"name": "Binary Authorization",
		"description": "Check for services without Binary Authorization",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without Binary Authorization, unverified or malicious container images could be deployed to production"
	},
	"service_secrets_in_env": {
		"id": "RUN-007",
		"name": "Secrets in Environment",
		"description": "Check for potential secrets in environment variables",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Plaintext secrets in environment variables can be exposed in logs, error messages, or through container inspection"
	},
	"service_audit_logs_disabled": {
		"id": "RUN-008",
		"name": "Audit Logging Disabled",
		"description": "Check if Data Access audit logs are enabled for Cloud Run",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without audit logs, service invocations and configuration changes cannot be tracked for security investigation"
	},
	"service_vpc_sc_missing": {
		"id": "RUN-009",
		"name": "VPC-SC Protection Missing",
		"description": "Check if Cloud Run is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Services not in VPC-SC perimeter can be exploited to exfiltrate data to external projects or unauthorized destinations"
	},
	"service_egress_unrestricted": {
		"id": "RUN-010",
		"name": "Egress Settings Unrestricted",
		"description": "Check for services with VPC connector but unrestricted egress",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Services with ALL_TRAFFIC egress setting can exfiltrate data to any external endpoint even with VPC connector"
	},
	"service_admin_permissions": {
		"id": "RUN-011",
		"name": "Admin Permissions Granted",
		"description": "Check for services with admin IAM permissions granted",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Users or SAs with run.admin can deploy malicious containers or modify service configuration for privilege escalation"
	},
	"service_image_vulnerabilities": {
		"id": "RUN-012",
		"name": "Container Image Vulnerabilities",
		"description": "Check for services using container images with known CVEs",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Container images with known vulnerabilities can be exploited for RCE, container escape, or data theft"
	},
	"service_secret_manager_not_used": {
		"id": "RUN-013",
		"name": "Secret Manager Not Used",
		"description": "Check for services with sensitive env vars not using Secret Manager",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Secrets in env vars instead of Secret Manager are visible in Cloud Console, logs, and revision metadata"
	},
	"service_cloudsql_insecure": {
		"id": "RUN-014",
		"name": "Cloud SQL Connection Insecure",
		"description": "Check for Cloud SQL connections without IAM authentication",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Cloud SQL connections using password auth instead of IAM auth risk credential exposure in env vars or code"
	},
	"service_cross_project_invoker": {
		"id": "RUN-015",
		"name": "Cross-Project Invoker Access",
		"description": "Check if service accounts from other projects can invoke this service",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Cross-project invoker access enables lateral movement if external project is compromised"
	}
}

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP CLOUD RUN SECURITY SCANNER")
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

# RUN-001: Check for services allowing unauthenticated access
def testServicePublicAccess(project, services):
	findings = []
	
	for service in services:
		name   = service.get("metadata", {}).get("name", "")
		region = service.get("metadata", {}).get("labels", {}).get("cloud.googleapis.com/location", "")
		
		policyJson = runCmd(
			f"gcloud run services get-iam-policy {name} --region={region} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member == "allUsers":
						findings.append({
							"resource": name,
							"region": region,
							"project": project,
							"role": role,
							"issue": "Service allows unauthenticated access (allUsers)"
						})
	return findings

# RUN-002: Check for services allowing all ingress traffic
def testServiceIngressAll(project, services):
	findings = []
	
	for service in services:
		name        = service.get("metadata", {}).get("name", "")
		annotations = service.get("metadata", {}).get("annotations", {})
		
		ingress = annotations.get("run.googleapis.com/ingress", "all")
		if ingress == "all":
			findings.append({
				"resource": name,
				"project": project,
				"ingress": ingress,
				"issue": "Service allows all ingress traffic (not internal-only)"
			})
	return findings

# RUN-003: Check for services without VPC connector for egress
def testServiceVpcConnectorMissing(project, services):
	findings = []
	
	for service in services:
		name        = service.get("metadata", {}).get("name", "")
		annotations = service.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
		
		vpcConnector = annotations.get("run.googleapis.com/vpc-access-connector", "")
		if not vpcConnector:
			findings.append({
				"resource": name,
				"project": project,
				"issue": "Service has no VPC connector configured"
			})
	return findings

# RUN-004: Check for services using default compute service account
def testServiceDefaultSa(project, services):
	findings = []
	
	for service in services:
		name = service.get("metadata", {}).get("name", "")
		spec = service.get("spec", {}).get("template", {}).get("spec", {})
		
		serviceAccount = spec.get("serviceAccountName", "")
		if "-compute@developer.gserviceaccount.com" in serviceAccount or not serviceAccount:
			findings.append({
				"resource": name,
				"project": project,
				"service_account": serviceAccount or "default",
				"issue": "Service uses default compute service account"
			})
	return findings

# RUN-005: Check for services without CMEK encryption
def testServiceCmekDisabled(project, services):
	findings = []
	
	for service in services:
		name        = service.get("metadata", {}).get("name", "")
		annotations = service.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
		
		cmekKey = annotations.get("run.googleapis.com/encryption-key", "")
		if not cmekKey:
			findings.append({
				"resource": name,
				"project": project,
				"issue": "Service does not use CMEK encryption"
			})
	return findings

# RUN-006: Check for services without Binary Authorization
def testServiceBinaryAuthDisabled(project, services):
	findings = []
	
	for service in services:
		name        = service.get("metadata", {}).get("name", "")
		annotations = service.get("metadata", {}).get("annotations", {})
		
		binaryAuth = annotations.get("run.googleapis.com/binary-authorization", "")
		if binaryAuth != "default":
			findings.append({
				"resource": name,
				"project": project,
				"issue": "Service does not have Binary Authorization enabled"
			})
	return findings

# RUN-007: Check for potential secrets in environment variables
def testServiceSecretsInEnv(project, services):
	findings          = []
	sensitiveKeywords = ["password", "secret", "key", "token", "api_key", "apikey", "credential", "auth"]
	
	for service in services:
		name       = service.get("metadata", {}).get("name", "")
		containers = service.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
		
		for container in containers:
			envVars = container.get("env", [])
			for env in envVars:
				envName = env.get("name", "").lower()
				
				if env.get("value") and not env.get("valueFrom"):
					for keyword in sensitiveKeywords:
						if keyword in envName:
							findings.append({
								"resource": name,
								"project": project,
								"env_var": env.get("name"),
								"issue": f"Potentially sensitive env var '{env.get('name')}' contains plaintext value"
							})
							break
	return findings

# RUN-008: Check if Data Access audit logs are enabled for Cloud Run
def testServiceAuditLogsDisabled(project):
	findings = []
	
	policyJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	if policyJson:
		policy       = json.loads(policyJson)
		auditConfigs = policy.get("auditConfigs", [])
		
		runLogging = False
		for config in auditConfigs:
			service = config.get("service", "")
			if service in ["allServices", "run.googleapis.com"]:
				for logConfig in config.get("auditLogConfigs", []):
					if logConfig.get("logType") in ["DATA_READ", "DATA_WRITE"]:
						runLogging = True
						break
		
		if not runLogging:
			findings.append({
				"resource": project,
				"project": project,
				"issue": "Data access audit logging not enabled for Cloud Run"
			})
	return findings

# RUN-009: Check if project is protected by VPC Service Controls
def testServiceVpcScMissing(project):
	findings = []
	
	perimeterJson = runCmd(
		f"gcloud access-context-manager perimeters list --format=json 2>/dev/null"
	)
	
	projectProtected = False
	if perimeterJson:
		try:
			perimeters = json.loads(perimeterJson)
			for perimeter in perimeters:
				resources          = perimeter.get("status", {}).get("resources", [])
				restrictedServices = perimeter.get("status", {}).get("restrictedServices", [])
				for resource in resources:
					if project in resource:
						if "run.googleapis.com" in restrictedServices:
							projectProtected = True
							break
		except json.JSONDecodeError:
			pass
	
	if not projectProtected:
		findings.append({
			"resource": project,
			"project": project,
			"issue": "Project is not protected by VPC Service Controls for Cloud Run"
		})
	return findings

# RUN-010: Check for services with VPC connector but unrestricted egress
def testServiceEgressUnrestricted(project, services):
	findings = []
	
	for service in services:
		name        = service.get("metadata", {}).get("name", "")
		annotations = service.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
		
		vpcConnector   = annotations.get("run.googleapis.com/vpc-access-connector", "")
		egressSettings = annotations.get("run.googleapis.com/vpc-access-egress", "")
		
		if vpcConnector:
			if egressSettings != "private-ranges-only":
				findings.append({
					"resource": name,
					"project": project,
					"egress_settings": egressSettings or "all-traffic",
					"issue": "Service with VPC connector allows egress to public internet"
				})
		else:
			findings.append({
				"resource": name,
				"project": project,
				"issue": "Service without VPC connector has unrestricted public egress"
			})
	return findings

# RUN-011: Check for services with admin IAM permissions
def testServiceAdminPermissions(project, services):
	findings   = []
	adminRoles = ["roles/owner", "roles/editor", "roles/run.admin"]
	
	for service in services:
		name   = service.get("metadata", {}).get("name", "")
		region = service.get("metadata", {}).get("labels", {}).get("cloud.googleapis.com/location", "")
		
		policyJson = runCmd(
			f"gcloud run services get-iam-policy {name} --region={region} "
			f"--project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if role in adminRoles:
					for member in binding.get("members", []):
						if not member.startswith("serviceAccount:"):
							findings.append({
								"resource": name,
								"region": region,
								"project": project,
								"role": role,
								"member": member,
								"issue": f"Admin role {role} granted to {member}"
							})
	return findings

# RUN-012: Check for services using container images with known CVEs
def testServiceImageVulnerabilities(project, services):
	findings = []
	
	for service in services:
		name       = service.get("metadata", {}).get("name", "")
		containers = service.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
		
		for container in containers:
			image = container.get("image", "")
			
			if "docker.pkg.dev" in image or "gcr.io" in image:
				vulnJson = runCmd(
					f"gcloud artifacts docker images describe {image} "
					f"--show-package-vulnerability --format=json 2>/dev/null"
				)
				
				if vulnJson:
					try:
						vulnInfo        = json.loads(vulnJson)
						vulnerabilities = vulnInfo.get("discovery_payload", {}).get("discovered", {}).get("discovered", {})
						
						if vulnerabilities:
							critCount = len([v for v in vulnerabilities if v.get("severity") == "CRITICAL"])
							highCount = len([v for v in vulnerabilities if v.get("severity") == "HIGH"])
							
							if critCount > 0 or highCount > 0:
								findings.append({
									"resource": name,
									"project": project,
									"image": image,
									"critical_vulns": critCount,
									"high_vulns": highCount,
									"issue": f"Container image has {critCount} CRITICAL, {highCount} HIGH vulnerabilities"
								})
					except json.JSONDecodeError:
						pass
	return findings

# RUN-013: Check for services with sensitive env vars not using Secret Manager
def testServiceSecretManagerNotUsed(project, services):
	findings          = []
	sensitiveKeywords = ["password", "secret", "key", "token", "api_key", "apikey",
	                     "credential", "auth", "private", "access_key"]
	
	for service in services:
		name       = service.get("metadata", {}).get("name", "")
		containers = service.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
		
		for container in containers:
			envVars = container.get("env", [])
			for env in envVars:
				envName = env.get("name", "").lower()
				
				valueFrom = env.get("valueFrom", {})
				secretRef = valueFrom.get("secretKeyRef", {})
				
				if env.get("value") and not secretRef:
					for keyword in sensitiveKeywords:
						if keyword in envName:
							findings.append({
								"resource": name,
								"project": project,
								"env_var": env.get("name"),
								"issue": f"Sensitive env var '{env.get('name')}' should use Secret Manager"
							})
							break
	return findings

# RUN-014: Check for Cloud SQL connections without IAM authentication
def testServiceCloudsqlInsecure(project, services):
	findings = []
	
	for service in services:
		name        = service.get("metadata", {}).get("name", "")
		annotations = service.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
		
		cloudsqlInstances = annotations.get("run.googleapis.com/cloudsql-instances", "")
		
		if cloudsqlInstances:
			containers = service.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
			
			for container in containers:
				envVars = container.get("env", [])
				for env in envVars:
					envName = env.get("name", "").lower()
					if any(x in envName for x in ["db_password", "database_password", "mysql_password", "postgres_password", "sql_password"]):
						if env.get("value"):
							findings.append({
								"resource": name,
								"project": project,
								"cloudsql_instance": cloudsqlInstances,
								"issue": "Cloud SQL connection uses password auth instead of IAM authentication"
							})
							break
	return findings

# RUN-015: Check if service accounts from other projects can invoke this service
def testServiceCrossProjectInvoker(project, services):
	findings = []
	
	for service in services:
		name   = service.get("metadata", {}).get("name", "")
		region = service.get("metadata", {}).get("labels", {}).get("cloud.googleapis.com/location", "")
		
		policyJson = runCmd(
			f"gcloud run services get-iam-policy {name} --region={region} "
			f"--project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if "invoker" in role.lower():
					for member in binding.get("members", []):
						if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
							saEmail   = member.replace("serviceAccount:", "")
							saProject = saEmail.split("@")[1].split(".")[0]
							
							if saProject != project and saProject not in ["cloudservices", "developer"]:
								findings.append({
									"resource": name,
									"region": region,
									"project": project,
									"external_project": saProject,
									"service_account": saEmail,
									"issue": f"Cross-project invoker access from project: {saProject}"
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
		return len(csvRows)
	return 0

# Main entry point
def main():
	parser = argparse.ArgumentParser(
		description="GCP Cloud Run Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python cloud_run_security.py --project my-project
  python cloud_run_security.py --project my-project --test service_public_access
  python cloud_run_security.py --csv results.csv
  python cloud_run_security.py --list-tests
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

		servicesJson = runCmd(f"gcloud run services list --project={project} --format=json 2>/dev/null")
		services     = json.loads(servicesJson) if servicesJson else []
		print(f"  Found {len(services)} Cloud Run service(s)")

		if not services:
			print("  No services to scan")
			continue

		testFunctions = {
			"service_public_access": (testServicePublicAccess, [project, services]),
			"service_ingress_all": (testServiceIngressAll, [project, services]),
			"service_vpc_connector_missing": (testServiceVpcConnectorMissing, [project, services]),
			"service_default_sa": (testServiceDefaultSa, [project, services]),
			"service_cmek_disabled": (testServiceCmekDisabled, [project, services]),
			"service_binary_auth_disabled": (testServiceBinaryAuthDisabled, [project, services]),
			"service_secrets_in_env": (testServiceSecretsInEnv, [project, services]),
			"service_audit_logs_disabled": (testServiceAuditLogsDisabled, [project]),
			"service_vpc_sc_missing": (testServiceVpcScMissing, [project]),
			"service_egress_unrestricted": (testServiceEgressUnrestricted, [project, services]),
			"service_admin_permissions": (testServiceAdminPermissions, [project, services]),
			"service_image_vulnerabilities": (testServiceImageVulnerabilities, [project, services]),
			"service_secret_manager_not_used": (testServiceSecretManagerNotUsed, [project, services]),
			"service_cloudsql_insecure": (testServiceCloudsqlInsecure, [project, services]),
			"service_cross_project_invoker": (testServiceCrossProjectInvoker, [project, services]),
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

	if args.csv:
		saveFindingsToCsv(allResults, args.csv)

	if args.output == "json":
		print("\n" + json.dumps(allResults, indent=2))

if __name__ == "__main__":
	main()
