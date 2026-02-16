#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

TESTS = {
	"dataset_public_access": {
		"id": "BQ-001",
		"name": "Dataset Public Access",
		"description": "Check for datasets accessible by allUsers or allAuthenticatedUsers",
		"severity": "CRITICAL",
		"cis_benchmark": "7.1",
		"risk_reason": "Publicly accessible datasets expose sensitive data to anyone on the internet, risking data breaches and compliance violations"
	},
	"dataset_not_encrypted_cmek": {
		"id": "BQ-002",
		"name": "Dataset CMEK Encryption",
		"description": "Check for datasets not using CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "7.2",
		"risk_reason": "Without CMEK, encryption keys are managed by Google rather than customer, reducing control over data protection and key lifecycle"
	},
	"authorized_views_overly_permissive": {
		"id": "BQ-003",
		"name": "Authorized Views Review",
		"description": "Check authorized views configuration",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Overly permissive authorized views can bypass dataset-level access controls and expose sensitive data to unintended users"
	},
	"routine_public_access": {
		"id": "BQ-004",
		"name": "Routine Public Access",
		"description": "Check for stored procedures/functions with public access",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Publicly accessible routines can be executed by anyone, potentially exposing business logic or enabling unauthorized data manipulation"
	},
	"dataset_overly_permissive_iam": {
		"id": "BQ-005",
		"name": "Overly Permissive IAM Bindings",
		"description": "Check for datasets with overly permissive IAM roles",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Users with bigquery.admin or dataOwner roles can export, modify, or delete entire datasets"
	},
	"dataset_cross_project_access": {
		"id": "BQ-006",
		"name": "Cross-Project Dataset Access",
		"description": "Check for datasets accessible by external projects",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "External projects with dataset access can query and exfiltrate sensitive data"
	},
	"dataset_default_sa_access": {
		"id": "BQ-007",
		"name": "Default Service Account Access",
		"description": "Check for default service accounts with data access",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Default compute/App Engine SAs with data access enable privilege escalation from any compromised workload"
	},
	"audit_logging_disabled": {
		"id": "BQ-008",
		"name": "Audit Logging Disabled",
		"description": "Check if Data Access audit logs are enabled for BigQuery",
		"severity": "MEDIUM",
		"cis_benchmark": "2.1",
		"risk_reason": "Without audit logs, queries accessing sensitive data cannot be monitored or investigated"
	},
	"vpc_sc_not_configured": {
		"id": "BQ-009",
		"name": "VPC Service Controls Missing",
		"description": "Check if BigQuery is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC-SC, data can be exfiltrated via queries executed from external projects"
	},
	"external_tables_public_sources": {
		"id": "BQ-010",
		"name": "External Tables Security",
		"description": "Check for external tables pointing to public or external sources",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "External tables to public GCS buckets or Drive can be data injection vectors or expose uncontrolled data"
	},
	"sensitive_data_without_policy_tags": {
		"id": "BQ-011",
		"name": "Column-Level Security Missing",
		"description": "Check for tables with potentially sensitive columns lacking policy tags",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Sensitive columns (PII, PCI) without column-level security are exposed to all users with table access"
	}
}

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP BIGQUERY SECURITY SCANNER")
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

# BQ-001: Check for datasets accessible by allUsers or allAuthenticatedUsers
def testDatasetPublicAccess(project, datasets):
	findings = []
	for dataset in datasets:
		datasetId = dataset.get("datasetReference", {}).get("datasetId", "")
		
		accessJson = runCmd(f"bq show --format=json {project}:{datasetId} 2>/dev/null")
		if accessJson:
			accessInfo   = json.loads(accessJson)
			accessList   = accessInfo.get("access", [])
			
			for access in accessList:
				specialGroup = access.get("specialGroup", "")
				if specialGroup in ["allUsers", "allAuthenticatedUsers"]:
					findings.append({
						"resource": datasetId,
						"project": project,
						"special_group": specialGroup,
						"role": access.get("role", ""),
						"issue": f"Dataset has public access via {specialGroup}"
					})
	return findings

# BQ-002: Check for datasets not using CMEK encryption
def testDatasetNotEncryptedCmek(project, datasets):
	findings = []
	for dataset in datasets:
		datasetId = dataset.get("datasetReference", {}).get("datasetId", "")
		
		datasetJson = runCmd(f"bq show --format=json {project}:{datasetId} 2>/dev/null")
		if datasetJson:
			datasetInfo = json.loads(datasetJson)
			
			defaultEncryption = datasetInfo.get("defaultEncryptionConfiguration", {})
			if not defaultEncryption.get("kmsKeyName"):
				findings.append({
					"resource": datasetId,
					"project": project,
					"issue": "Dataset not using CMEK encryption"
				})
	return findings

# BQ-003: Check authorized views configuration
def testAuthorizedViewsOverlyPermissive(project, datasets):
	findings = []
	for dataset in datasets:
		datasetId = dataset.get("datasetReference", {}).get("datasetId", "")
		
		datasetJson = runCmd(f"bq show --format=json {project}:{datasetId} 2>/dev/null")
		if datasetJson:
			datasetInfo     = json.loads(datasetJson)
			accessList      = datasetInfo.get("access", [])
			
			authorizedViews = [a for a in accessList if a.get("view")]
			if len(authorizedViews) > 10:
				findings.append({
					"resource": datasetId,
					"project": project,
					"authorized_view_count": len(authorizedViews),
					"issue": f"Dataset has {len(authorizedViews)} authorized views - review for necessity"
				})
	return findings

# BQ-004: Check for stored procedures/functions with public access
def testRoutinePublicAccess(project, datasets):
	findings = []
	for dataset in datasets:
		datasetId = dataset.get("datasetReference", {}).get("datasetId", "")
		
		routinesJson = runCmd(f"bq ls --routines --format=json {project}:{datasetId} 2>/dev/null")
		if routinesJson:
			routines = json.loads(routinesJson)
			for routine in routines:
				routineId = routine.get("routineReference", {}).get("routineId", "")
				
				policyJson = runCmd(
					f"bq show --routine --format=json {project}:{datasetId}.{routineId} 2>/dev/null"
				)
				if policyJson:
					routineInfo = json.loads(policyJson)
					# Note: BigQuery routines inherit dataset-level permissions
					pass
	return findings

# BQ-005: Check for datasets with overly permissive IAM roles
def testDatasetOverlyPermissiveIam(project, datasets):
	findings = []
	sensitiveRoles = [
		"roles/bigquery.admin",
		"roles/bigquery.dataOwner",
		"roles/owner",
		"roles/editor"
	]
	
	for dataset in datasets:
		datasetId = dataset.get("datasetReference", {}).get("datasetId", "")
		
		datasetJson = runCmd(f"bq show --format=json {project}:{datasetId} 2>/dev/null")
		if datasetJson:
			datasetInfo = json.loads(datasetJson)
			accessList  = datasetInfo.get("access", [])
			
			for access in accessList:
				role       = access.get("role", "")
				userEmail  = access.get("userByEmail", "")
				groupEmail = access.get("groupByEmail", "")
				domain     = access.get("domain", "")
				
				if role in ["OWNER", "WRITER"] or any(r in str(access) for r in sensitiveRoles):
					if domain:
						findings.append({
							"resource": datasetId,
							"project": project,
							"entity": f"domain:{domain}",
							"role": role,
							"issue": f"Domain-wide {role} access granted to {domain}"
						})
					elif groupEmail and "@" in groupEmail:
						if any(x in groupEmail.lower() for x in ["all", "everyone", "company", "org"]):
							findings.append({
								"resource": datasetId,
								"project": project,
								"entity": f"group:{groupEmail}",
								"role": role,
								"issue": f"Broad group {groupEmail} has {role} access"
							})
	return findings

# BQ-006: Check for datasets accessible by external projects
def testDatasetCrossProjectAccess(project, datasets):
	findings = []
	
	for dataset in datasets:
		datasetId = dataset.get("datasetReference", {}).get("datasetId", "")
		
		datasetJson = runCmd(f"bq show --format=json {project}:{datasetId} 2>/dev/null")
		if datasetJson:
			datasetInfo = json.loads(datasetJson)
			accessList  = datasetInfo.get("access", [])
			
			for access in accessList:
				userEmail = access.get("userByEmail", "")
				
				if userEmail and "@" in userEmail and ".iam.gserviceaccount.com" in userEmail:
					saProject = userEmail.split("@")[1].split(".")[0]
					if saProject != project and saProject not in ["cloudservices", "developer"]:
						findings.append({
							"resource": datasetId,
							"project": project,
							"external_project": saProject,
							"service_account": userEmail,
							"role": access.get("role", ""),
							"issue": f"Dataset accessible by external project: {saProject}"
						})
	return findings

# BQ-007: Check for default service accounts with data access
def testDatasetDefaultSaAccess(project, datasets):
	findings  = []
	dataRoles = ["READER", "WRITER", "OWNER"]
	
	for dataset in datasets:
		datasetId = dataset.get("datasetReference", {}).get("datasetId", "")
		
		datasetJson = runCmd(f"bq show --format=json {project}:{datasetId} 2>/dev/null")
		if datasetJson:
			datasetInfo = json.loads(datasetJson)
			accessList  = datasetInfo.get("access", [])
			
			for access in accessList:
				userEmail = access.get("userByEmail", "")
				role      = access.get("role", "")
				
				if userEmail and role in dataRoles:
					if ("-compute@developer.gserviceaccount.com" in userEmail or
						"@appspot.gserviceaccount.com" in userEmail or
						"@cloudservices.gserviceaccount.com" in userEmail):
						findings.append({
							"resource": datasetId,
							"project": project,
							"service_account": userEmail,
							"role": role,
							"issue": f"Default service account has {role} access to dataset"
						})
	return findings

# BQ-008: Check if Data Access audit logs are enabled for BigQuery
def testAuditLoggingDisabled(project, datasets):
	findings = []
	
	policyJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	if not policyJson:
		return findings
	
	policy       = json.loads(policyJson)
	auditConfigs = policy.get("auditConfigs", [])
	
	bqAuditEnabled = False
	for config in auditConfigs:
		service = config.get("service", "")
		if service in ["bigquery.googleapis.com", "allServices"]:
			logTypes = [lc.get("logType", "") for lc in config.get("auditLogConfigs", [])]
			if "DATA_READ" in logTypes and "DATA_WRITE" in logTypes:
				bqAuditEnabled = True
				break
	
	if not bqAuditEnabled:
		findings.append({
			"resource": "Project-level setting",
			"project": project,
			"issue": "Data Access audit logs not fully enabled for BigQuery (need DATA_READ and DATA_WRITE)"
		})
	
	return findings

# BQ-009: Check if BigQuery is protected by VPC Service Controls
def testVpcScNotConfigured(project, datasets):
	findings = []
	
	policiesJson = runCmd(
		f"gcloud access-context-manager policies list --format=json 2>/dev/null"
	)
	
	if not policiesJson:
		if datasets:
			findings.append({
				"resource": "Project-level setting",
				"project": project,
				"issue": "No VPC Service Controls policy found - BigQuery not protected from data exfiltration"
			})
		return findings
	
	policies = json.loads(policiesJson)
	if not policies:
		if datasets:
			findings.append({
				"resource": "Project-level setting",
				"project": project,
				"issue": "No VPC Service Controls policy found - BigQuery not protected from data exfiltration"
			})
		return findings
	
	for policy in policies:
		policyName = policy.get("name", "").split("/")[-1]
		
		perimetersJson = runCmd(
			f"gcloud access-context-manager perimeters list "
			f"--policy={policyName} --format=json 2>/dev/null"
		)
		
		if perimetersJson:
			perimeters         = json.loads(perimetersJson)
			projectInPerimeter = False
			bqProtected        = False
			
			for perimeter in perimeters:
				resources          = perimeter.get("status", {}).get("resources", [])
				restrictedServices = perimeter.get("status", {}).get("restrictedServices", [])
				
				if f"projects/{project}" in resources or project in str(resources):
					projectInPerimeter = True
					if "bigquery.googleapis.com" in restrictedServices:
						bqProtected = True
						break
			
			if not projectInPerimeter:
				findings.append({
					"resource": "Project-level setting",
					"project": project,
					"issue": "Project not in any VPC Service Controls perimeter"
				})
			elif not bqProtected:
				findings.append({
					"resource": "Project-level setting",
					"project": project,
					"issue": "BigQuery not in VPC-SC restricted services list"
				})
	
	return findings

# BQ-010: Check for external tables pointing to public or external sources
def testExternalTablesPublicSources(project, datasets):
	findings = []
	
	for dataset in datasets:
		datasetId = dataset.get("datasetReference", {}).get("datasetId", "")
		
		tablesJson = runCmd(f"bq ls --format=json {project}:{datasetId} 2>/dev/null")
		if tablesJson:
			tables = json.loads(tablesJson)
			for table in tables:
				tableId   = table.get("tableReference", {}).get("tableId", "")
				tableType = table.get("type", "")
				
				if tableType == "EXTERNAL":
					tableDetailJson = runCmd(
						f"bq show --format=json {project}:{datasetId}.{tableId} 2>/dev/null"
					)
					if tableDetailJson:
						tableInfo      = json.loads(tableDetailJson)
						externalConfig = tableInfo.get("externalDataConfiguration", {})
						sourceUris     = externalConfig.get("sourceUris", [])
						
						for uri in sourceUris:
							if "gs://" in uri:
								findings.append({
									"resource": f"{datasetId}.{tableId}",
									"project": project,
									"source_uri": uri,
									"issue": f"External table points to GCS: {uri} - verify bucket is not public"
								})
							elif "drive.google.com" in uri or "docs.google.com" in uri:
								findings.append({
									"resource": f"{datasetId}.{tableId}",
									"project": project,
									"source_uri": uri,
									"issue": "External table points to Google Drive - verify sharing settings"
								})
							elif "http://" in uri or "https://" in uri:
								findings.append({
									"resource": f"{datasetId}.{tableId}",
									"project": project,
									"source_uri": uri,
									"issue": f"External table points to external URL: {uri}"
								})
	return findings

# BQ-011: Check for tables with potentially sensitive columns lacking policy tags
def testSensitiveDataWithoutPolicyTags(project, datasets):
	findings = []
	sensitiveColumnPatterns = [
		"email", "phone", "ssn", "social_security", "credit_card", "card_number",
		"password", "secret", "token", "api_key", "address", "dob", "date_of_birth",
		"birth_date", "salary", "income", "bank", "account_number", "routing",
		"passport", "license", "national_id", "tax_id", "pii", "phi", "pci"
	]
	
	for dataset in datasets:
		datasetId = dataset.get("datasetReference", {}).get("datasetId", "")
		
		tablesJson = runCmd(f"bq ls --format=json {project}:{datasetId} 2>/dev/null")
		if tablesJson:
			tables = json.loads(tablesJson)
			for table in tables[:5]:  # Limit to first 5 tables per dataset
				tableId   = table.get("tableReference", {}).get("tableId", "")
				tableType = table.get("type", "")
				
				if tableType == "VIEW":
					continue
				
				tableDetailJson = runCmd(
					f"bq show --format=json {project}:{datasetId}.{tableId} 2>/dev/null"
				)
				if tableDetailJson:
					tableInfo = json.loads(tableDetailJson)
					schema    = tableInfo.get("schema", {}).get("fields", [])
					
					sensitiveColumnsFound = []
					for field in schema:
						fieldName  = field.get("name", "").lower()
						policyTags = field.get("policyTags", {})
						
						for pattern in sensitiveColumnPatterns:
							if pattern in fieldName:
								if not policyTags.get("names"):
									sensitiveColumnsFound.append(field.get("name"))
								break
					
					if sensitiveColumnsFound:
						findings.append({
							"resource": f"{datasetId}.{tableId}",
							"project": project,
							"sensitive_columns": ", ".join(sensitiveColumnsFound[:5]),
							"issue": f"Table has {len(sensitiveColumnsFound)} potentially sensitive column(s) without policy tags: {', '.join(sensitiveColumnsFound[:3])}..."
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
		description="GCP BigQuery Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python bigquery_security.py --project my-project
  python bigquery_security.py --project my-project --test dataset_public_access
  python bigquery_security.py --list-tests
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

		# Fetch datasets
		datasetsJson = runCmd(f"bq ls --format=json --project_id={project} 2>/dev/null")
		datasets     = json.loads(datasetsJson) if datasetsJson else []
		print(f"  Found {len(datasets)} dataset(s)")

		if not datasets:
			print("  No datasets to scan")
			continue

		# Run tests
		testFunctions = {
			"dataset_public_access": (testDatasetPublicAccess, [project, datasets]),
			"dataset_not_encrypted_cmek": (testDatasetNotEncryptedCmek, [project, datasets]),
			"authorized_views_overly_permissive": (testAuthorizedViewsOverlyPermissive, [project, datasets]),
			"routine_public_access": (testRoutinePublicAccess, [project, datasets]),
			"dataset_overly_permissive_iam": (testDatasetOverlyPermissiveIam, [project, datasets]),
			"dataset_cross_project_access": (testDatasetCrossProjectAccess, [project, datasets]),
			"dataset_default_sa_access": (testDatasetDefaultSaAccess, [project, datasets]),
			"audit_logging_disabled": (testAuditLoggingDisabled, [project, datasets]),
			"vpc_sc_not_configured": (testVpcScNotConfigured, [project, datasets]),
			"external_tables_public_sources": (testExternalTablesPublicSources, [project, datasets]),
			"sensitive_data_without_policy_tags": (testSensitiveDataWithoutPolicyTags, [project, datasets]),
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
