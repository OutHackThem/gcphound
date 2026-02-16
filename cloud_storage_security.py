#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

TESTS = {
	"bucket_public_access": {
		"id": "GCS-001",
		"name": "Bucket Public Access",
		"description": "Check for buckets accessible by allUsers or allAuthenticatedUsers",
		"severity": "CRITICAL",
		"cis_benchmark": "5.1",
		"risk_reason": "Publicly accessible buckets expose data to anyone on the internet, leading to data breaches"
	},
	"bucket_uniform_access_disabled": {
		"id": "GCS-002",
		"name": "Uniform Bucket Access",
		"description": "Check for buckets without uniform bucket-level access",
		"severity": "MEDIUM",
		"cis_benchmark": "5.2",
		"risk_reason": "Mixed ACLs and IAM policies create confusing access controls that may lead to unintended access"
	},
	"bucket_logging_disabled": {
		"id": "GCS-003",
		"name": "Bucket Logging",
		"description": "Check for buckets without access logging enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "5.3",
		"risk_reason": "Without access logging, unauthorized data access or exfiltration cannot be detected or investigated"
	},
	"bucket_not_encrypted_cmek": {
		"id": "GCS-004",
		"name": "Bucket CMEK Encryption",
		"description": "Check for buckets not using CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without CMEK, encryption keys cannot be revoked if compromised; Google manages key lifecycle"
	},
	"bucket_cors_overly_permissive": {
		"id": "GCS-005",
		"name": "Bucket CORS Policy",
		"description": "Check for buckets with overly permissive CORS",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Permissive CORS allows any website to access bucket data via browsers, enabling cross-site data theft"
	},
	"bucket_public_prevention_not_enforced": {
		"id": "GCS-006",
		"name": "Public Access Prevention",
		"description": "Check for buckets without public access prevention enforced",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without public access prevention, buckets can be accidentally made public through IAM misconfigurations"
	},
	"bucket_vpc_sc_missing": {
		"id": "GCS-007",
		"name": "VPC-SC Protection Missing",
		"description": "Check if Cloud Storage is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Buckets not in VPC-SC perimeter can be accessed from external projects for data exfiltration"
	},
	"bucket_overly_permissive_iam": {
		"id": "GCS-008",
		"name": "Overly Permissive IAM",
		"description": "Check for buckets with overly permissive IAM roles",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Broad roles like storage.admin or domain-wide access enable unauthorized data access or deletion"
	},
	"bucket_cross_project_access": {
		"id": "GCS-009",
		"name": "Cross-Project Access",
		"description": "Check for buckets accessible by external project service accounts",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Service accounts from external projects can access bucket data, enabling cross-project data theft"
	},
	"bucket_default_sa_access": {
		"id": "GCS-010",
		"name": "Default Service Account Access",
		"description": "Check for default service accounts with bucket access",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Default compute SAs with bucket access enable privilege escalation from any compromised workload"
	},
	"bucket_legacy_acl": {
		"id": "GCS-011",
		"name": "Legacy ACL Permissions",
		"description": "Check for buckets with legacy ACLs when uniform access is disabled",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Legacy ACLs can grant access that bypasses IAM policies, creating shadow access paths"
	},
	"bucket_object_public_access": {
		"id": "GCS-012",
		"name": "Public Objects in Bucket",
		"description": "Check for individual objects with public access in private buckets",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Individual objects may be public even if bucket is private, exposing sensitive data"
	},
	"bucket_sensitive_file_patterns": {
		"id": "GCS-013",
		"name": "Sensitive Files Exposed",
		"description": "Check for buckets containing potentially sensitive files",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Buckets containing secrets, credentials, or PII files are high-value targets for attackers"
	},
	"bucket_requester_pays_disabled": {
		"id": "GCS-014",
		"name": "Requester Pays Disabled",
		"description": "Check public buckets without requester pays to prevent cost abuse",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Public buckets without requester pays can lead to denial-of-wallet attacks via excessive downloads"
	}
}

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP CLOUD STORAGE SECURITY SCANNER")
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

# GCS-001: Check for buckets accessible by allUsers or allAuthenticatedUsers
def testBucketPublicAccess(project, buckets):
	findings = []
	for bucket in buckets:
		bucketName = bucket.get("name", "")
		
		policyJson = runCmd(f"gsutil iam get gs://{bucketName} 2>/dev/null")
		if policyJson:
			try:
				policy = json.loads(policyJson)
				for binding in policy.get("bindings", []):
					role    = binding.get("role", "")
					members = binding.get("members", [])
					
					for member in members:
						if member in ["allUsers", "allAuthenticatedUsers"]:
							findings.append({
								"resource": bucketName,
								"project": project,
								"role": role,
								"member": member,
								"issue": f"Bucket has public access via {member}"
							})
			except json.JSONDecodeError:
				pass
	return findings

# GCS-002: Check for buckets without uniform bucket-level access
def testBucketUniformAccessDisabled(project, buckets):
	findings = []
	for bucket in buckets:
		bucketName    = bucket.get("name", "")
		iamConfig     = bucket.get("iamConfiguration", {})
		uniformAccess = iamConfig.get("uniformBucketLevelAccess", {})
		
		if not uniformAccess.get("enabled", False):
			findings.append({
				"resource": bucketName,
				"project": project,
				"issue": "Uniform bucket-level access is not enabled"
			})
	return findings

# GCS-003: Check for buckets without access logging enabled
def testBucketLoggingDisabled(project, buckets):
	findings = []
	for bucket in buckets:
		bucketName    = bucket.get("name", "")
		loggingConfig = bucket.get("logging", {})
		
		if not loggingConfig.get("logBucket"):
			findings.append({
				"resource": bucketName,
				"project": project,
				"issue": "Access logging is not enabled"
			})
	return findings

# GCS-004: Check for buckets not using CMEK encryption
def testBucketNotEncryptedCmek(project, buckets):
	findings = []
	for bucket in buckets:
		bucketName = bucket.get("name", "")
		encryption = bucket.get("encryption", {})
		
		if not encryption.get("defaultKmsKeyName"):
			findings.append({
				"resource": bucketName,
				"project": project,
				"issue": "Bucket not using CMEK encryption (using Google-managed keys)"
			})
	return findings

# GCS-005: Check for buckets with overly permissive CORS
def testBucketCorsOverlyPermissive(project, buckets):
	findings = []
	for bucket in buckets:
		bucketName = bucket.get("name", "")
		cors       = bucket.get("cors", [])
		
		for corsRule in cors:
			origins = corsRule.get("origin", [])
			if "*" in origins:
				findings.append({
					"resource": bucketName,
					"project": project,
					"origins": origins,
					"issue": "CORS allows all origins (*)"
				})
	return findings

# GCS-006: Check for buckets without public access prevention enforced
def testBucketPublicPreventionNotEnforced(project, buckets):
	findings = []
	for bucket in buckets:
		bucketName             = bucket.get("name", "")
		iamConfig              = bucket.get("iamConfiguration", {})
		publicAccessPrevention = iamConfig.get("publicAccessPrevention", "")
		
		if publicAccessPrevention != "enforced":
			findings.append({
				"resource": bucketName,
				"project": project,
				"current_setting": publicAccessPrevention or "inherited",
				"issue": "Public access prevention is not enforced"
			})
	return findings

# GCS-007: Check if Cloud Storage is protected by VPC Service Controls
def testBucketVpcScMissing(project):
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
						if "storage.googleapis.com" in restrictedServices:
							projectProtected = True
							break
		except json.JSONDecodeError:
			pass
	
	if not projectProtected:
		findings.append({
			"resource": project,
			"project": project,
			"issue": "Project is not protected by VPC Service Controls for Cloud Storage"
		})
	return findings

# GCS-008: Check for buckets with overly permissive IAM roles
def testBucketOverlyPermissiveIam(project, buckets):
	findings = []
	dangerousRoles = [
		"roles/storage.admin",
		"roles/storage.objectAdmin",
		"roles/owner",
		"roles/editor"
	]
	
	for bucket in buckets:
		bucketName = bucket.get("name", "")
		
		policyJson = runCmd(f"gsutil iam get gs://{bucketName} 2>/dev/null")
		if policyJson:
			try:
				policy = json.loads(policyJson)
				for binding in policy.get("bindings", []):
					role    = binding.get("role", "")
					members = binding.get("members", [])
					
					if role in dangerousRoles:
						for member in members:
							if member.startswith("domain:"):
								findings.append({
									"resource": bucketName,
									"project": project,
									"role": role,
									"member": member,
									"issue": f"Domain-wide {role} access granted"
								})
							elif "allAuthenticatedUsers" in member:
								findings.append({
									"resource": bucketName,
									"project": project,
									"role": role,
									"member": member,
									"issue": f"allAuthenticatedUsers has {role} access"
								})
			except json.JSONDecodeError:
				pass
	return findings

# GCS-009: Check for buckets accessible by external project service accounts
def testBucketCrossProjectAccess(project, buckets):
	findings = []
	
	for bucket in buckets:
		bucketName = bucket.get("name", "")
		
		policyJson = runCmd(f"gsutil iam get gs://{bucketName} 2>/dev/null")
		if policyJson:
			try:
				policy = json.loads(policyJson)
				for binding in policy.get("bindings", []):
					role    = binding.get("role", "")
					members = binding.get("members", [])
					
					for member in members:
						if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
							saEmail   = member.replace("serviceAccount:", "")
							saProject = saEmail.split("@")[1].split(".")[0]
							
							if saProject != project and saProject not in ["cloudservices", "developer"]:
								findings.append({
									"resource": bucketName,
									"project": project,
									"external_project": saProject,
									"service_account": saEmail,
									"role": role,
									"issue": f"Bucket accessible by external project: {saProject}"
								})
			except json.JSONDecodeError:
				pass
	return findings

# GCS-010: Check for default service accounts with bucket access
def testBucketDefaultSaAccess(project, buckets):
	findings = []
	dataRoles = [
		"roles/storage.objectViewer",
		"roles/storage.objectCreator",
		"roles/storage.objectAdmin",
		"roles/storage.admin"
	]
	
	for bucket in buckets:
		bucketName = bucket.get("name", "")
		
		policyJson = runCmd(f"gsutil iam get gs://{bucketName} 2>/dev/null")
		if policyJson:
			try:
				policy = json.loads(policyJson)
				for binding in policy.get("bindings", []):
					role    = binding.get("role", "")
					members = binding.get("members", [])
					
					if role in dataRoles:
						for member in members:
							if ("compute@developer.gserviceaccount.com" in member or
								"@appspot.gserviceaccount.com" in member or
								"@cloudservices.gserviceaccount.com" in member):
								findings.append({
									"resource": bucketName,
									"project": project,
									"service_account": member,
									"role": role,
									"issue": f"Default service account has {role} access"
								})
			except json.JSONDecodeError:
				pass
	return findings

# GCS-011: Check for buckets with legacy ACLs when uniform access is disabled
def testBucketLegacyAcl(project, buckets):
	findings = []
	
	for bucket in buckets:
		bucketName    = bucket.get("name", "")
		iamConfig     = bucket.get("iamConfiguration", {})
		uniformAccess = iamConfig.get("uniformBucketLevelAccess", {})
		
		if not uniformAccess.get("enabled", False):
			aclJson = runCmd(f"gsutil acl get gs://{bucketName} 2>/dev/null")
			if aclJson:
				try:
					acl = json.loads(aclJson)
					for entry in acl:
						entity = entry.get("entity", "")
						role   = entry.get("role", "")
						
						if "allUsers" in entity or "allAuthenticatedUsers" in entity:
							findings.append({
								"resource": bucketName,
								"project": project,
								"entity": entity,
								"acl_role": role,
								"issue": f"Legacy ACL grants {role} to {entity}"
							})
				except json.JSONDecodeError:
					pass
	return findings

# GCS-012: Check for individual objects with public access in private buckets
def testBucketObjectPublicAccess(project, buckets):
	findings = []
	
	for bucket in buckets:
		bucketName    = bucket.get("name", "")
		iamConfig     = bucket.get("iamConfiguration", {})
		uniformAccess = iamConfig.get("uniformBucketLevelAccess", {})
		
		if not uniformAccess.get("enabled", False):
			objectsJson = runCmd(
				f"gsutil ls -l gs://{bucketName}/ 2>/dev/null | head -20"
			)
			
			if objectsJson:
				sampleObj = runCmd(f"gsutil ls gs://{bucketName}/ 2>/dev/null | head -1")
				if sampleObj:
					objAcl = runCmd(f"gsutil acl get {sampleObj} 2>/dev/null")
					if objAcl:
						try:
							acl = json.loads(objAcl)
							for entry in acl:
								entity = entry.get("entity", "")
								if "allUsers" in entity or "allAuthenticatedUsers" in entity:
									findings.append({
										"resource": bucketName,
										"project": project,
										"issue": "Bucket has objects with individual public ACLs - review all objects"
									})
									break
						except json.JSONDecodeError:
							pass
	return findings

# GCS-013: Check for buckets containing potentially sensitive files
def testBucketSensitiveFilePatterns(project, buckets):
	findings = []
	sensitivePatterns = [
		".pem", ".key", ".p12", ".pfx",
		"credentials", "secrets", "password",
		".env", "config.json", "settings.json",
		"id_rsa", "id_dsa", "id_ecdsa",
		"service-account", "serviceaccount"
	]
	
	for bucket in buckets:
		bucketName = bucket.get("name", "")
		
		objectsOutput = runCmd(f"gsutil ls gs://{bucketName}/ 2>/dev/null | head -100")
		
		if objectsOutput:
			objects        = objectsOutput.split("\n")
			sensitiveFound = []
			
			for obj in objects:
				objLower = obj.lower()
				for pattern in sensitivePatterns:
					if pattern in objLower:
						sensitiveFound.append(obj.split("/")[-1])
						break
			
			if sensitiveFound:
				findings.append({
					"resource": bucketName,
					"project": project,
					"sensitive_files": ", ".join(sensitiveFound[:5]),
					"issue": f"Bucket contains potentially sensitive files: {', '.join(sensitiveFound[:3])}..."
				})
	return findings

# GCS-014: Check public buckets without requester pays
def testBucketRequesterPaysDisabled(project, buckets):
	findings = []
	
	for bucket in buckets:
		bucketName    = bucket.get("name", "")
		billing       = bucket.get("billing", {})
		requesterPays = billing.get("requesterPays", False)
		
		iamConfig        = bucket.get("iamConfiguration", {})
		publicPrevention = iamConfig.get("publicAccessPrevention", "")
		
		if publicPrevention != "enforced":
			policyJson = runCmd(f"gsutil iam get gs://{bucketName} 2>/dev/null")
			if policyJson:
				try:
					policy   = json.loads(policyJson)
					isPublic = False
					for binding in policy.get("bindings", []):
						if any(m in binding.get("members", []) for m in ["allUsers", "allAuthenticatedUsers"]):
							isPublic = True
							break
					
					if isPublic and not requesterPays:
						findings.append({
							"resource": bucketName,
							"project": project,
							"issue": "Public bucket without requester pays - vulnerable to cost abuse"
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

# Entry point
def main():
	parser = argparse.ArgumentParser(
		description="GCP Cloud Storage Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python cloud_storage_security.py --project my-project
  python cloud_storage_security.py --project my-project --test bucket_public_access
  python cloud_storage_security.py --list-tests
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

		bucketsJson = runCmd(f"gcloud storage buckets list --project={project} --format=json 2>/dev/null")
		buckets     = json.loads(bucketsJson) if bucketsJson else []
		print(f"  Found {len(buckets)} bucket(s)")

		if not buckets:
			print("  No buckets to scan")
			if not args.test or args.test == "bucket_vpc_sc_missing":
				testInfo = TESTS["bucket_vpc_sc_missing"]
				print(f"\n  [{testInfo['id']}] Running: {testInfo['name']}...")
				findings = testBucketVpcScMissing(project)
				if findings:
					print(f"      FAIL: {len(findings)} finding(s)")
					for f in findings:
						print(f"        - {f.get('resource', 'N/A')}: {f.get('issue', '')}")
				else:
					print(f"      PASS: No issues found")
				if "bucket_vpc_sc_missing" not in allResults["findings"]:
					allResults["findings"]["bucket_vpc_sc_missing"] = []
				allResults["findings"]["bucket_vpc_sc_missing"].extend(findings)
			continue

		testFunctions = {
			"bucket_public_access": (testBucketPublicAccess, [project, buckets]),
			"bucket_uniform_access_disabled": (testBucketUniformAccessDisabled, [project, buckets]),
			"bucket_logging_disabled": (testBucketLoggingDisabled, [project, buckets]),
			"bucket_not_encrypted_cmek": (testBucketNotEncryptedCmek, [project, buckets]),
			"bucket_cors_overly_permissive": (testBucketCorsOverlyPermissive, [project, buckets]),
			"bucket_public_prevention_not_enforced": (testBucketPublicPreventionNotEnforced, [project, buckets]),
			"bucket_vpc_sc_missing": (testBucketVpcScMissing, [project]),
			"bucket_overly_permissive_iam": (testBucketOverlyPermissiveIam, [project, buckets]),
			"bucket_cross_project_access": (testBucketCrossProjectAccess, [project, buckets]),
			"bucket_default_sa_access": (testBucketDefaultSaAccess, [project, buckets]),
			"bucket_legacy_acl": (testBucketLegacyAcl, [project, buckets]),
			"bucket_object_public_access": (testBucketObjectPublicAccess, [project, buckets]),
			"bucket_sensitive_file_patterns": (testBucketSensitiveFilePatterns, [project, buckets]),
			"bucket_requester_pays_disabled": (testBucketRequesterPaysDisabled, [project, buckets]),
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
