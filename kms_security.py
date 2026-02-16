#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

TESTS = {
	"key_public_access": {
		"id": "KMS-001",
		"name": "Key Public Access",
		"description": "Check for keys with allUsers or allAuthenticatedUsers access",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Public key access allows anyone to encrypt (potentially malicious data) or decrypt your data, completely bypassing encryption controls"
	},
	"key_algorithm_weak": {
		"id": "KMS-002",
		"name": "Weak Key Algorithm",
		"description": "Check for keys using weak or deprecated algorithms",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "2048-bit RSA keys can be factored by well-resourced attackers, and weak algorithms may be broken in the future exposing historical data"
	},
	"admin_encrypter_separation": {
		"id": "KMS-003",
		"name": "Admin/Encrypter Role Separation",
		"description": "Check for users with both KMS admin and encrypter/decrypter roles",
		"severity": "HIGH",
		"cis_benchmark": "1.11",
		"risk_reason": "Users with both admin and encrypter roles can create keys and decrypt all data, bypassing key custody and audit controls"
	},
	"key_decrypter_permissions": {
		"id": "KMS-004",
		"name": "Overly Permissive Decrypter Access",
		"description": "Check for excessive decrypter permissions on keys",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Broad decrypter access allows any member to decrypt sensitive data encrypted with the key, bypassing application-level access controls"
	},
	"key_cross_project_access": {
		"id": "KMS-005",
		"name": "Cross-Project Key Access",
		"description": "Check for keys accessible by external project service accounts",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "External projects with key access can decrypt your data, enabling data exfiltration if another project is compromised"
	},
	"asymmetric_key_signer_public": {
		"id": "KMS-006",
		"name": "Asymmetric Signing Key Public Access",
		"description": "Check for asymmetric signing keys with broad access",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Public signing key access allows attackers to sign malicious content (code, tokens, certificates) that will be trusted by your systems"
	},
	"key_import_material": {
		"id": "KMS-007",
		"name": "Imported Key Material",
		"description": "Check for keys with imported (externally generated) key material",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Imported keys may have been compromised at source or during import, and cannot benefit from Google-generated key randomness"
	},
	"key_vpc_sc_missing": {
		"id": "KMS-008",
		"name": "VPC Service Controls Missing",
		"description": "Check if project with KMS keys is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC-SC, keys can be used from any network including attacker-controlled environments via stolen credentials"
	},
	"key_destroy_no_protection": {
		"id": "KMS-009",
		"name": "Key Destruction Not Protected",
		"description": "Check for keys without destruction protection (short scheduled destruction period)",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Keys with short destruction schedules (24h) can be permanently destroyed by attackers before recovery, causing permanent data loss"
	}
}
# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP CLOUD KMS SECURITY SCANNER")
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

# Parse duration string to days
def parseDuration(durationStr):
	if not durationStr:
		return None
	try:
		seconds = int(durationStr.rstrip('s'))
		return seconds / 86400
	except:
		return None

# KMS-001: Check for keys with allUsers or allAuthenticatedUsers access
def testKeyPublicAccess(project, keys):
	findings = []
	
	for key in keys:
		keyName   = key.get("name", "")
		shortName = keyName.split("/")[-1]
		
		policyJson = runCmd(f"gcloud kms keys get-iam-policy {keyName} --format=json 2>/dev/null")
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member in ["allUsers", "allAuthenticatedUsers"]:
						findings.append({
							"resource": shortName,
							"project": project,
							"role": role,
							"member": member,
							"issue": f"Key has public access via {member} - anyone can use this key"
						})
	return findings

# KMS-002: Check for keys using weak or deprecated algorithms
def testKeyAlgorithmWeak(project, keys):
	findings = []
	
	weakAlgorithms = [
		"RSA_DECRYPT_OAEP_2048_SHA256",
		"RSA_DECRYPT_OAEP_2048_SHA1",
		"RSA_SIGN_PKCS1_2048_SHA256",
		"RSA_SIGN_PSS_2048_SHA256",
		"EC_SIGN_P256_SHA256"
	]
	
	for key in keys:
		keyName = key.get("name", "").split("/")[-1]
		
		versionTemplate = key.get("versionTemplate", {})
		algorithm       = versionTemplate.get("algorithm", "")
		
		if "2048" in algorithm:
			findings.append({
				"resource": keyName,
				"project": project,
				"algorithm": algorithm,
				"issue": f"Key uses 2048-bit RSA which may be breakable by quantum computers or well-funded adversaries"
			})
	return findings

# KMS-003: Check for users with both KMS admin and encrypter/decrypter roles
def testAdminEncrypterSeparation(project, keys):
	findings = []
	
	policyJson = runCmd(f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null")
	if not policyJson:
		return findings
	
	policy = json.loads(policyJson)
	
	kmsAdmins      = set()
	kmsCryptoUsers = set()
	
	for binding in policy.get("bindings", []):
		role    = binding.get("role", "")
		members = binding.get("members", [])
		
		if role == "roles/cloudkms.admin":
			kmsAdmins.update(members)
		elif role in ["roles/cloudkms.cryptoKeyEncrypter", "roles/cloudkms.cryptoKeyEncrypterDecrypter", "roles/cloudkms.cryptoKeyDecrypter"]:
			kmsCryptoUsers.update(members)
	
	violators = kmsAdmins.intersection(kmsCryptoUsers)
	for member in violators:
		findings.append({
			"resource": member,
			"project": project,
			"issue": "Member has both KMS admin and encrypter/decrypter roles - can create keys and decrypt all data"
		})
	return findings

# KMS-004: Check for excessive decrypter permissions on keys
def testKeyDecrypterPermissions(project, keys):
	findings = []
	
	for key in keys:
		keyName   = key.get("name", "")
		shortName = keyName.split("/")[-1]
		
		policyJson = runCmd(f"gcloud kms keys get-iam-policy {keyName} --format=json 2>/dev/null")
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if "Decrypt" in role or "cryptoKeyEncrypterDecrypter" in role:
					members = binding.get("members", [])
					for member in members:
						if member.startswith("domain:"):
							findings.append({
								"resource": shortName,
								"project": project,
								"role": role,
								"member": member,
								"issue": f"Domain-wide decrypt access - entire domain can decrypt data"
							})
						elif "allUsers" in member or "allAuthenticatedUsers" in member:
							findings.append({
								"resource": shortName,
								"project": project,
								"role": role,
								"member": member,
								"issue": f"Public decrypt access via {member}"
							})
	return findings

# KMS-005: Check for keys accessible by external project service accounts
def testKeyCrossProjectAccess(project, keys):
	findings = []
	
	for key in keys:
		keyName   = key.get("name", "")
		shortName = keyName.split("/")[-1]
		
		policyJson = runCmd(f"gcloud kms keys get-iam-policy {keyName} --format=json 2>/dev/null")
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
						saEmail   = member.replace("serviceAccount:", "")
						saProject = saEmail.split("@")[1].split(".")[0]
						
						if saProject not in ["cloudservices", "developer", "system"] and saProject != project:
							findings.append({
								"resource": shortName,
								"project": project,
								"external_project": saProject,
								"role": role,
								"issue": f"Key accessible by external project {saProject} - lateral movement risk"
							})
	return findings

# KMS-006: Check for asymmetric signing keys with broad access
def testAsymmetricKeySignerPublic(project, keys):
	findings = []
	
	for key in keys:
		keyName   = key.get("name", "")
		shortName = keyName.split("/")[-1]
		purpose   = key.get("purpose", "")
		
		if purpose not in ["ASYMMETRIC_SIGN", "MAC"]:
			continue
		
		policyJson = runCmd(f"gcloud kms keys get-iam-policy {keyName} --format=json 2>/dev/null")
		if policyJson:
			policy      = json.loads(policyJson)
			signerCount = 0
			
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				if "Sign" in role or "signer" in role.lower():
					members      = binding.get("members", [])
					signerCount += len(members)
					
					for member in members:
						if "allUsers" in member or "allAuthenticatedUsers" in member:
							findings.append({
								"resource": shortName,
								"project": project,
								"purpose": purpose,
								"issue": f"Signing key has public signer access - anyone can sign content as your organization"
							})
			
			if signerCount > 10:
				findings.append({
					"resource": shortName,
					"project": project,
					"purpose": purpose,
					"signer_count": signerCount,
					"issue": f"Signing key has {signerCount} signers - review for least privilege"
				})
	return findings

# KMS-007: Check for keys with imported (externally generated) key material
def testKeyImportMaterial(project, keys):
	findings = []
	
	for key in keys:
		keyName   = key.get("name", "")
		shortName = keyName.split("/")[-1]
		
		importOnly = key.get("importOnly", False)
		
		if importOnly:
			findings.append({
				"resource": shortName,
				"project": project,
				"issue": "Key uses imported material - verify source security and import process integrity"
			})
	return findings

# KMS-008: Check if project with KMS keys is protected by VPC Service Controls
def testKeyVpcScMissing(project):
	findings = []
	
	perimetersJson = runCmd(
		f"gcloud access-context-manager perimeters list --format=json 2>/dev/null"
	)
	
	projectInPerimeter = False
	kmsProtected       = False
	
	if perimetersJson:
		try:
			perimeters = json.loads(perimetersJson)
			for perimeter in perimeters:
				resources          = perimeter.get("status", {}).get("resources", [])
				restrictedServices = perimeter.get("status", {}).get("restrictedServices", [])
				
				for resource in resources:
					if f"projects/{project}" in resource:
						projectInPerimeter = True
						if "cloudkms.googleapis.com" in restrictedServices:
							kmsProtected = True
						break
		except json.JSONDecodeError:
			pass
	
	if not projectInPerimeter:
		findings.append({
			"resource": project,
			"project": project,
			"issue": "Project not in VPC-SC perimeter - keys can be used from any network"
		})
	elif not kmsProtected:
		findings.append({
			"resource": project,
			"project": project,
			"issue": "KMS not in VPC-SC restricted services - keys can be used from outside perimeter"
		})
	
	return findings

# KMS-009: Check for keys with short destruction schedule (easy to destroy)
def testKeyDestroyNoProtection(project, keys):
	findings = []
	
	for key in keys:
		keyName   = key.get("name", "")
		shortName = keyName.split("/")[-1]
		
		destroyScheduledDuration = key.get("destroyScheduledDuration", "86400s")
		
		try:
			durationSeconds = int(destroyScheduledDuration.rstrip('s'))
			durationDays    = durationSeconds / 86400
			
			if durationDays < 7:
				findings.append({
					"resource": shortName,
					"project": project,
					"destruction_window_days": durationDays,
					"issue": f"Key can be permanently destroyed in {durationDays:.1f} days - extend to prevent malicious destruction"
				})
		except (ValueError, AttributeError):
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

# Main entry point
def main():
	parser = argparse.ArgumentParser(
		description="GCP Cloud KMS Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python kms_security.py --project my-project
  python kms_security.py --project my-project --test key_rotation_disabled
  python kms_security.py --list-tests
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

		locationsJson = runCmd(f"gcloud kms locations list --project={project} --format=json 2>/dev/null")
		locations     = json.loads(locationsJson) if locationsJson else []
		
		allKeyrings = []
		allKeys     = []
		
		for loc in locations:
			locationId = loc.get("locationId", "")
			
			keyringsJson = runCmd(f"gcloud kms keyrings list --location={locationId} --project={project} --format=json 2>/dev/null")
			keyrings     = json.loads(keyringsJson) if keyringsJson else []
			allKeyrings.extend(keyrings)
			
			for keyring in keyrings:
				keyringName = keyring.get("name", "")
				keysJson    = runCmd(f"gcloud kms keys list --keyring={keyringName} --format=json 2>/dev/null")
				keys        = json.loads(keysJson) if keysJson else []
				allKeys.extend(keys)
		
		print(f"  Found {len(allKeyrings)} keyring(s)")
		print(f"  Found {len(allKeys)} key(s)")

		if not allKeys and not allKeyrings:
			print("  No KMS resources to scan")
			continue

		testFunctions = {
			"key_public_access": (testKeyPublicAccess, [project, allKeys]),
			"key_algorithm_weak": (testKeyAlgorithmWeak, [project, allKeys]),
			"admin_encrypter_separation": (testAdminEncrypterSeparation, [project, allKeys]),
			"key_decrypter_permissions": (testKeyDecrypterPermissions, [project, allKeys]),
			"key_cross_project_access": (testKeyCrossProjectAccess, [project, allKeys]),
			"asymmetric_key_signer_public": (testAsymmetricKeySignerPublic, [project, allKeys]),
			"key_import_material": (testKeyImportMaterial, [project, allKeys]),
			"key_vpc_sc_missing": (testKeyVpcScMissing, [project]),
			"key_destroy_no_protection": (testKeyDestroyNoProtection, [project, allKeys]),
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
