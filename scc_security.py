#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

TESTS = {
	"scc_critical_findings": {
		"id": "SCC-001",
		"name": "Active Critical Findings",
		"description": "List active critical severity findings from SCC",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Critical findings represent actively exploitable vulnerabilities - RCE, privilege escalation, data exposure"
	},
	"scc_high_findings": {
		"id": "SCC-002",
		"name": "Active High Findings",
		"description": "List active high severity findings from SCC",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: High severity findings indicate significant attack vectors - misconfigs, exposed services, weak auth"
	},
	"scc_vulnerability_findings": {
		"id": "SCC-003",
		"name": "Active Vulnerability Findings",
		"description": "List active vulnerability class findings (CVEs, software vulnerabilities)",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Known CVEs and software vulnerabilities with public exploits available for immediate compromise"
	},
	"scc_public_resource_findings": {
		"id": "SCC-004",
		"name": "Public Resource Exposure",
		"description": "List findings related to publicly exposed resources",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Publicly accessible resources allow unauthenticated access - data theft, service abuse, lateral movement"
	},
	"scc_iam_findings": {
		"id": "SCC-005",
		"name": "IAM Misconfiguration Findings",
		"description": "List IAM-related findings including overprivileged accounts and toxic combinations",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: IAM misconfigs enable privilege escalation, lateral movement, and persistent access via compromised identities"
	},
	"scc_cryptomining_malware": {
		"id": "SCC-006",
		"name": "Cryptomining and Malware Findings",
		"description": "List active cryptomining or malware detection findings",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Active compromise detected - attacker already has execution in environment, immediate incident response required"
	},
	"scc_data_exfiltration_findings": {
		"id": "SCC-007",
		"name": "Data Exfiltration Findings",
		"description": "List findings related to potential data exfiltration or unusual data access",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Data exfiltration in progress or completed - indicates active breach with data leaving organization"
	},
	"scc_service_account_key_findings": {
		"id": "SCC-008",
		"name": "Service Account Key Findings",
		"description": "List findings related to exposed or leaked service account keys",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Exposed SA keys provide direct API access - attacker can impersonate service account for full resource access"
	},
	"scc_network_findings": {
		"id": "SCC-009",
		"name": "Network Security Findings",
		"description": "List network-related security findings (open ports, firewall issues)",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Network exposure allows direct attack paths - port scanning, service exploitation, network pivoting"
	},
	"scc_attack_path_findings": {
		"id": "SCC-010",
		"name": "Attack Path Findings",
		"description": "List attack path simulation findings showing exploitable paths",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Identified attack paths show how attacker can chain vulnerabilities to reach high-value targets"
	}
}

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP SECURITY COMMAND CENTER SCANNER")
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

# Get organization ID
def getOrganization():
	orgOutput = runCmd("gcloud organizations list --format='value(ID)' --limit=1")
	return orgOutput if orgOutput else None

# Get list of projects to scan
def getProjects(specificProject=None):
	if specificProject:
		return [specificProject]
	projectsOutput = runCmd("gcloud projects list --format='value(projectId)'")
	if not projectsOutput:
		return []
	return projectsOutput.strip().split("\n")

# Parse SCC finding structure
def parseSccFinding(findingData):
	finding = findingData.get("finding", {})
	return {
		"name":          finding.get("name", ""),
		"finding_id":    finding.get("name", "").split("/")[-1],
		"category":      finding.get("category", ""),
		"resource_name": finding.get("resourceName", ""),
		"severity":      finding.get("severity", ""),
		"state":         finding.get("state", ""),
		"finding_class": finding.get("findingClass", ""),
		"description":   finding.get("description", ""),
		"external_uri":  finding.get("externalUri", ""),
	}

# SCC-001: List active critical severity findings
def testSccCriticalFindings(orgId):
	findings = []

	criticalJson = runCmd(
		f"gcloud scc findings list {orgId} "
		f'--filter="state=\\"ACTIVE\\" AND severity=\\"CRITICAL\\"" '
		f"--format=json --limit=50 2>/dev/null"
	)

	if criticalJson:
		criticalFindings = json.loads(criticalJson)
		for f in criticalFindings:
			parsed = parseSccFinding(f)
			findings.append({
				"resource": parsed["resource_name"],
				"resource_id": parsed["name"],
				"finding_id": parsed["finding_id"],
				"category": parsed["category"],
				"finding_class": parsed["finding_class"],
				"organization": orgId,
				"issue": f"CRITICAL: {parsed['category']} - {parsed['description'][:100]}" if parsed['description'] else f"CRITICAL: {parsed['category']}"
			})
	return findings

# SCC-002: List active high severity findings
def testSccHighFindings(orgId):
	findings = []

	highJson = runCmd(
		f"gcloud scc findings list {orgId} "
		f'--filter="state=\\"ACTIVE\\" AND severity=\\"HIGH\\"" '
		f"--format=json --limit=50 2>/dev/null"
	)

	if highJson:
		highFindings = json.loads(highJson)
		for f in highFindings:
			parsed = parseSccFinding(f)
			findings.append({
				"resource": parsed["resource_name"],
				"resource_id": parsed["name"],
				"finding_id": parsed["finding_id"],
				"category": parsed["category"],
				"finding_class": parsed["finding_class"],
				"organization": orgId,
				"issue": f"HIGH: {parsed['category']} - {parsed['description'][:100]}" if parsed['description'] else f"HIGH: {parsed['category']}"
			})
	return findings

# SCC-003: List active vulnerability class findings
def testSccVulnerabilityFindings(orgId):
	findings = []

	vulnJson = runCmd(
		f"gcloud scc findings list {orgId} "
		f'--filter="state=\\"ACTIVE\\" AND findingClass=\\"VULNERABILITY\\"" '
		f"--format=json --limit=50 2>/dev/null"
	)

	if vulnJson:
		vulnFindings = json.loads(vulnJson)
		for f in vulnFindings:
			parsed = parseSccFinding(f)
			findings.append({
				"resource": parsed["resource_name"],
				"resource_id": parsed["name"],
				"finding_id": parsed["finding_id"],
				"category": parsed["category"],
				"vulnerability_severity": parsed["severity"],
				"external_uri": parsed["external_uri"],
				"organization": orgId,
				"issue": f"VULNERABILITY: {parsed['category']} ({parsed['severity']})"
			})
	return findings

# SCC-004: List findings for publicly exposed resources
def testSccPublicResourceFindings(orgId):
	findings = []

	publicCategories = [
		"PUBLIC_BUCKET_ACL",
		"PUBLIC_COMPUTE_IMAGE",
		"PUBLIC_DATASET",
		"PUBLIC_IP_ADDRESS",
		"PUBLIC_LOG_BUCKET",
		"PUBLIC_SQL_INSTANCE",
		"OPEN_FIREWALL",
		"OPEN_SSH_PORT",
		"OPEN_RDP_PORT",
	]

	for category in publicCategories:
		catJson = runCmd(
			f"gcloud scc findings list {orgId} "
			f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
			f"--format=json --limit=20 2>/dev/null"
		)

		if catJson:
			catFindings = json.loads(catJson)
			for f in catFindings:
				parsed = parseSccFinding(f)
				findings.append({
					"resource": parsed["resource_name"],
					"resource_id": parsed["name"],
					"finding_id": parsed["finding_id"],
					"category": parsed["category"],
					"organization": orgId,
					"issue": f"PUBLIC EXPOSURE: {parsed['category']} - resource publicly accessible"
				})
	return findings

# SCC-005: List IAM-related findings
def testSccIamFindings(orgId):
	findings = []

	iamCategories = [
		"ADMIN_SERVICE_ACCOUNT",
		"OVER_PRIVILEGED_SERVICE_ACCOUNT",
		"OVER_PRIVILEGED_ACCOUNT",
		"SERVICE_ACCOUNT_KEY_NOT_ROTATED",
		"USER_MANAGED_SERVICE_ACCOUNT_KEY",
		"PRIMITIVE_ROLES_USED",
		"KMS_KEY_NOT_ROTATED",
		"MFA_NOT_ENFORCED",
	]

	for category in iamCategories:
		catJson = runCmd(
			f"gcloud scc findings list {orgId} "
			f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
			f"--format=json --limit=20 2>/dev/null"
		)

		if catJson:
			catFindings = json.loads(catJson)
			for f in catFindings:
				parsed = parseSccFinding(f)
				findings.append({
					"resource": parsed["resource_name"],
					"resource_id": parsed["name"],
					"finding_id": parsed["finding_id"],
					"category": parsed["category"],
					"organization": orgId,
					"issue": f"IAM RISK: {parsed['category']} - privilege escalation vector"
				})
	return findings

# SCC-006: List active cryptomining or malware findings
def testSccCryptominingMalware(orgId):
	findings = []

	threatCategories = [
		"CRYPTOMINING_POOL",
		"MALWARE",
		"BACKDOOR",
		"SUSPICIOUS_BINARY",
		"REVERSE_SHELL",
		"EXECUTION_IN_CONTAINER",
	]

	for category in threatCategories:
		catJson = runCmd(
			f"gcloud scc findings list {orgId} "
			f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
			f"--format=json --limit=20 2>/dev/null"
		)

		if catJson:
			catFindings = json.loads(catJson)
			for f in catFindings:
				parsed = parseSccFinding(f)
				findings.append({
					"resource": parsed["resource_name"],
					"resource_id": parsed["name"],
					"finding_id": parsed["finding_id"],
					"category": parsed["category"],
					"organization": orgId,
					"issue": f"ACTIVE THREAT: {parsed['category']} - immediate response required"
				})
	return findings

# SCC-007: List data exfiltration findings
def testSccDataExfiltrationFindings(orgId):
	findings = []

	exfilCategories = [
		"DATA_EXFILTRATION",
		"EXFILTRATION_TO_EXTERNAL_IP",
		"UNUSUAL_DATA_ACCESS",
		"ANOMALOUS_ACCESS",
	]

	for category in exfilCategories:
		catJson = runCmd(
			f"gcloud scc findings list {orgId} "
			f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
			f"--format=json --limit=20 2>/dev/null"
		)

		if catJson:
			catFindings = json.loads(catJson)
			for f in catFindings:
				parsed = parseSccFinding(f)
				findings.append({
					"resource": parsed["resource_name"],
					"resource_id": parsed["name"],
					"finding_id": parsed["finding_id"],
					"category": parsed["category"],
					"organization": orgId,
					"issue": f"DATA EXFILTRATION: {parsed['category']} - active data breach"
				})
	return findings

# SCC-008: List exposed or leaked service account key findings
def testSccServiceAccountKeyFindings(orgId):
	findings = []

	saKeyCategories = [
		"SERVICE_ACCOUNT_KEY_EXPOSED",
		"LEAKED_CREDENTIALS",
		"CREDENTIALS_LEAKED",
		"API_KEY_LEAKED",
	]

	for category in saKeyCategories:
		catJson = runCmd(
			f"gcloud scc findings list {orgId} "
			f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
			f"--format=json --limit=20 2>/dev/null"
		)

		if catJson:
			catFindings = json.loads(catJson)
			for f in catFindings:
				parsed = parseSccFinding(f)
				findings.append({
					"resource": parsed["resource_name"],
					"resource_id": parsed["name"],
					"finding_id": parsed["finding_id"],
					"category": parsed["category"],
					"organization": orgId,
					"issue": f"CREDENTIAL EXPOSURE: {parsed['category']} - rotate immediately"
				})
	return findings

# SCC-009: List network-related security findings
def testSccNetworkFindings(orgId):
	findings = []

	networkCategories = [
		"OPEN_FIREWALL",
		"OPEN_SSH_PORT",
		"OPEN_RDP_PORT",
		"OPEN_DATABASE_PORT",
		"FLOW_LOGS_DISABLED",
		"VPC_FLOW_LOGS_SETTINGS_NOT_RECOMMENDED",
		"SSL_NOT_ENFORCED",
		"WEAK_SSL_POLICY",
	]

	for category in networkCategories:
		catJson = runCmd(
			f"gcloud scc findings list {orgId} "
			f'--filter="state=\\"ACTIVE\\" AND category=\\"{category}\\"" '
			f"--format=json --limit=20 2>/dev/null"
		)

		if catJson:
			catFindings = json.loads(catJson)
			for f in catFindings:
				parsed = parseSccFinding(f)
				findings.append({
					"resource": parsed["resource_name"],
					"resource_id": parsed["name"],
					"finding_id": parsed["finding_id"],
					"category": parsed["category"],
					"organization": orgId,
					"issue": f"NETWORK EXPOSURE: {parsed['category']} - attack surface"
				})
	return findings

# SCC-010: List attack path simulation findings
def testSccAttackPathFindings(orgId):
	findings = []

	attackJson = runCmd(
		f"gcloud scc findings list {orgId} "
		f'--filter="state=\\"ACTIVE\\" AND findingClass=\\"TOXIC_COMBINATION\\"" '
		f"--format=json --limit=20 2>/dev/null"
	)

	if attackJson:
		attackFindings = json.loads(attackJson)
		for f in attackFindings:
			parsed = parseSccFinding(f)
			findings.append({
				"resource": parsed["resource_name"],
				"resource_id": parsed["name"],
				"finding_id": parsed["finding_id"],
				"category": parsed["category"],
				"organization": orgId,
				"issue": f"ATTACK PATH: {parsed['category']} - chained exploitation possible"
			})

	threatJson = runCmd(
		f"gcloud scc findings list {orgId} "
		f'--filter="state=\\"ACTIVE\\" AND findingClass=\\"THREAT\\"" '
		f"--format=json --limit=20 2>/dev/null"
	)

	if threatJson:
		threatFindings = json.loads(threatJson)
		for f in threatFindings:
			parsed = parseSccFinding(f)
			findings.append({
				"resource": parsed["resource_name"],
				"resource_id": parsed["name"],
				"finding_id": parsed["finding_id"],
				"category": parsed["category"],
				"organization": orgId,
				"issue": f"THREAT DETECTED: {parsed['category']} - active threat"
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
				"organization": finding.get("organization", ""),
				"resource": finding.get("resource", ""),
				"resource_id": finding.get("resource_id", ""),
				"finding_id": finding.get("finding_id", ""),
				"category": finding.get("category", ""),
				"finding_class": finding.get("finding_class", ""),
				"external_uri": finding.get("external_uri", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark",
					  "organization", "resource", "resource_id", "finding_id", "category",
					  "finding_class", "external_uri", "issue", "risk_reason"]
		with open(csvFile, 'w', newline='') as f:
			writer = csv.DictWriter(f, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
	else:
		print(f"\n[+] No findings to save")

def main():
	parser = argparse.ArgumentParser(
		description="GCP Security Command Center Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python scc_security.py
  python scc_security.py --project my-project
  python scc_security.py --test scc_active_findings
  python scc_security.py --list-tests

Note: Most SCC tests require organization-level access.
		"""
	)
	parser.add_argument("--project", help="Specific GCP project ID for project-level tests")
	parser.add_argument("--organization", help="Organization ID (auto-detected if not provided)")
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

	orgId = args.organization or getOrganization()
	if not orgId:
		print("ERROR: Could not determine organization ID. Use --organization flag.")
		return

	print(f"\nScanning organization: {orgId}")

	projects = getProjects(args.project)
	if projects:
		print(f"Projects for project-level tests: {len(projects)}")

	allResults = {
		"scan_time": datetime.now().isoformat(),
		"organization": orgId,
		"findings": {}
	}

	print(f"\n{'='*70}")
	print(f"ORGANIZATION: {orgId}")
	print(f"{'='*70}")

	orgTests = {
		"scc_critical_findings":            (testSccCriticalFindings, [orgId]),
		"scc_high_findings":                (testSccHighFindings, [orgId]),
		"scc_vulnerability_findings":       (testSccVulnerabilityFindings, [orgId]),
		"scc_public_resource_findings":     (testSccPublicResourceFindings, [orgId]),
		"scc_iam_findings":                 (testSccIamFindings, [orgId]),
		"scc_cryptomining_malware":         (testSccCryptominingMalware, [orgId]),
		"scc_data_exfiltration_findings":   (testSccDataExfiltrationFindings, [orgId]),
		"scc_service_account_key_findings": (testSccServiceAccountKeyFindings, [orgId]),
		"scc_network_findings":             (testSccNetworkFindings, [orgId]),
		"scc_attack_path_findings":         (testSccAttackPathFindings, [orgId]),
	}

	for testKey, (testFunc, testArgs) in orgTests.items():
		if args.test and args.test != testKey:
			continue

		testInfo = TESTS[testKey]
		print(f"\n\t[{testInfo['id']}] Running: {testInfo['name']}...")

		findings = testFunc(*testArgs)

		if findings:
			print(f"\t  FAIL: {len(findings)} finding(s)")
			for f in findings:
				print(f"\t\t- {f.get('resource', 'N/A')}: {f.get('issue', '')}")
		else:
			print(f"\t  PASS: No issues found")

		if testKey not in allResults["findings"]:
			allResults["findings"][testKey] = []
		allResults["findings"][testKey].extend(findings)

	# Final Summary
	print("\n" + "=" * 70)
	print("SCAN SUMMARY")
	print("=" * 70)

	totalFindings = sum(len(f) for f in allResults["findings"].values())
	print(f"\nTotal Findings: {totalFindings}")
	print(f"Organization Scanned: {orgId}")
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
