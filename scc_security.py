#!/usr/bin/env python3

import argparse
import csv
import json
import subprocess
import sys
import threading
import time
from datetime import datetime

# Optional progress bar - falls back to no-op if tqdm not installed
try:
	from tqdm import tqdm
except ImportError:
	def tqdm(iterable, **kwargs):
		return iterable
	tqdm.write = print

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

TEST_DEPENDENCIES = {
	"scc_critical_findings": {"active_findings"},
	"scc_high_findings": {"active_findings"},
	"scc_vulnerability_findings": {"active_findings"},
	"scc_public_resource_findings": {"active_findings"},
	"scc_iam_findings": {"active_findings"},
	"scc_cryptomining_malware": {"active_findings"},
	"scc_data_exfiltration_findings": {"active_findings"},
	"scc_service_account_key_findings": {"active_findings"},
	"scc_network_findings": {"active_findings"},
	"scc_attack_path_findings": {"active_findings"},
}

PUBLIC_CATEGORIES = {
	"PUBLIC_BUCKET_ACL", "PUBLIC_COMPUTE_IMAGE", "PUBLIC_DATASET", "PUBLIC_IP_ADDRESS",
	"PUBLIC_LOG_BUCKET", "PUBLIC_SQL_INSTANCE", "OPEN_FIREWALL", "OPEN_SSH_PORT", "OPEN_RDP_PORT",
}

IAM_CATEGORIES = {
	"ADMIN_SERVICE_ACCOUNT", "OVER_PRIVILEGED_SERVICE_ACCOUNT", "OVER_PRIVILEGED_ACCOUNT",
	"SERVICE_ACCOUNT_KEY_NOT_ROTATED", "USER_MANAGED_SERVICE_ACCOUNT_KEY", "PRIMITIVE_ROLES_USED",
	"KMS_KEY_NOT_ROTATED", "MFA_NOT_ENFORCED",
}

THREAT_CATEGORIES = {
	"CRYPTOMINING_POOL", "MALWARE", "BACKDOOR", "SUSPICIOUS_BINARY", "REVERSE_SHELL", "EXECUTION_IN_CONTAINER",
}

EXFIL_CATEGORIES = {
	"DATA_EXFILTRATION", "EXFILTRATION_TO_EXTERNAL_IP", "UNUSUAL_DATA_ACCESS", "ANOMALOUS_ACCESS",
}

SA_KEY_CATEGORIES = {
	"SERVICE_ACCOUNT_KEY_EXPOSED", "LEAKED_CREDENTIALS", "CREDENTIALS_LEAKED", "API_KEY_LEAKED",
}

NETWORK_CATEGORIES = {
	"OPEN_FIREWALL", "OPEN_SSH_PORT", "OPEN_RDP_PORT", "OPEN_DATABASE_PORT", "FLOW_LOGS_DISABLED",
	"VPC_FLOW_LOGS_SETTINGS_NOT_RECOMMENDED", "SSL_NOT_ENFORCED", "WEAK_SSL_POLICY",
}

# Execute shell command and return output/error

def runCmdRaw(cmdArgs, timeout=90):
	start = time.time()
	cmdText = " ".join(cmdArgs)

	try:
		result = subprocess.run(cmdArgs, capture_output=True, text=True, timeout=timeout)
	except subprocess.TimeoutExpired:
		return None, f"Timeout after {timeout}s: {cmdText}", time.time() - start
	except Exception as err:
		return None, f"Command failed: {cmdText} | {err}", time.time() - start

	elapsed = time.time() - start
	if result.returncode != 0:
		stderr = (result.stderr or "").strip()
		return None, f"Exit {result.returncode}: {cmdText} | {stderr}", elapsed
	return (result.stdout or "").strip(), None, elapsed


def runCmdJson(cmdArgs, expect="list", timeout=90, errors=None, label="", profile=None):
	defaultValue = [] if expect == "list" else {}
	output, err, elapsed = runCmdRaw(cmdArgs, timeout=timeout)
	if profile is not None:
		profile.append({"label": label, "seconds": elapsed, "ok": err is None})
	if err:
		if errors is not None:
			errors.append(f"{label or 'command'}: {err}")
		return defaultValue
	if not output:
		return defaultValue
	try:
		parsed = json.loads(output)
	except json.JSONDecodeError as err:
		if errors is not None:
			errors.append(f"{label or 'command'}: invalid JSON ({err})")
		return defaultValue
	if expect == "list" and not isinstance(parsed, list):
		if errors is not None:
			errors.append(f"{label or 'command'}: expected list JSON")
		return defaultValue
	if expect == "dict" and not isinstance(parsed, dict):
		if errors is not None:
			errors.append(f"{label or 'command'}: expected dict JSON")
		return defaultValue
	return parsed


def runCmdJsonWithSpinner(cmdArgs, expect="list", timeout=90, errors=None, label="", profile=None, showProgress=True):
	defaultValue = [] if expect == "list" else {}
	result = {"data": defaultValue}
	isTty = sys.stdout.isatty()
	start = time.time()

	def worker():
		result["data"] = runCmdJson(
			cmdArgs,
			expect=expect,
			timeout=timeout,
			errors=errors,
			label=label,
			profile=profile,
		)

	thread = threading.Thread(target=worker, daemon=True)
	thread.start()

	if showProgress and isTty:
		frames = ["|", "/", "-", "\\"]
		frameIndex = 0
		while thread.is_alive():
			elapsed = time.time() - start
			print(f"\r      {label} ... {frames[frameIndex % len(frames)]} {elapsed:.1f}s", end="", flush=True)
			frameIndex += 1
			thread.join(0.1)
		thread.join()
		elapsed = time.time() - start
		print(f"\r      {label} done in {elapsed:.1f}s{' ' * 24}")
	else:
		print(f"      {label} started")
		thread.join()
		elapsed = time.time() - start
		print(f"      {label} done in {elapsed:.1f}s")

	return result["data"]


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
	for _, testInfo in TESTS.items():
		print(f"  [{testInfo['id']}] {testInfo['name']}")
		print(f"         Severity: {testInfo['severity']} | CIS: {testInfo['cis_benchmark']}")
		print(f"         {testInfo['description']}")
		print()
	print("-" * 70)


# Get organization ID

def getOrganization(errors=None, profile=None):
	output, err, elapsed = runCmdRaw(["gcloud", "organizations", "list", "--format=value(ID)", "--limit=1"])
	if profile is not None:
		profile.append({"label": "organizations.list", "seconds": elapsed, "ok": err is None})
	if err and errors is not None:
		errors.append(f"organizations.list: {err}")
	return output if output else None


# Get list of projects to scan

def getProjects(specificProject=None):
	if specificProject:
		return [specificProject]
	projectsOutput, _, _ = runCmdRaw(["gcloud", "projects", "list", "--format=value(projectId)"])
	if not projectsOutput:
		return []
	return projectsOutput.strip().split("\n")


# Parse SCC finding structure

def parseSccFinding(findingData):
	finding = findingData.get("finding", {})
	return {
		"name": finding.get("name", ""),
		"finding_id": finding.get("name", "").split("/")[-1],
		"category": finding.get("category", ""),
		"resource_name": finding.get("resourceName", ""),
		"severity": finding.get("severity", ""),
		"state": finding.get("state", ""),
		"finding_class": finding.get("findingClass", ""),
		"description": finding.get("description", ""),
		"external_uri": finding.get("externalUri", ""),
	}


def formatFinding(parsed, orgId, issue):
	return {
		"resource": parsed["resource_name"],
		"resource_id": parsed["name"],
		"finding_id": parsed["finding_id"],
		"category": parsed["category"],
		"finding_class": parsed["finding_class"],
		"external_uri": parsed["external_uri"],
		"organization": orgId,
		"issue": issue,
	}


# SCC-001

def evaluateSccCriticalFindings(ctx):
	findings = []
	for parsed in ctx["active_findings"]:
		if parsed["severity"] == "CRITICAL":
			desc = parsed["description"][:100] if parsed["description"] else ""
			issue = f"CRITICAL: {parsed['category']} - {desc}" if desc else f"CRITICAL: {parsed['category']}"
			findings.append(formatFinding(parsed, ctx["organization"], issue))
	return findings


# SCC-002

def evaluateSccHighFindings(ctx):
	findings = []
	for parsed in ctx["active_findings"]:
		if parsed["severity"] == "HIGH":
			desc = parsed["description"][:100] if parsed["description"] else ""
			issue = f"HIGH: {parsed['category']} - {desc}" if desc else f"HIGH: {parsed['category']}"
			findings.append(formatFinding(parsed, ctx["organization"], issue))
	return findings


# SCC-003

def evaluateSccVulnerabilityFindings(ctx):
	findings = []
	for parsed in ctx["active_findings"]:
		if parsed["finding_class"] == "VULNERABILITY":
			finding = formatFinding(parsed, ctx["organization"], f"VULNERABILITY: {parsed['category']} ({parsed['severity']})")
			finding["vulnerability_severity"] = parsed["severity"]
			findings.append(finding)
	return findings


# SCC-004

def evaluateSccPublicResourceFindings(ctx):
	findings = []
	for parsed in ctx["active_findings"]:
		if parsed["category"] in PUBLIC_CATEGORIES:
			findings.append(formatFinding(parsed, ctx["organization"], f"PUBLIC EXPOSURE: {parsed['category']} - resource publicly accessible"))
	return findings


# SCC-005

def evaluateSccIamFindings(ctx):
	findings = []
	for parsed in ctx["active_findings"]:
		if parsed["category"] in IAM_CATEGORIES:
			findings.append(formatFinding(parsed, ctx["organization"], f"IAM RISK: {parsed['category']} - privilege escalation vector"))
	return findings


# SCC-006

def evaluateSccCryptominingMalware(ctx):
	findings = []
	for parsed in ctx["active_findings"]:
		if parsed["category"] in THREAT_CATEGORIES:
			findings.append(formatFinding(parsed, ctx["organization"], f"ACTIVE THREAT: {parsed['category']} - immediate response required"))
	return findings


# SCC-007

def evaluateSccDataExfiltrationFindings(ctx):
	findings = []
	for parsed in ctx["active_findings"]:
		if parsed["category"] in EXFIL_CATEGORIES:
			findings.append(formatFinding(parsed, ctx["organization"], f"DATA EXFILTRATION: {parsed['category']} - active data breach"))
	return findings


# SCC-008

def evaluateSccServiceAccountKeyFindings(ctx):
	findings = []
	for parsed in ctx["active_findings"]:
		if parsed["category"] in SA_KEY_CATEGORIES:
			findings.append(formatFinding(parsed, ctx["organization"], f"CREDENTIAL EXPOSURE: {parsed['category']} - rotate immediately"))
	return findings


# SCC-009

def evaluateSccNetworkFindings(ctx):
	findings = []
	for parsed in ctx["active_findings"]:
		if parsed["category"] in NETWORK_CATEGORIES:
			findings.append(formatFinding(parsed, ctx["organization"], f"NETWORK EXPOSURE: {parsed['category']} - attack surface"))
	return findings


# SCC-010

def evaluateSccAttackPathFindings(ctx):
	findings = []
	for parsed in ctx["active_findings"]:
		if parsed["finding_class"] == "TOXIC_COMBINATION":
			findings.append(formatFinding(parsed, ctx["organization"], f"ATTACK PATH: {parsed['category']} - chained exploitation possible"))
		elif parsed["finding_class"] == "THREAT":
			findings.append(formatFinding(parsed, ctx["organization"], f"THREAT DETECTED: {parsed['category']} - active threat"))
	return findings


TEST_EVALUATORS = {
	"scc_critical_findings": evaluateSccCriticalFindings,
	"scc_high_findings": evaluateSccHighFindings,
	"scc_vulnerability_findings": evaluateSccVulnerabilityFindings,
	"scc_public_resource_findings": evaluateSccPublicResourceFindings,
	"scc_iam_findings": evaluateSccIamFindings,
	"scc_cryptomining_malware": evaluateSccCryptominingMalware,
	"scc_data_exfiltration_findings": evaluateSccDataExfiltrationFindings,
	"scc_service_account_key_findings": evaluateSccServiceAccountKeyFindings,
	"scc_network_findings": evaluateSccNetworkFindings,
	"scc_attack_path_findings": evaluateSccAttackPathFindings,
}


def collectActiveFindings(ctx):
	orgId = ctx["organization"]
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	data = runCmdJsonWithSpinner(
		[
			"gcloud", "scc", "findings", "list", orgId,
			"--filter=state=\"ACTIVE\"",
			"--format=json",
			f"--limit={ctx['max_findings']}",
		],
		expect="list",
		errors=errors,
		label="scc.findings.list.active",
		profile=profile,
	)
	ctx["active_findings"] = [parseSccFinding(item) for item in data]


def buildOrganizationContext(orgId, selectedTests, args):
	ctx = {
		"organization": orgId,
		"errors": [],
		"profile": {},
		"command_timings": [],
		"active_findings": [],
		"max_findings": args.max_findings,
	}
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))

	phaseNames = []
	if "active_findings" in deps:
		phaseNames.append("collect_active_findings")

	for phase in tqdm(phaseNames, desc="    Core collection", unit="step", leave=False):
		start = time.time()
		if phase == "collect_active_findings":
			collectActiveFindings(ctx)
			ctx["profile"]["active_findings_collection_s"] = time.time() - start

	return ctx


def runEvaluator(testKey, ctx):
	return TEST_EVALUATORS[testKey](ctx)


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
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", "organization", "resource", "resource_id", "finding_id", "category", "finding_class", "external_uri", "issue", "risk_reason"]
		with open(csvFile, "w", newline="") as fileObj:
			writer = csv.DictWriter(fileObj, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
		return len(csvRows)
	print("\n[+] No findings to save")
	return 0


def main():
	parser = argparse.ArgumentParser(
		description="GCP Security Command Center Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python scc_security.py
  python scc_security.py --project my-project
  python scc_security.py --test scc_critical_findings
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
	parser.add_argument("--max-findings", type=int, default=500, help="Max active SCC findings to collect once (default: 500)")
	parser.add_argument("--profile", action="store_true", help="Print phase timing breakdown")
	args = parser.parse_args()

	if args.list_tests:
		printTests()
		return
	if args.test and args.test not in TESTS:
		print(f"ERROR: Unknown test: {args.test}")
		return
	if args.max_findings < 1:
		print("ERROR: --max-findings must be >= 1")
		return

	printBanner()
	printTests()

	bootstrapErrors = []
	bootstrapProfile = []
	orgId = args.organization or getOrganization(errors=bootstrapErrors, profile=bootstrapProfile)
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
		"findings": {},
	}
	selectedTests = [key for key in TESTS if not args.test or args.test == key]

	print(f"\n{'=' * 70}")
	print(f"ORGANIZATION: {orgId} | Security Command Center")
	print(f"{'=' * 70}")

	ctx = buildOrganizationContext(orgId, selectedTests, args)
	ctx["errors"] = bootstrapErrors + ctx["errors"]
	ctx["command_timings"] = bootstrapProfile + ctx["command_timings"]
	print(f"  Collected {len(ctx['active_findings'])} active SCC finding(s)")

	for testKey in selectedTests:
		testInfo = TESTS[testKey]
		print(f"\n\t[{testInfo['id']}] Running: {testInfo['name']}...")
		start = time.time()
		findings = runEvaluator(testKey, ctx)
		elapsed = time.time() - start

		if findings:
			print(f"\t  FAIL: {len(findings)} finding(s)")
			for finding in findings:
				print(f"\t\t- {finding.get('resource', 'N/A')}: {finding.get('issue', '')}")
		else:
			print("\t  PASS: No issues found")

		if args.profile:
			print(f"\t  eval_time={elapsed:.2f}s")

		if testKey not in allResults["findings"]:
			allResults["findings"][testKey] = []
		allResults["findings"][testKey].extend(findings)

	if args.profile:
		print("\n  Collection Profile:")
		for phase, duration in ctx["profile"].items():
			print(f"    - {phase}: {duration:.2f}s")
		print("  Command Timings:")
		for item in sorted(ctx["command_timings"], key=lambda x: x["seconds"], reverse=True)[:10]:
			status = "ok" if item["ok"] else "fail"
			print(f"    - {item['label']}: {item['seconds']:.2f}s ({status})")
	if ctx["errors"] and args.profile:
		print("\n  Collector Warnings:")
		for err in ctx["errors"][:10]:
			print(f"    - {err}")
		if len(ctx["errors"]) > 10:
			print(f"    - ... {len(ctx['errors']) - 10} more")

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
