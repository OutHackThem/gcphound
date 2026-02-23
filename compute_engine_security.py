#!/usr/bin/env python3

import argparse
import csv
import json
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# Optional progress bar - falls back to no-op if tqdm not installed
try:
	from tqdm import tqdm
except ImportError:
	def tqdm(iterable, **kwargs):
		return iterable
	tqdm.write = print

TESTS = {
	"vm_public_ip": {
		"id": "CE-001",
		"name": "VM Public IP Check",
		"description": "Check for VMs with external/public IP addresses",
		"severity": "MEDIUM",
		"cis_benchmark": "4.9",
		"risk_reason": "VMs with public IPs are directly accessible from the internet, increasing attack surface and potential for unauthorized access"
	},
	"vm_default_service_account": {
		"id": "CE-002",
		"name": "VM Default Service Account",
		"description": "Check for VMs using default compute service account",
		"severity": "HIGH",
		"cis_benchmark": "4.1",
		"risk_reason": "Default service accounts have overly broad permissions (Editor role), violating least privilege principle and enabling potential lateral movement"
	},
	"vm_serial_port_enabled": {
		"id": "CE-003",
		"name": "VM Serial Port Access",
		"description": "Check for VMs with serial port access enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "4.5",
		"risk_reason": "Serial port access bypasses normal authentication mechanisms and can be used for unauthorized console access to VMs"
	},
	"vm_os_login_disabled": {
		"id": "CE-004",
		"name": "VM OS Login Disabled",
		"description": "Check for VMs without OS Login enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "4.4",
		"risk_reason": "Without OS Login, SSH key management is manual and decentralized, making it harder to enforce access controls and audit access"
	},
	"vm_shielded_disabled": {
		"id": "CE-005",
		"name": "VM Shielded VM Disabled",
		"description": "Check for VMs without Shielded VM features enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "4.8",
		"risk_reason": "Shielded VMs protect against rootkits, bootkits, and unauthorized firmware. Without it, VMs are vulnerable to boot-level attacks"
	},
	"vm_ip_forwarding_enabled": {
		"id": "CE-006",
		"name": "VM IP Forwarding Enabled",
		"description": "Check for VMs with IP forwarding enabled",
		"severity": "LOW",
		"cis_benchmark": "4.6",
		"risk_reason": "IP forwarding allows VMs to act as routers, potentially enabling network traffic interception or bypassing security controls"
	},
	"disk_not_encrypted_cmek": {
		"id": "CE-007",
		"name": "Disk CMEK Encryption",
		"description": "Check for disks not encrypted with CMEK",
		"severity": "MEDIUM",
		"cis_benchmark": "4.7",
		"risk_reason": "Without CMEK, encryption keys are managed by Google. CMEK provides control over key lifecycle, rotation, and access for compliance requirements"
	},
	"snapshot_not_encrypted": {
		"id": "CE-008",
		"name": "Snapshot Encryption",
		"description": "Check for snapshots without CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Unencrypted snapshots or Google-managed encryption may not meet compliance requirements for data-at-rest protection"
	},
	"vm_project_wide_ssh_keys": {
		"id": "CE-009",
		"name": "Project-Wide SSH Keys",
		"description": "Check for VMs allowing project-wide SSH keys",
		"severity": "MEDIUM",
		"cis_benchmark": "4.3",
		"risk_reason": "Project-wide SSH keys grant access to all VMs in the project, violating least privilege. A single compromised key affects all instances"
	},
	"vm_confidential_computing_disabled": {
		"id": "CE-010",
		"name": "Confidential Computing",
		"description": "Check for VMs without Confidential Computing",
		"severity": "LOW",
		"cis_benchmark": "N/A",
		"risk_reason": "Confidential Computing encrypts data in-use with hardware-based encryption. Without it, data in memory could be exposed"
	}
}

TEST_DEPENDENCIES = {
	"vm_public_ip": {"instances"},
	"vm_default_service_account": {"instances"},
	"vm_serial_port_enabled": {"instances"},
	"vm_os_login_disabled": {"instances"},
	"vm_shielded_disabled": {"instances"},
	"vm_ip_forwarding_enabled": {"instances"},
	"disk_not_encrypted_cmek": {"disks"},
	"snapshot_not_encrypted": {"snapshots"},
	"vm_project_wide_ssh_keys": {"instances"},
	"vm_confidential_computing_disabled": {"instances"},
}


def runCmdRaw(cmdArgs, timeout=60):
	try:
		result = subprocess.run(cmdArgs, capture_output=True, text=True, timeout=timeout)
	except subprocess.TimeoutExpired:
		return None, f"Timeout after {timeout}s: {' '.join(cmdArgs)}"
	except Exception as err:
		return None, f"Command failed: {' '.join(cmdArgs)} | {err}"

	if result.returncode != 0:
		stderr = (result.stderr or "").strip()
		return None, f"Exit {result.returncode}: {' '.join(cmdArgs)} | {stderr}"

	return (result.stdout or "").strip(), None


def runCmdJson(cmdArgs, expect="list", timeout=60, errors=None, label=""):
	defaultValue = [] if expect == "list" else {}
	output, err = runCmdRaw(cmdArgs, timeout=timeout)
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


def runCmdJsonWithSpinner(cmdArgs, expect="list", timeout=60, errors=None, label="", showProgress=True):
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
		if showProgress:
			print(f"      {label} started")
		thread.join()
		if showProgress:
			elapsed = time.time() - start
			print(f"      {label} done in {elapsed:.1f}s")

	return result["data"]


# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP COMPUTE ENGINE SECURITY SCANNER")
	print(f"Scan Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
	print("=" * 70)


# Print all tests that will be executed
def printTests():
	print("\nTESTS TO BE EXECUTED:")
	print("-" * 70)
	for testKey, testInfo in TESTS.items():
		print(f"  [{testInfo['id']}] {testInfo['name']}")
		print(f"\t\t Severity: {testInfo['severity']} | CIS: {testInfo['cis_benchmark']}")
		print(f"\t\t {testInfo['description']}")
		print()
	print("-" * 70)


# Get list of projects to scan
def getProjects(specificProject=None):
	if specificProject:
		return [specificProject]
	projectsOutput, _ = runCmdRaw(["gcloud", "projects", "list", "--format=value(projectId)"])
	if not projectsOutput:
		return []
	return projectsOutput.strip().split("\n")


def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


def collectComputeAssets(ctx, neededDeps, workers):
	project = ctx["project"]
	errors = ctx["errors"]
	steps = []

	if "instances" in neededDeps:
		steps.append(("instances", ["gcloud", "compute", "instances", "list", f"--project={project}", "--format=json"], "compute.instances.list"))
	if "disks" in neededDeps:
		steps.append(("disks", ["gcloud", "compute", "disks", "list", f"--project={project}", "--format=json"], "compute.disks.list"))
	if "snapshots" in neededDeps:
		steps.append(("snapshots", ["gcloud", "compute", "snapshots", "list", f"--project={project}", "--format=json"], "compute.snapshots.list"))

	if not steps:
		return

	if workers <= 1:
		for key, cmdArgs, label in tqdm(steps, desc="    Core collection", unit="step", leave=False):
			ctx[key] = runCmdJsonWithSpinner(
				cmdArgs,
				expect="list",
				errors=errors,
				label=label,
			)
		return

	def fetch(key, cmdArgs, label):
		return key, runCmdJson(cmdArgs, expect="list", errors=errors, label=label)

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {executor.submit(fetch, key, cmdArgs, label): key for key, cmdArgs, label in steps}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Core collection", unit="step", leave=False):
			key, data = future.result()
			ctx[key] = data


# CE-001: Check for VMs with external/public IP addresses
def evaluateVmPublicIp(ctx):
	findings = []
	for instance in ctx["instances"]:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		for interface in instance.get("networkInterfaces", []):
			for accessConfig in interface.get("accessConfigs", []):
				natIp = accessConfig.get("natIP")
				if natIp:
					findings.append({
						"resource": name,
						"zone": zone,
						"project": ctx["project"],
						"external_ip": natIp,
						"issue": "VM has external IP address",
					})
	return findings


# CE-002: Check for VMs using default compute service account
def evaluateVmDefaultServiceAccount(ctx):
	findings = []
	defaultSuffix = "-compute@developer.gserviceaccount.com"
	for instance in ctx["instances"]:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		for serviceAccount in instance.get("serviceAccounts", []):
			email = serviceAccount.get("email", "")
			if defaultSuffix in email:
				findings.append({
					"resource": name,
					"zone": zone,
					"project": ctx["project"],
					"service_account": email,
					"issue": "VM using default compute service account",
				})
	return findings


# CE-003: Check for VMs with serial port access enabled
def evaluateVmSerialPortEnabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		metadata = instance.get("metadata", {}).get("items", [])
		for item in metadata:
			if item.get("key") == "serial-port-enable" and item.get("value", "").lower() == "true":
				findings.append({
					"resource": name,
					"zone": zone,
					"project": ctx["project"],
					"issue": "Serial port access is enabled",
				})
	return findings


# CE-004: Check for VMs without OS Login enabled
def evaluateVmOsLoginDisabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		osLoginEnabled = False
		for item in instance.get("metadata", {}).get("items", []):
			if item.get("key") == "enable-oslogin" and item.get("value", "").lower() == "true":
				osLoginEnabled = True
				break
		if not osLoginEnabled:
			findings.append({
				"resource": name,
				"zone": zone,
				"project": ctx["project"],
				"issue": "OS Login is not enabled",
			})
	return findings


# CE-005: Check for VMs without Shielded VM features enabled
def evaluateVmShieldedDisabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		shieldedConfig = instance.get("shieldedInstanceConfig", {})
		issues = []
		if not shieldedConfig.get("enableVtpm", False):
			issues.append("vTPM disabled")
		if not shieldedConfig.get("enableIntegrityMonitoring", False):
			issues.append("Integrity Monitoring disabled")
		if not shieldedConfig.get("enableSecureBoot", False):
			issues.append("Secure Boot disabled")
		if issues:
			findings.append({
				"resource": name,
				"zone": zone,
				"project": ctx["project"],
				"issue": ", ".join(issues),
			})
	return findings


# CE-006: Check for VMs with IP forwarding enabled
def evaluateVmIpForwardingEnabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		if instance.get("canIpForward", False):
			findings.append({
				"resource": instance.get("name", ""),
				"zone": instance.get("zone", "").split("/")[-1],
				"project": ctx["project"],
				"issue": "IP forwarding is enabled",
			})
	return findings


# CE-007: Check for disks not encrypted with CMEK
def evaluateDiskNotEncryptedCmek(ctx):
	findings = []
	for disk in ctx["disks"]:
		name = disk.get("name", "")
		zone = disk.get("zone", "").split("/")[-1] if disk.get("zone") else "regional"
		encryption = disk.get("diskEncryptionKey", {})
		if not encryption.get("kmsKeyName"):
			findings.append({
				"resource": name,
				"zone": zone,
				"project": ctx["project"],
				"issue": "Disk not encrypted with CMEK (using Google-managed keys)",
			})
	return findings


# CE-008: Check for snapshots without CMEK encryption
def evaluateSnapshotNotEncrypted(ctx):
	findings = []
	for snapshot in ctx["snapshots"]:
		encryption = snapshot.get("snapshotEncryptionKey", {})
		if not encryption.get("kmsKeyName"):
			findings.append({
				"resource": snapshot.get("name", ""),
				"project": ctx["project"],
				"issue": "Snapshot not encrypted with CMEK",
			})
	return findings


# CE-009: Check for VMs allowing project-wide SSH keys
def evaluateVmProjectWideSshKeys(ctx):
	findings = []
	for instance in ctx["instances"]:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		blockProjectKeys = False
		for item in instance.get("metadata", {}).get("items", []):
			if item.get("key") == "block-project-ssh-keys" and item.get("value", "").lower() == "true":
				blockProjectKeys = True
				break
		if not blockProjectKeys:
			findings.append({
				"resource": name,
				"zone": zone,
				"project": ctx["project"],
				"issue": "Project-wide SSH keys are allowed",
			})
	return findings


# CE-010: Check for VMs without Confidential Computing
def evaluateVmConfidentialComputingDisabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		confidentialConfig = instance.get("confidentialInstanceConfig", {})
		if not confidentialConfig.get("enableConfidentialCompute", False):
			findings.append({
				"resource": instance.get("name", ""),
				"zone": instance.get("zone", "").split("/")[-1],
				"project": ctx["project"],
				"issue": "Confidential Computing is not enabled",
			})
	return findings


TEST_EVALUATORS = {
	"vm_public_ip": evaluateVmPublicIp,
	"vm_default_service_account": evaluateVmDefaultServiceAccount,
	"vm_serial_port_enabled": evaluateVmSerialPortEnabled,
	"vm_os_login_disabled": evaluateVmOsLoginDisabled,
	"vm_shielded_disabled": evaluateVmShieldedDisabled,
	"vm_ip_forwarding_enabled": evaluateVmIpForwardingEnabled,
	"disk_not_encrypted_cmek": evaluateDiskNotEncryptedCmek,
	"snapshot_not_encrypted": evaluateSnapshotNotEncrypted,
	"vm_project_wide_ssh_keys": evaluateVmProjectWideSshKeys,
	"vm_confidential_computing_disabled": evaluateVmConfidentialComputingDisabled,
}


def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"instances": [],
		"disks": [],
		"snapshots": [],
		"errors": [],
		"profile": {},
	}
	deps = getTestDependencies(selectedTests)
	start = time.time()
	collectComputeAssets(ctx, deps, args.workers)
	ctx["profile"]["assets_collection_s"] = time.time() - start
	return ctx


def runEvaluator(testKey, ctx):
	evaluator = TEST_EVALUATORS[testKey]
	return evaluator(ctx)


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
				"zone": finding.get("zone", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", "project", "resource", "zone", "issue", "risk_reason"]
		with open(csvFile, "w", newline="") as fileObj:
			writer = csv.DictWriter(fileObj, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
		return len(csvRows)
	return 0


def main():
	parser = argparse.ArgumentParser(
		description="GCP Compute Engine Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python compute_engine_security.py --project my-project
  python compute_engine_security.py --project my-project --test vm_public_ip
  python compute_engine_security.py --csv results.csv
  python compute_engine_security.py --list-tests
		"""
	)
	parser.add_argument("--project", help="Specific GCP project ID to scan")
	parser.add_argument("--test", help="Run specific test only (e.g., vm_public_ip)")
	parser.add_argument("--list-tests", action="store_true", help="List all available tests")
	parser.add_argument("--output", choices=["text", "json"], default="text", help="Output format")
	parser.add_argument("--csv", help="Save results to CSV file (e.g., results.csv)")
	parser.add_argument("--workers", type=int, default=4, help="Max concurrent gcloud collectors (default: 4)")
	parser.add_argument("--profile", action="store_true", help="Print phase timing breakdown")
	args = parser.parse_args()

	if args.list_tests:
		printTests()
		return
	if args.workers < 1:
		print("ERROR: --workers must be >= 1")
		return
	if args.test and args.test not in TESTS:
		print(f"ERROR: Unknown test: {args.test}")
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
		"findings": {},
	}
	selectedTests = [key for key in TESTS if not args.test or args.test == key]

	for project in projects:
		print(f"\n{'=' * 70}")
		print(f"PROJECT: {project} | Compute Engine Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['instances'])} VM instance(s)")
		print(f"  Found {len(ctx['disks'])} disk(s)")
		print(f"  Found {len(ctx['snapshots'])} snapshot(s)")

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
				print(f"\t  PASS: No issues found")

			if args.profile:
				print(f"\t  eval_time={elapsed:.2f}s")

			if testKey not in allResults["findings"]:
				allResults["findings"][testKey] = []
			allResults["findings"][testKey].extend(findings)

		if args.profile:
			print("\n  Collection Profile:")
			for phase, duration in ctx["profile"].items():
				print(f"    - {phase}: {duration:.2f}s")

		if ctx["errors"] and args.profile:
			print("\n  Collector Warnings:")
			for err in ctx["errors"][:10]:
				print(f"    - {err}")
			if len(ctx["errors"]) > 10:
				print(f"    - ... {len(ctx['errors']) - 10} more")

	print("\n" + "=" * 70)
	print("SCAN SUMMARY")
	print("=" * 70)

	totalFindings = sum(len(items) for items in allResults["findings"].values())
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
