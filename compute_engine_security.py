#!/usr/bin/env python3

import json
import csv
import argparse
import subprocess
from datetime import datetime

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

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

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

# CE-001: Check for VMs with external/public IP addresses
def testVmPublicIp(project, instances):
	findings = []
	for instance in instances:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		
		for interface in instance.get("networkInterfaces", []):
			accessConfigs = interface.get("accessConfigs", [])
			for ac in accessConfigs:
				if ac.get("natIP"):
					findings.append({
						"resource": name,
						"zone": zone,
						"project": project,
						"external_ip": ac.get("natIP"),
						"issue": "VM has external IP address"
					})
	return findings

# CE-002: Check for VMs using default compute service account
def testVmDefaultServiceAccount(project, instances):
	findings      = []
	defaultSuffix = "-compute@developer.gserviceaccount.com"
	
	for instance in instances:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		
		for sa in instance.get("serviceAccounts", []):
			email = sa.get("email", "")
			if defaultSuffix in email:
				findings.append({
					"resource": name,
					"zone": zone,
					"project": project,
					"service_account": email,
					"issue": "VM using default compute service account"
				})
	return findings

# CE-003: Check for VMs with serial port access enabled
def testVmSerialPortEnabled(project, instances):
	findings = []
	for instance in instances:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		
		metadata = instance.get("metadata", {}).get("items", [])
		for item in metadata:
			if item.get("key") == "serial-port-enable" and item.get("value", "").lower() == "true":
				findings.append({
					"resource": name,
					"zone": zone,
					"project": project,
					"issue": "Serial port access is enabled"
				})
	return findings

# CE-004: Check for VMs without OS Login enabled
def testVmOsLoginDisabled(project, instances):
	findings = []
	for instance in instances:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		
		osLoginEnabled = False
		metadata       = instance.get("metadata", {}).get("items", [])
		for item in metadata:
			if item.get("key") == "enable-oslogin" and item.get("value", "").lower() == "true":
				osLoginEnabled = True
				break
		
		if not osLoginEnabled:
			findings.append({
				"resource": name,
				"zone": zone,
				"project": project,
				"issue": "OS Login is not enabled"
			})
	return findings

# CE-005: Check for VMs without Shielded VM features enabled
def testVmShieldedDisabled(project, instances):
	findings = []
	for instance in instances:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		
		shieldedConfig       = instance.get("shieldedInstanceConfig", {})
		vtpm                 = shieldedConfig.get("enableVtpm", False)
		integrityMonitoring  = shieldedConfig.get("enableIntegrityMonitoring", False)
		secureBoot           = shieldedConfig.get("enableSecureBoot", False)
		
		issues = []
		if not vtpm:
			issues.append("vTPM disabled")
		if not integrityMonitoring:
			issues.append("Integrity Monitoring disabled")
		if not secureBoot:
			issues.append("Secure Boot disabled")
		
		if issues:
			findings.append({
				"resource": name,
				"zone": zone,
				"project": project,
				"issue": ", ".join(issues)
			})
	return findings

# CE-006: Check for VMs with IP forwarding enabled
def testVmIpForwardingEnabled(project, instances):
	findings = []
	for instance in instances:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		
		if instance.get("canIpForward", False):
			findings.append({
				"resource": name,
				"zone": zone,
				"project": project,
				"issue": "IP forwarding is enabled"
			})
	return findings

# CE-007: Check for disks not encrypted with CMEK
def testDiskNotEncryptedCmek(project, disks):
	findings = []
	for disk in disks:
		name = disk.get("name", "")
		zone = disk.get("zone", "").split("/")[-1] if disk.get("zone") else "regional"
		
		encryption = disk.get("diskEncryptionKey", {})
		if not encryption.get("kmsKeyName"):
			findings.append({
				"resource": name,
				"zone": zone,
				"project": project,
				"issue": "Disk not encrypted with CMEK (using Google-managed keys)"
			})
	return findings

# CE-008: Check for snapshots without CMEK encryption
def testSnapshotNotEncrypted(project, snapshots):
	findings = []
	for snapshot in snapshots:
		name = snapshot.get("name", "")
		
		encryption = snapshot.get("snapshotEncryptionKey", {})
		if not encryption.get("kmsKeyName"):
			findings.append({
				"resource": name,
				"project": project,
				"issue": "Snapshot not encrypted with CMEK"
			})
	return findings

# CE-009: Check for VMs allowing project-wide SSH keys
def testVmProjectWideSshKeys(project, instances):
	findings = []
	for instance in instances:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		
		blockProjectKeys = False
		metadata         = instance.get("metadata", {}).get("items", [])
		for item in metadata:
			if item.get("key") == "block-project-ssh-keys" and item.get("value", "").lower() == "true":
				blockProjectKeys = True
				break
		
		if not blockProjectKeys:
			findings.append({
				"resource": name,
				"zone": zone,
				"project": project,
				"issue": "Project-wide SSH keys are allowed"
			})
	return findings

# CE-010: Check for VMs without Confidential Computing
def testVmConfidentialComputingDisabled(project, instances):
	findings = []
	for instance in instances:
		name = instance.get("name", "")
		zone = instance.get("zone", "").split("/")[-1]
		
		confidentialConfig = instance.get("confidentialInstanceConfig", {})
		if not confidentialConfig.get("enableConfidentialCompute", False):
			findings.append({
				"resource": name,
				"zone": zone,
				"project": project,
				"issue": "Confidential Computing is not enabled"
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
				"zone": finding.get("zone", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
					  "project", "resource", "zone", "issue", "risk_reason"]
		
		with open(csvFile, 'w', newline='') as f:
			writer = csv.DictWriter(f, fieldnames=fieldnames)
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

		# Fetch instances
		instancesJson = runCmd(f"gcloud compute instances list --project={project} --format=json 2>/dev/null")
		instances     = json.loads(instancesJson) if instancesJson else []
		print(f"  Found {len(instances)} VM instance(s)")

		# Fetch disks
		disksJson = runCmd(f"gcloud compute disks list --project={project} --format=json 2>/dev/null")
		disks     = json.loads(disksJson) if disksJson else []
		print(f"  Found {len(disks)} disk(s)")

		# Fetch snapshots
		snapshotsJson = runCmd(f"gcloud compute snapshots list --project={project} --format=json 2>/dev/null")
		snapshots     = json.loads(snapshotsJson) if snapshotsJson else []
		print(f"  Found {len(snapshots)} snapshot(s)")

		# Run tests
		testFunctions = {
			"vm_public_ip": (testVmPublicIp, [project, instances]),
			"vm_default_service_account": (testVmDefaultServiceAccount, [project, instances]),
			"vm_serial_port_enabled": (testVmSerialPortEnabled, [project, instances]),
			"vm_os_login_disabled": (testVmOsLoginDisabled, [project, instances]),
			"vm_shielded_disabled": (testVmShieldedDisabled, [project, instances]),
			"vm_ip_forwarding_enabled": (testVmIpForwardingEnabled, [project, instances]),
			"disk_not_encrypted_cmek": (testDiskNotEncryptedCmek, [project, disks]),
			"snapshot_not_encrypted": (testSnapshotNotEncrypted, [project, snapshots]),
			"vm_project_wide_ssh_keys": (testVmProjectWideSshKeys, [project, instances]),
			"vm_confidential_computing_disabled": (testVmConfidentialComputingDisabled, [project, instances]),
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

	if args.csv:
		saveFindingsToCsv(allResults, args.csv)

	if args.output == "json":
		print("\n" + json.dumps(allResults, indent=2))

if __name__ == "__main__":
	main()
