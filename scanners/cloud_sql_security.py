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
	"instance_public_ip": {
		"id": "SQL-001",
		"name": "Instance Public IP",
		"description": "Check for Cloud SQL instances with public IP addresses",
		"severity": "HIGH",
		"cis_benchmark": "6.2",
		"risk_reason": "Public IP exposes the database to internet-based attacks including brute force and SQL injection attempts"
	},
	"instance_ssl_not_required": {
		"id": "SQL-002",
		"name": "SSL Not Required",
		"description": "Check for instances not requiring SSL for connections",
		"severity": "HIGH",
		"cis_benchmark": "6.1",
		"risk_reason": "Unencrypted connections allow credentials and sensitive data to be intercepted via man-in-the-middle attacks"
	},
	"instance_no_authorized_networks": {
		"id": "SQL-003",
		"name": "Authorized Networks",
		"description": "Check instances with overly permissive authorized networks (0.0.0.0/0)",
		"severity": "CRITICAL",
		"cis_benchmark": "6.5",
		"risk_reason": "Allowing 0.0.0.0/0 permits any IP to connect, exposing the database to the entire internet"
	},
	"instance_backup_disabled": {
		"id": "SQL-004",
		"name": "Automated Backups",
		"description": "Check for instances without automated backups enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "6.7",
		"risk_reason": "Without automated backups, data cannot be recovered after ransomware attacks or malicious deletion"
	},
	"instance_binary_logging_disabled": {
		"id": "SQL-005",
		"name": "Binary Logging (MySQL)",
		"description": "Check MySQL instances without binary logging for point-in-time recovery",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without binary logging, point-in-time recovery is impossible after data corruption or attack"
	},
	"instance_contained_database_auth": {
		"id": "SQL-006",
		"name": "Contained Database Auth (SQL Server)",
		"description": "Check SQL Server instances for contained database authentication",
		"severity": "MEDIUM",
		"cis_benchmark": "6.3.2",
		"risk_reason": "Contained database authentication bypasses server-level security controls and auditing"
	},
	"instance_cross_db_ownership_chaining": {
		"id": "SQL-007",
		"name": "Cross DB Ownership Chaining (SQL Server)",
		"description": "Check SQL Server instances for cross database ownership chaining",
		"severity": "MEDIUM",
		"cis_benchmark": "6.3.1",
		"risk_reason": "Cross-database ownership chaining allows unintended access to objects in other databases"
	},
	"instance_no_iam_auth": {
		"id": "SQL-008",
		"name": "IAM Database Authentication Disabled",
		"description": "Check for instances not using IAM database authentication",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without IAM auth, database access relies on static passwords which can be stolen, shared, or brute-forced"
	},
	"instance_audit_logging_disabled": {
		"id": "SQL-009",
		"name": "Database Audit Logging Disabled",
		"description": "Check for instances without proper audit logging flags",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without query-level audit logs, data access and exfiltration cannot be tracked for investigation"
	},
	"instance_local_infile_enabled": {
		"id": "SQL-010",
		"name": "local_infile Enabled (MySQL)",
		"description": "Check MySQL instances for local_infile flag enabled",
		"severity": "HIGH",
		"cis_benchmark": "6.1.3",
		"risk_reason": "local_infile allows reading server files via LOAD DATA, enabling data theft through SQL injection"
	},
	"instance_log_connections_disabled": {
		"id": "SQL-011",
		"name": "log_connections Disabled (PostgreSQL)",
		"description": "Check PostgreSQL instances for log_connections flag",
		"severity": "MEDIUM",
		"cis_benchmark": "6.2.2",
		"risk_reason": "Without connection logging, unauthorized access attempts and attacker sessions cannot be detected"
	},
	"instance_log_disconnections_disabled": {
		"id": "SQL-012",
		"name": "log_disconnections Disabled (PostgreSQL)",
		"description": "Check PostgreSQL instances for log_disconnections flag",
		"severity": "MEDIUM",
		"cis_benchmark": "6.2.3",
		"risk_reason": "Without disconnection logging, session duration and potential data exfiltration window cannot be determined"
	},
	"instance_vpc_sc_missing": {
		"id": "SQL-013",
		"name": "VPC-SC Protection Missing",
		"description": "Check if Cloud SQL is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC-SC, database can be accessed from external projects enabling data exfiltration"
	},
	"instance_private_ip_missing": {
		"id": "SQL-014",
		"name": "Private IP Not Configured",
		"description": "Check for instances without private IP configured",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without private IP, connections must use public IP or Cloud SQL Proxy, increasing attack surface"
	},
	"instance_backup_not_cmek": {
		"id": "SQL-015",
		"name": "Backup Not CMEK Encrypted",
		"description": "Check for instances with backups not using CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Backups using Google-managed keys cannot be revoked if compromised; CMEK provides key lifecycle control"
	},
	"instance_password_policy_weak": {
		"id": "SQL-016",
		"name": "Password Policy Weak (SQL Server)",
		"description": "Check SQL Server instances for weak password policy settings",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Weak password policies allow simple passwords that can be easily brute-forced"
	},
	"instance_external_scripts_enabled": {
		"id": "SQL-017",
		"name": "External Scripts Enabled (SQL Server)",
		"description": "Check SQL Server instances for external scripts enabled",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "External scripts allow execution of Python/R code from SQL, enabling code execution via SQL injection"
	}
}

TEST_DEPENDENCIES = {
	"instance_public_ip": {"instances"},
	"instance_ssl_not_required": {"instances"},
	"instance_no_authorized_networks": {"instances"},
	"instance_backup_disabled": {"instances"},
	"instance_binary_logging_disabled": {"instances"},
	"instance_contained_database_auth": {"instances"},
	"instance_cross_db_ownership_chaining": {"instances"},
	"instance_no_iam_auth": {"instances"},
	"instance_audit_logging_disabled": {"instances"},
	"instance_local_infile_enabled": {"instances"},
	"instance_log_connections_disabled": {"instances"},
	"instance_log_disconnections_disabled": {"instances"},
	"instance_vpc_sc_missing": {"vpc_perimeters"},
	"instance_private_ip_missing": {"instances"},
	"instance_backup_not_cmek": {"instances"},
	"instance_password_policy_weak": {"instances"},
	"instance_external_scripts_enabled": {"instances"},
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
		print(f"      {label} started")
		thread.join()
		elapsed = time.time() - start
		print(f"      {label} done in {elapsed:.1f}s")

	return result["data"]


# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP CLOUD SQL SECURITY SCANNER")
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
	projectsOutput, _ = runCmdRaw(["gcloud", "projects", "list", "--format=value(projectId)"])
	if not projectsOutput:
		return []
	return projectsOutput.strip().split("\n")


# Get database type from instance version
def getDatabaseType(instance):
	version = instance.get("databaseVersion", "").upper()
	if "MYSQL" in version:
		return "MYSQL"
	if "POSTGRES" in version:
		return "POSTGRESQL"
	if "SQLSERVER" in version:
		return "SQLSERVER"
	return "UNKNOWN"


def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


def collectCoreData(ctx, deps):
	project = ctx["project"]
	errors = ctx["errors"]
	steps = []
	if "instances" in deps:
		steps.append("instances")
	if "vpc_perimeters" in deps:
		steps.append("vpc_perimeters")

	for step in tqdm(steps, desc="    Core collection", unit="step", leave=False):
		if step == "instances":
			ctx["instances"] = runCmdJsonWithSpinner(
				["gcloud", "sql", "instances", "list", f"--project={project}", "--format=json"],
				expect="list",
				errors=errors,
				label="sql.instances.list",
			)
		elif step == "vpc_perimeters":
			ctx["vpc_perimeters"] = runCmdJsonWithSpinner(
				["gcloud", "access-context-manager", "perimeters", "list", "--format=json"],
				expect="list",
				errors=errors,
				label="acm.perimeters.list",
			)


# SQL-001

def evaluateInstancePublicIp(ctx):
	findings = []
	for instance in ctx["instances"]:
		for ip in instance.get("ipAddresses", []):
			if ip.get("type") == "PRIMARY":
				findings.append({
					"resource": instance.get("name", ""),
					"project": ctx["project"],
					"public_ip": ip.get("ipAddress"),
					"issue": "Instance has public IP address",
				})
	return findings


# SQL-002

def evaluateInstanceSslNotRequired(ctx):
	findings = []
	for instance in ctx["instances"]:
		ipConfig = instance.get("settings", {}).get("ipConfiguration", {})
		if not ipConfig.get("requireSsl", False):
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"issue": "SSL is not required for connections",
			})
	return findings


# SQL-003

def evaluateInstanceNoAuthorizedNetworks(ctx):
	findings = []
	for instance in ctx["instances"]:
		ipConfig = instance.get("settings", {}).get("ipConfiguration", {})
		for network in ipConfig.get("authorizedNetworks", []):
			if network.get("value", "") == "0.0.0.0/0":
				findings.append({
					"resource": instance.get("name", ""),
					"project": ctx["project"],
					"authorized_network": "0.0.0.0/0",
					"issue": "Authorized network allows all IPs (0.0.0.0/0)",
				})
	return findings


# SQL-004

def evaluateInstanceBackupDisabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		backupConfig = instance.get("settings", {}).get("backupConfiguration", {})
		if not backupConfig.get("enabled", False):
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"issue": "Automated backups are not enabled",
			})
	return findings


# SQL-005

def evaluateInstanceBinaryLoggingDisabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		dbType = getDatabaseType(instance)
		if dbType != "MYSQL":
			continue
		backupConfig = instance.get("settings", {}).get("backupConfiguration", {})
		if not backupConfig.get("binaryLogEnabled", False):
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"database_type": dbType,
				"issue": "Binary logging is not enabled (required for point-in-time recovery)",
			})
	return findings


# SQL-006

def evaluateInstanceContainedDatabaseAuth(ctx):
	findings = []
	for instance in ctx["instances"]:
		dbType = getDatabaseType(instance)
		if dbType != "SQLSERVER":
			continue
		contained = False
		for flag in instance.get("settings", {}).get("databaseFlags", []):
			if flag.get("name") == "contained database authentication" and flag.get("value", "").lower() == "on":
				contained = True
				break
		if contained:
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"database_type": dbType,
				"issue": "Contained database authentication is enabled",
			})
	return findings


# SQL-007

def evaluateInstanceCrossDbOwnershipChaining(ctx):
	findings = []
	for instance in ctx["instances"]:
		dbType = getDatabaseType(instance)
		if dbType != "SQLSERVER":
			continue
		enabled = False
		for flag in instance.get("settings", {}).get("databaseFlags", []):
			if flag.get("name") == "cross db ownership chaining" and flag.get("value", "").lower() == "on":
				enabled = True
				break
		if enabled:
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"database_type": dbType,
				"issue": "Cross database ownership chaining is enabled",
			})
	return findings


# SQL-008

def evaluateInstanceNoIamAuth(ctx):
	findings = []
	for instance in ctx["instances"]:
		dbType = getDatabaseType(instance)
		if dbType not in ["MYSQL", "POSTGRESQL"]:
			continue
		iamAuthEnabled = False
		for flag in instance.get("settings", {}).get("databaseFlags", []):
			if flag.get("name") == "cloudsql.iam_authentication" and flag.get("value", "").lower() == "on":
				iamAuthEnabled = True
				break
		if not iamAuthEnabled:
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"database_type": dbType,
				"issue": "IAM database authentication is not enabled",
			})
	return findings


# SQL-009

def evaluateInstanceAuditLoggingDisabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		dbType = getDatabaseType(instance)
		if dbType != "POSTGRESQL":
			continue
		flags = {f.get("name"): f.get("value") for f in instance.get("settings", {}).get("databaseFlags", [])}
		if flags.get("cloudsql.enable_pgaudit", "").lower() != "on":
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"database_type": dbType,
				"issue": "pgAudit extension is not enabled for query-level auditing",
			})
	return findings


# SQL-010

def evaluateInstanceLocalInfileEnabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		dbType = getDatabaseType(instance)
		if dbType != "MYSQL":
			continue
		for flag in instance.get("settings", {}).get("databaseFlags", []):
			if flag.get("name") == "local_infile" and flag.get("value", "").lower() == "on":
				findings.append({
					"resource": instance.get("name", ""),
					"project": ctx["project"],
					"database_type": dbType,
					"issue": "local_infile is enabled - allows reading server files via SQL",
				})
				break
	return findings


# SQL-011

def evaluateInstanceLogConnectionsDisabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		dbType = getDatabaseType(instance)
		if dbType != "POSTGRESQL":
			continue
		enabled = False
		for flag in instance.get("settings", {}).get("databaseFlags", []):
			if flag.get("name") == "log_connections" and flag.get("value", "").lower() == "on":
				enabled = True
				break
		if not enabled:
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"database_type": dbType,
				"issue": "log_connections is not enabled - cannot track connection attempts",
			})
	return findings


# SQL-012

def evaluateInstanceLogDisconnectionsDisabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		dbType = getDatabaseType(instance)
		if dbType != "POSTGRESQL":
			continue
		enabled = False
		for flag in instance.get("settings", {}).get("databaseFlags", []):
			if flag.get("name") == "log_disconnections" and flag.get("value", "").lower() == "on":
				enabled = True
				break
		if not enabled:
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"database_type": dbType,
				"issue": "log_disconnections is not enabled - cannot track session durations",
			})
	return findings


# SQL-013

def evaluateInstanceVpcScMissing(ctx):
	findings = []
	projectProtected = False
	for perimeter in ctx["vpc_perimeters"]:
		resources = perimeter.get("status", {}).get("resources", [])
		restrictedServices = perimeter.get("status", {}).get("restrictedServices", [])
		if any(ctx["project"] in resource for resource in resources) and "sqladmin.googleapis.com" in restrictedServices:
			projectProtected = True
			break
	if not projectProtected:
		findings.append({
			"resource": ctx["project"],
			"project": ctx["project"],
			"issue": "Project is not protected by VPC Service Controls for Cloud SQL",
		})
	return findings


# SQL-014

def evaluateInstancePrivateIpMissing(ctx):
	findings = []
	for instance in ctx["instances"]:
		privateNetwork = instance.get("settings", {}).get("ipConfiguration", {}).get("privateNetwork", "")
		if not privateNetwork:
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"issue": "Instance does not have private IP configured",
			})
	return findings


# SQL-015

def evaluateInstanceBackupNotCmek(ctx):
	findings = []
	for instance in ctx["instances"]:
		kmsKey = instance.get("diskEncryptionConfiguration", {}).get("kmsKeyName", "")
		if not kmsKey:
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"issue": "Instance and backups not using CMEK encryption",
			})
	return findings


# SQL-016

def evaluateInstancePasswordPolicyWeak(ctx):
	findings = []
	for instance in ctx["instances"]:
		dbType = getDatabaseType(instance)
		if dbType != "SQLSERVER":
			continue
		policy = instance.get("settings", {}).get("passwordValidationPolicy", {})
		if not policy.get("enablePasswordPolicy", False):
			findings.append({
				"resource": instance.get("name", ""),
				"project": ctx["project"],
				"database_type": dbType,
				"issue": "Password validation policy is not enabled",
			})
	return findings


# SQL-017

def evaluateInstanceExternalScriptsEnabled(ctx):
	findings = []
	for instance in ctx["instances"]:
		dbType = getDatabaseType(instance)
		if dbType != "SQLSERVER":
			continue
		for flag in instance.get("settings", {}).get("databaseFlags", []):
			if flag.get("name") == "external scripts enabled" and flag.get("value", "").lower() == "on":
				findings.append({
					"resource": instance.get("name", ""),
					"project": ctx["project"],
					"database_type": dbType,
					"issue": "External scripts enabled - allows code execution via SQL",
				})
				break
	return findings


TEST_EVALUATORS = {
	"instance_public_ip": evaluateInstancePublicIp,
	"instance_ssl_not_required": evaluateInstanceSslNotRequired,
	"instance_no_authorized_networks": evaluateInstanceNoAuthorizedNetworks,
	"instance_backup_disabled": evaluateInstanceBackupDisabled,
	"instance_binary_logging_disabled": evaluateInstanceBinaryLoggingDisabled,
	"instance_contained_database_auth": evaluateInstanceContainedDatabaseAuth,
	"instance_cross_db_ownership_chaining": evaluateInstanceCrossDbOwnershipChaining,
	"instance_no_iam_auth": evaluateInstanceNoIamAuth,
	"instance_audit_logging_disabled": evaluateInstanceAuditLoggingDisabled,
	"instance_local_infile_enabled": evaluateInstanceLocalInfileEnabled,
	"instance_log_connections_disabled": evaluateInstanceLogConnectionsDisabled,
	"instance_log_disconnections_disabled": evaluateInstanceLogDisconnectionsDisabled,
	"instance_vpc_sc_missing": evaluateInstanceVpcScMissing,
	"instance_private_ip_missing": evaluateInstancePrivateIpMissing,
	"instance_backup_not_cmek": evaluateInstanceBackupNotCmek,
	"instance_password_policy_weak": evaluateInstancePasswordPolicyWeak,
	"instance_external_scripts_enabled": evaluateInstanceExternalScriptsEnabled,
}


def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"instances": [],
		"vpc_perimeters": [],
		"errors": [],
		"profile": {},
	}
	deps = getTestDependencies(selectedTests)
	start = time.time()
	collectCoreData(ctx, deps)
	ctx["profile"]["core_collection_s"] = time.time() - start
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
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", "project", "resource", "issue", "risk_reason"]
		with open(csvFile, "w", newline="") as fileObj:
			writer = csv.DictWriter(fileObj, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
	else:
		print(f"\n[+] No findings to save")


def main():
	parser = argparse.ArgumentParser(
		description="GCP Cloud SQL Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python cloud_sql_security.py --project my-project
  python cloud_sql_security.py --project my-project --test instance_public_ip
  python cloud_sql_security.py --list-tests
		"""
	)
	parser.add_argument("--project", help="Specific GCP project ID to scan")
	parser.add_argument("--test", help="Run specific test only")
	parser.add_argument("--list-tests", action="store_true", help="List all available tests")
	parser.add_argument("--output", choices=["text", "json"], default="text", help="Output format")
	parser.add_argument("--csv", help="Save results to CSV file (e.g., results.csv)")
	parser.add_argument("--workers", type=int, default=4, help="Max concurrent gcloud collectors (default: 4)")
	parser.add_argument("--profile", action="store_true", help="Print phase timing breakdown")
	args = parser.parse_args()

	if args.list_tests:
		printTests()
		return
	if args.test and args.test not in TESTS:
		print(f"ERROR: Unknown test: {args.test}")
		return
	if args.workers < 1:
		print("ERROR: --workers must be >= 1")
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
		print(f"PROJECT: {project} | Cloud SQL Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['instances'])} Cloud SQL instance(s)")
		if not ctx["instances"]:
			print("  No instances to scan")

		for testKey in selectedTests:
			testInfo = TESTS[testKey]
			print(f"\n  [{testInfo['id']}] Running: {testInfo['name']}...")
			start = time.time()
			findings = runEvaluator(testKey, ctx)
			elapsed = time.time() - start
			if findings:
				print(f"      FAIL: {len(findings)} finding(s)")
				for finding in findings:
					print(f"        - {finding.get('resource', 'N/A')}: {finding.get('issue', '')}")
			else:
				print("      PASS: No issues found")
			if args.profile:
				print(f"      eval_time={elapsed:.2f}s")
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

	if args.output == "json":
		print("\n" + json.dumps(allResults, indent=2))
	if args.csv:
		saveFindingsToCsv(allResults, args.csv)


if __name__ == "__main__":
	main()
