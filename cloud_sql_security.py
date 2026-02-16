#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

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

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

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
	projectsOutput = runCmd("gcloud projects list --format='value(projectId)'")
	if not projectsOutput:
		return []
	return projectsOutput.strip().split("\n")

# Get database type from instance version
def getDatabaseType(instance):
	version = instance.get("databaseVersion", "").upper()
	if "MYSQL" in version:
		return "MYSQL"
	elif "POSTGRES" in version:
		return "POSTGRESQL"
	elif "SQLSERVER" in version:
		return "SQLSERVER"
	return "UNKNOWN"

# SQL-001: Check for Cloud SQL instances with public IP addresses
def testInstancePublicIp(project, instances):
	findings = []
	for instance in instances:
		name        = instance.get("name", "")
		ipAddresses = instance.get("ipAddresses", [])
		
		for ip in ipAddresses:
			if ip.get("type") == "PRIMARY":
				findings.append({
					"resource": name,
					"project": project,
					"public_ip": ip.get("ipAddress"),
					"issue": "Instance has public IP address"
				})
	return findings

# SQL-002: Check for instances not requiring SSL for connections
def testInstanceSslNotRequired(project, instances):
	findings = []
	for instance in instances:
		name     = instance.get("name", "")
		settings = instance.get("settings", {})
		ipConfig = settings.get("ipConfiguration", {})
		
		if not ipConfig.get("requireSsl", False):
			findings.append({
				"resource": name,
				"project": project,
				"issue": "SSL is not required for connections"
			})
	return findings

# SQL-003: Check instances with overly permissive authorized networks
def testInstanceNoAuthorizedNetworks(project, instances):
	findings = []
	for instance in instances:
		name     = instance.get("name", "")
		settings = instance.get("settings", {})
		ipConfig = settings.get("ipConfiguration", {})
		
		authorizedNetworks = ipConfig.get("authorizedNetworks", [])
		for network in authorizedNetworks:
			cidr = network.get("value", "")
			if cidr == "0.0.0.0/0":
				findings.append({
					"resource": name,
					"project": project,
					"authorized_network": cidr,
					"issue": "Authorized network allows all IPs (0.0.0.0/0)"
				})
	return findings

# SQL-004: Check for instances without automated backups enabled
def testInstanceBackupDisabled(project, instances):
	findings = []
	for instance in instances:
		name         = instance.get("name", "")
		settings     = instance.get("settings", {})
		backupConfig = settings.get("backupConfiguration", {})
		
		if not backupConfig.get("enabled", False):
			findings.append({
				"resource": name,
				"project": project,
				"issue": "Automated backups are not enabled"
			})
	return findings

# SQL-005: Check MySQL instances without binary logging
def testInstanceBinaryLoggingDisabled(project, instances):
	findings = []
	for instance in instances:
		name   = instance.get("name", "")
		dbType = getDatabaseType(instance)
		
		if dbType != "MYSQL":
			continue
		
		settings     = instance.get("settings", {})
		backupConfig = settings.get("backupConfiguration", {})
		
		if not backupConfig.get("binaryLogEnabled", False):
			findings.append({
				"resource": name,
				"project": project,
				"database_type": dbType,
				"issue": "Binary logging is not enabled (required for point-in-time recovery)"
			})
	return findings

# SQL-006: Check SQL Server instances for contained database authentication
def testInstanceContainedDatabaseAuth(project, instances):
	findings = []
	for instance in instances:
		name   = instance.get("name", "")
		dbType = getDatabaseType(instance)
		
		if dbType != "SQLSERVER":
			continue
		
		settings      = instance.get("settings", {})
		databaseFlags = settings.get("databaseFlags", [])
		
		containedAuthEnabled = False
		for flag in databaseFlags:
			if flag.get("name") == "contained database authentication":
				if flag.get("value", "").lower() == "on":
					containedAuthEnabled = True
					break
		
		if containedAuthEnabled:
			findings.append({
				"resource": name,
				"project": project,
				"database_type": dbType,
				"issue": "Contained database authentication is enabled"
			})
	return findings

# SQL-007: Check SQL Server instances for cross database ownership chaining
def testInstanceCrossDbOwnershipChaining(project, instances):
	findings = []
	for instance in instances:
		name   = instance.get("name", "")
		dbType = getDatabaseType(instance)
		
		if dbType != "SQLSERVER":
			continue
		
		settings      = instance.get("settings", {})
		databaseFlags = settings.get("databaseFlags", [])
		
		crossDbEnabled = False
		for flag in databaseFlags:
			if flag.get("name") == "cross db ownership chaining":
				if flag.get("value", "").lower() == "on":
					crossDbEnabled = True
					break
		
		if crossDbEnabled:
			findings.append({
				"resource": name,
				"project": project,
				"database_type": dbType,
				"issue": "Cross database ownership chaining is enabled"
			})
	return findings

# SQL-008: Check for instances not using IAM database authentication
def testInstanceNoIamAuth(project, instances):
	findings = []
	for instance in instances:
		name   = instance.get("name", "")
		dbType = getDatabaseType(instance)
		
		if dbType not in ["MYSQL", "POSTGRESQL"]:
			continue
		
		settings      = instance.get("settings", {})
		databaseFlags = settings.get("databaseFlags", [])
		
		iamAuthEnabled = False
		for flag in databaseFlags:
			if flag.get("name") == "cloudsql.iam_authentication":
				if flag.get("value", "").lower() == "on":
					iamAuthEnabled = True
					break
		
		if not iamAuthEnabled:
			findings.append({
				"resource": name,
				"project": project,
				"database_type": dbType,
				"issue": "IAM database authentication is not enabled"
			})
	return findings

# SQL-009: Check for instances without proper audit logging flags
def testInstanceAuditLoggingDisabled(project, instances):
	findings = []
	for instance in instances:
		name          = instance.get("name", "")
		dbType        = getDatabaseType(instance)
		settings      = instance.get("settings", {})
		databaseFlags = settings.get("databaseFlags", [])
		
		flagDict = {f.get("name"): f.get("value") for f in databaseFlags}
		
		if dbType == "POSTGRESQL":
			if "cloudsql.enable_pgaudit" not in flagDict or flagDict.get("cloudsql.enable_pgaudit", "").lower() != "on":
				findings.append({
					"resource": name,
					"project": project,
					"database_type": dbType,
					"issue": "pgAudit extension is not enabled for query-level auditing"
				})
	return findings

# SQL-010: Check MySQL instances for local_infile flag enabled
def testInstanceLocalInfileEnabled(project, instances):
	findings = []
	for instance in instances:
		name   = instance.get("name", "")
		dbType = getDatabaseType(instance)
		
		if dbType != "MYSQL":
			continue
		
		settings      = instance.get("settings", {})
		databaseFlags = settings.get("databaseFlags", [])
		
		for flag in databaseFlags:
			if flag.get("name") == "local_infile":
				if flag.get("value", "").lower() == "on":
					findings.append({
						"resource": name,
						"project": project,
						"database_type": dbType,
						"issue": "local_infile is enabled - allows reading server files via SQL"
					})
					break
	return findings

# SQL-011: Check PostgreSQL instances for log_connections flag
def testInstanceLogConnectionsDisabled(project, instances):
	findings = []
	for instance in instances:
		name   = instance.get("name", "")
		dbType = getDatabaseType(instance)
		
		if dbType != "POSTGRESQL":
			continue
		
		settings      = instance.get("settings", {})
		databaseFlags = settings.get("databaseFlags", [])
		
		logConnectionsEnabled = False
		for flag in databaseFlags:
			if flag.get("name") == "log_connections":
				if flag.get("value", "").lower() == "on":
					logConnectionsEnabled = True
					break
		
		if not logConnectionsEnabled:
			findings.append({
				"resource": name,
				"project": project,
				"database_type": dbType,
				"issue": "log_connections is not enabled - cannot track connection attempts"
			})
	return findings

# SQL-012: Check PostgreSQL instances for log_disconnections flag
def testInstanceLogDisconnectionsDisabled(project, instances):
	findings = []
	for instance in instances:
		name   = instance.get("name", "")
		dbType = getDatabaseType(instance)
		
		if dbType != "POSTGRESQL":
			continue
		
		settings      = instance.get("settings", {})
		databaseFlags = settings.get("databaseFlags", [])
		
		logDisconnectionsEnabled = False
		for flag in databaseFlags:
			if flag.get("name") == "log_disconnections":
				if flag.get("value", "").lower() == "on":
					logDisconnectionsEnabled = True
					break
		
		if not logDisconnectionsEnabled:
			findings.append({
				"resource": name,
				"project": project,
				"database_type": dbType,
				"issue": "log_disconnections is not enabled - cannot track session durations"
			})
	return findings

# SQL-013: Check if Cloud SQL is protected by VPC Service Controls
def testInstanceVpcScMissing(project):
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
						if "sqladmin.googleapis.com" in restrictedServices:
							projectProtected = True
							break
		except json.JSONDecodeError:
			pass
	
	if not projectProtected:
		findings.append({
			"resource": project,
			"project": project,
			"issue": "Project is not protected by VPC Service Controls for Cloud SQL"
		})
	return findings

# SQL-014: Check for instances without private IP configured
def testInstancePrivateIpMissing(project, instances):
	findings = []
	for instance in instances:
		name     = instance.get("name", "")
		settings = instance.get("settings", {})
		ipConfig = settings.get("ipConfiguration", {})
		
		privateNetwork = ipConfig.get("privateNetwork", "")
		if not privateNetwork:
			findings.append({
				"resource": name,
				"project": project,
				"issue": "Instance does not have private IP configured"
			})
	return findings

# SQL-015: Check for instances with backups not using CMEK encryption
def testInstanceBackupNotCmek(project, instances):
	findings = []
	for instance in instances:
		name           = instance.get("name", "")
		diskEncryption = instance.get("diskEncryptionConfiguration", {})
		kmsKey         = diskEncryption.get("kmsKeyName", "")
		
		if not kmsKey:
			findings.append({
				"resource": name,
				"project": project,
				"issue": "Instance and backups not using CMEK encryption"
			})
	return findings

# SQL-016: Check SQL Server instances for weak password policy settings
def testInstancePasswordPolicyWeak(project, instances):
	findings = []
	for instance in instances:
		name   = instance.get("name", "")
		dbType = getDatabaseType(instance)
		
		if dbType != "SQLSERVER":
			continue
		
		settings                 = instance.get("settings", {})
		passwordValidationPolicy = settings.get("passwordValidationPolicy", {})
		
		if not passwordValidationPolicy.get("enablePasswordPolicy", False):
			findings.append({
				"resource": name,
				"project": project,
				"database_type": dbType,
				"issue": "Password validation policy is not enabled"
			})
	return findings

# SQL-017: Check SQL Server instances for external scripts enabled
def testInstanceExternalScriptsEnabled(project, instances):
	findings = []
	for instance in instances:
		name   = instance.get("name", "")
		dbType = getDatabaseType(instance)
		
		if dbType != "SQLSERVER":
			continue
		
		settings      = instance.get("settings", {})
		databaseFlags = settings.get("databaseFlags", [])
		
		for flag in databaseFlags:
			if flag.get("name") == "external scripts enabled":
				if flag.get("value", "").lower() == "on":
					findings.append({
						"resource": name,
						"project": project,
						"database_type": dbType,
						"issue": "External scripts enabled - allows code execution via SQL"
					})
					break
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

		# Fetch SQL instances
		instancesJson = runCmd(f"gcloud sql instances list --project={project} --format=json 2>/dev/null")
		instances     = json.loads(instancesJson) if instancesJson else []
		print(f"  Found {len(instances)} Cloud SQL instance(s)")

		if not instances:
			print("  No instances to scan")
			# Still run project-level VPC-SC test
			if not args.test or args.test == "instance_vpc_sc_missing":
				testInfo = TESTS["instance_vpc_sc_missing"]
				print(f"\n  [{testInfo['id']}] Running: {testInfo['name']}...")
				findings = testInstanceVpcScMissing(project)
				if findings:
					print(f"      FAIL: {len(findings)} finding(s)")
					for f in findings:
						print(f"        - {f.get('resource', 'N/A')}: {f.get('issue', '')}")
				else:
					print(f"      PASS: No issues found")
				if "instance_vpc_sc_missing" not in allResults["findings"]:
					allResults["findings"]["instance_vpc_sc_missing"] = []
				allResults["findings"]["instance_vpc_sc_missing"].extend(findings)
			continue

		# Run tests
		testFunctions = {
			"instance_public_ip": (testInstancePublicIp, [project, instances]),
			"instance_ssl_not_required": (testInstanceSslNotRequired, [project, instances]),
			"instance_no_authorized_networks": (testInstanceNoAuthorizedNetworks, [project, instances]),
			"instance_backup_disabled": (testInstanceBackupDisabled, [project, instances]),
			"instance_binary_logging_disabled": (testInstanceBinaryLoggingDisabled, [project, instances]),
			"instance_contained_database_auth": (testInstanceContainedDatabaseAuth, [project, instances]),
			"instance_cross_db_ownership_chaining": (testInstanceCrossDbOwnershipChaining, [project, instances]),
			"instance_no_iam_auth": (testInstanceNoIamAuth, [project, instances]),
			"instance_audit_logging_disabled": (testInstanceAuditLoggingDisabled, [project, instances]),
			"instance_local_infile_enabled": (testInstanceLocalInfileEnabled, [project, instances]),
			"instance_log_connections_disabled": (testInstanceLogConnectionsDisabled, [project, instances]),
			"instance_log_disconnections_disabled": (testInstanceLogDisconnectionsDisabled, [project, instances]),
			"instance_vpc_sc_missing": (testInstanceVpcScMissing, [project]),
			"instance_private_ip_missing": (testInstancePrivateIpMissing, [project, instances]),
			"instance_backup_not_cmek": (testInstanceBackupNotCmek, [project, instances]),
			"instance_password_policy_weak": (testInstancePasswordPolicyWeak, [project, instances]),
			"instance_external_scripts_enabled": (testInstanceExternalScriptsEnabled, [project, instances]),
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
