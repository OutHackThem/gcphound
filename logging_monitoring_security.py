#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

TESTS = {
	"admin_activity_log_exemptions": {
		"id": "LOG-001",
		"name": "Admin Activity Log Exemptions",
		"description": "Check for members exempted from Admin Activity audit logs",
		"severity": "HIGH",
		"cis_benchmark": "2.1",
		"risk_reason": "Exempted members can perform administrative actions without audit trail, enabling undetected privilege escalation and persistence"
	},
	"data_access_log_exemptions": {
		"id": "LOG-002",
		"name": "Data Access Log Exemptions",
		"description": "Check for members exempted from Data Access audit logs",
		"severity": "HIGH",
		"cis_benchmark": "2.2",
		"risk_reason": "Exempted members can access sensitive data without audit trail, enabling undetected data exfiltration"
	},
	"log_exclusion_filters": {
		"id": "LOG-003",
		"name": "Log Exclusion Filters",
		"description": "Check for log exclusion filters that may hide malicious activity",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Log exclusion filters can be used by attackers to hide their activities from security monitoring and incident response"
	},
	"log_bucket_public_access": {
		"id": "LOG-004",
		"name": "Log Bucket Public Access",
		"description": "Check for log buckets with public or overly permissive access",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Publicly accessible log buckets expose sensitive operational data, credentials, and PII to attackers"
	},
	"vpc_flow_logs_disabled": {
		"id": "LOG-005",
		"name": "VPC Flow Logs Disabled",
		"description": "Check for subnets without VPC Flow Logs enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "2.16",
		"risk_reason": "Without VPC flow logs, lateral movement, data exfiltration, and C2 traffic cannot be detected or investigated"
	},
	"dns_logging_disabled": {
		"id": "LOG-006",
		"name": "DNS Logging Disabled",
		"description": "Check if Cloud DNS logging is disabled",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without DNS logging, C2 domains, DNS tunneling for data exfiltration, and malware beaconing cannot be detected"
	},
	"log_bucket_unlocked": {
		"id": "LOG-007",
		"name": "Log Bucket Not Locked",
		"description": "Check for log buckets that are not locked against deletion",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Unlocked log buckets can be deleted by attackers to destroy forensic evidence and cover their tracks"
	},
	"sink_to_external_project": {
		"id": "LOG-008",
		"name": "Sink to External Project",
		"description": "Check for log sinks exporting to external/unknown projects",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Log sinks to external projects could be exfiltrating sensitive log data to attacker-controlled destinations"
	},
	"log_router_iam_overly_permissive": {
		"id": "LOG-009",
		"name": "Log Router IAM Overly Permissive",
		"description": "Check for overly permissive logging configuration access",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Broad logging admin access allows attackers to disable logging, create exclusions, or delete logs after compromise"
	},
	"data_access_logs_not_enabled": {
		"id": "LOG-010",
		"name": "Data Access Logs Not Enabled",
		"description": "Check if Data Access logs are enabled for sensitive services",
		"severity": "MEDIUM",
		"cis_benchmark": "2.2",
		"risk_reason": "Without data access logging for storage, BigQuery, and KMS, data theft and key usage cannot be detected"
	}
}

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP LOGGING & MONITORING SECURITY SCANNER")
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

# LOG-001: Check for members exempted from Admin Activity audit logs
def testAdminActivityLogExemptions(project):
	findings = []
	
	policyJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	if policyJson:
		policy       = json.loads(policyJson)
		auditConfigs = policy.get("auditConfigs", [])
		
		for config in auditConfigs:
			service = config.get("service", "")
			for logConfig in config.get("auditLogConfigs", []):
				exempted = logConfig.get("exemptedMembers", [])
				logType  = logConfig.get("logType", "")
				if exempted and logType in ["ADMIN_READ", "ADMIN_WRITE"]:
					for member in exempted:
						findings.append({
							"resource": project,
							"project": project,
							"service": service,
							"member": member,
							"log_type": logType,
							"issue": f"Member {member} exempted from {logType} logs - can perform admin actions without audit trail"
						})
	return findings

# LOG-002: Check for members exempted from Data Access audit logs
def testDataAccessLogExemptions(project):
	findings = []
	
	policyJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	if policyJson:
		policy       = json.loads(policyJson)
		auditConfigs = policy.get("auditConfigs", [])
		
		for config in auditConfigs:
			service = config.get("service", "")
			for logConfig in config.get("auditLogConfigs", []):
				exempted = logConfig.get("exemptedMembers", [])
				logType  = logConfig.get("logType", "")
				if exempted and logType in ["DATA_READ", "DATA_WRITE"]:
					for member in exempted:
						findings.append({
							"resource": project,
							"project": project,
							"service": service,
							"member": member,
							"log_type": logType,
							"issue": f"Member {member} exempted from {logType} logs - can access data without audit trail"
						})
	return findings

# LOG-003: Check for log exclusion filters that may hide malicious activity
def testLogExclusionFilters(project):
	findings = []
	
	suspiciousPatterns = [
		"protoPayload.authenticationInfo",
		"protoPayload.authorizationInfo",
		"severity>=ERROR",
		"severity=CRITICAL",
		"resource.type=\"iam\"",
		"resource.type=\"project\"",
		"resource.type=\"service_account\"",
		"methodName=\"SetIamPolicy\"",
		"methodName=\"CreateServiceAccountKey\"",
		"admin_activity",
		"data_access"
	]
	
	exclusionsJson = runCmd(
		f"gcloud logging sinks list --project={project} --format=json 2>/dev/null"
	)
	
	exclusionsCmd = runCmd(
		f"gcloud logging sinks describe _Default --project={project} --format=json 2>/dev/null"
	)
	
	allExclusionsJson = runCmd(
		f"gcloud alpha logging exclusions list --project={project} --format=json 2>/dev/null"
	)
	
	if allExclusionsJson:
		try:
			exclusions = json.loads(allExclusionsJson)
			for exclusion in exclusions:
				name       = exclusion.get("name", "").split("/")[-1]
				filterExpr = exclusion.get("filter", "")
				disabled   = exclusion.get("disabled", False)
				
				if disabled:
					continue
				
				# Check for suspicious patterns
				for pattern in suspiciousPatterns:
					if pattern.lower() in filterExpr.lower():
						findings.append({
							"resource": name,
							"project": project,
							"filter": filterExpr[:100],
							"suspicious_pattern": pattern,
							"issue": f"Exclusion filter may hide security events: {pattern}"
						})
						break
				
				# Flag any exclusion that affects audit logs
				if "audit" in filterExpr.lower() or "admin" in filterExpr.lower():
					findings.append({
						"resource": name,
						"project": project,
						"filter": filterExpr[:100],
						"issue": "Exclusion filter affects audit logs - review for security impact"
					})
		except json.JSONDecodeError:
			pass
	
	return findings

# LOG-004: Check for log buckets with public or overly permissive access
def testLogBucketPublicAccess(project):
	findings = []
	
	bucketsJson = runCmd(
		f"gcloud logging buckets list --project={project} --format=json 2>/dev/null"
	)
	buckets = json.loads(bucketsJson) if bucketsJson else []
	
	for bucket in buckets:
		bucketName = bucket.get("name", "")
		shortName  = bucketName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud logging buckets get-iam-policy {bucketName} --format=json 2>/dev/null"
		)
		
		if policyJson:
			try:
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
								"issue": f"Log bucket has public access via {member} - logs exposed to everyone"
							})
						elif member.startswith("domain:"):
							findings.append({
								"resource": shortName,
								"project": project,
								"role": role,
								"member": member,
								"issue": f"Log bucket has domain-wide access - all domain users can read logs"
							})
			except json.JSONDecodeError:
				pass
	
	return findings

# LOG-005: Check for subnets without VPC Flow Logs enabled
def testVpcFlowLogsDisabled(project):
	findings = []
	
	subnetsJson = runCmd(
		f"gcloud compute networks subnets list --project={project} --format=json 2>/dev/null"
	)
	subnets     = json.loads(subnetsJson) if subnetsJson else []
	seenSubnets = set()
	
	for subnet in subnets:
		subnetName     = subnet.get("name", "")
		subnetId       = subnet.get("id", "")
		selfLink       = subnet.get("selfLink", "")
		region         = subnet.get("region", "").split("/")[-1]
		network        = subnet.get("network", "").split("/")[-1]
		ipRange        = subnet.get("ipCidrRange", "")
		enableFlowLogs = subnet.get("enableFlowLogs", False)
		logConfig      = subnet.get("logConfig", {})
		purpose        = subnet.get("purpose", "")
		
		if purpose in ["INTERNAL_HTTPS_LOAD_BALANCER", "REGIONAL_MANAGED_PROXY"]:
			continue
		
		if subnetId in seenSubnets:
			continue
		seenSubnets.add(subnetId)
		
		if not enableFlowLogs or not logConfig:
			findings.append({
				"resource": f"{network}/{subnetName}",
				"resource_id": subnetId,
				"self_link": selfLink,
				"subnet": subnetName,
				"network": network,
				"region": region,
				"ip_range": ipRange,
				"project": project,
				"issue": f"VPC Flow Logs disabled on {network}/{subnetName} ({region}) - cannot detect lateral movement"
			})
	return findings

# LOG-006: Check if Cloud DNS logging is disabled
def testDnsLoggingDisabled(project):
	findings = []
	
	policiesJson = runCmd(
		f"gcloud dns policies list --project={project} --format=json 2>/dev/null"
	)
	policies = json.loads(policiesJson) if policiesJson else []
	
	hasLogging = any(
		policy.get("enableLogging", False)
		for policy in policies
	)
	
	zonesJson = runCmd(
		f"gcloud dns managed-zones list --project={project} --format=json 2>/dev/null"
	)
	zones = json.loads(zonesJson) if zonesJson else []
	
	if zones and not hasLogging:
		findings.append({
			"resource": project,
			"project": project,
			"zones_count": len(zones),
			"issue": f"DNS logging disabled for {len(zones)} zone(s) - cannot detect C2 or DNS tunneling"
		})
	return findings

# LOG-007: Check for log buckets that are not locked against deletion
def testLogBucketUnlocked(project):
	findings = []
	
	bucketsJson = runCmd(
		f"gcloud logging buckets list --project={project} --format=json 2>/dev/null"
	)
	buckets = json.loads(bucketsJson) if bucketsJson else []
	
	for bucket in buckets:
		bucketName    = bucket.get("name", "").split("/")[-1]
		locked        = bucket.get("locked", False)
		retentionDays = bucket.get("retentionDays", 30)
		
		if bucketName in ["_Required", "_Default"]:
			continue
		
		if not locked and retentionDays > 30:
			findings.append({
				"resource": bucketName,
				"project": project,
				"retention_days": retentionDays,
				"issue": f"Log bucket with {retentionDays}-day retention is not locked - can be deleted to destroy evidence"
			})
	return findings

# LOG-008: Check for log sinks exporting to external/unknown projects
def testSinkToExternalProject(project):
	findings = []
	
	sinksJson = runCmd(
		f"gcloud logging sinks list --project={project} --format=json 2>/dev/null"
	)
	sinks = json.loads(sinksJson) if sinksJson else []
	
	for sink in sinks:
		sinkName    = sink.get("name", "")
		destination = sink.get("destination", "")
		
		if sinkName.startswith("_"):
			continue
		
		if "bigquery.googleapis.com" in destination:
			if "/projects/" in destination:
				destProject = destination.split("/projects/")[1].split("/")[0]
				if destProject != project:
					findings.append({
						"resource": sinkName,
						"project": project,
						"destination_project": destProject,
						"destination": destination,
						"issue": f"Logs exported to external project {destProject} - verify this is authorized"
					})
		
		elif "storage.googleapis.com" in destination:
			bucketName = destination.split("/")[-1]
			bucketInfo = runCmd(f"gsutil ls -L -b gs://{bucketName} 2>/dev/null | grep 'Location'")
			if not bucketInfo:
				findings.append({
					"resource": sinkName,
					"project": project,
					"destination": destination,
					"issue": f"Logs exported to bucket {bucketName} - verify ownership and access"
				})
		
		elif "pubsub.googleapis.com" in destination:
			if "/projects/" in destination:
				destProject = destination.split("/projects/")[1].split("/")[0]
				if destProject != project:
					findings.append({
						"resource": sinkName,
						"project": project,
						"destination_project": destProject,
						"destination": destination,
						"issue": f"Logs exported to external Pub/Sub in {destProject} - verify this is authorized"
					})
	
	return findings

# LOG-009: Check for overly permissive logging configuration access
def testLogRouterIamOverlyPermissive(project):
	findings = []
	
	policyJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	if not policyJson:
		return findings
	
	policy = json.loads(policyJson)
	
	dangerousRoles = [
		"roles/logging.admin",
		"roles/logging.configWriter",
		"roles/owner",
		"roles/editor"
	]
	
	for binding in policy.get("bindings", []):
		role = binding.get("role", "")
		if role not in dangerousRoles:
			continue
		
		for member in binding.get("members", []):
			if member in ["allUsers", "allAuthenticatedUsers"]:
				findings.append({
					"resource": project,
					"project": project,
					"role": role,
					"member": member,
					"issue": f"Public access to logging config via {role} - anyone can disable logging"
				})
			elif member.startswith("domain:") and role == "roles/logging.admin":
				findings.append({
					"resource": project,
					"project": project,
					"role": role,
					"member": member,
					"issue": f"Domain-wide logging admin access - any domain user can modify logging"
				})
			elif member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
				saEmail   = member.replace("serviceAccount:", "")
				saProject = saEmail.split("@")[1].split(".")[0]
				if saProject not in ["cloudservices", "developer", "system", project]:
					findings.append({
						"resource": project,
						"project": project,
						"role": role,
						"member": member,
						"external_project": saProject,
						"issue": f"External SA from {saProject} has {role} - can modify logging config"
					})
	
	return findings

# LOG-010: Check if Data Access logs are enabled for sensitive services
def testDataAccessLogsNotEnabled(project):
	findings = []
	
	sensitiveServices = [
		"storage.googleapis.com",
		"bigquery.googleapis.com",
		"cloudkms.googleapis.com",
		"secretmanager.googleapis.com",
		"sqladmin.googleapis.com"
	]
	
	policyJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	if not policyJson:
		return findings
	
	policy       = json.loads(policyJson)
	auditConfigs = policy.get("auditConfigs", [])
	
	configuredServices    = set()
	allServicesConfigured = False
	
	for config in auditConfigs:
		service = config.get("service", "")
		if service == "allServices":
			allServicesConfigured = True
			break
		configuredServices.add(service)
	
	if not allServicesConfigured:
		for service in sensitiveServices:
			if service not in configuredServices:
				serviceShort = service.replace(".googleapis.com", "")
				findings.append({
					"resource": project,
					"project": project,
					"service": service,
					"issue": f"Data Access logs not enabled for {serviceShort} - cannot detect data theft"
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
				"resource_id": finding.get("resource_id", ""),
				"network": finding.get("network", ""),
				"region": finding.get("region", ""),
				"service": finding.get("service", ""),
				"member": finding.get("member", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark",
					  "project", "resource", "resource_id", "network", "region", "service", "member", "issue", "risk_reason"]
		with open(csvFile, 'w', newline='') as f:
			writer = csv.DictWriter(f, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
	else:
		print(f"\n[+] No findings to save")

def main():
	parser = argparse.ArgumentParser(
		description="GCP Logging & Monitoring Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python logging_monitoring_security.py --project my-project
  python logging_monitoring_security.py --project my-project --test vpc_flow_logs
  python logging_monitoring_security.py --list-tests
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

		# Run tests
		testFunctions = {
			"admin_activity_log_exemptions":   (testAdminActivityLogExemptions, [project]),
			"data_access_log_exemptions":      (testDataAccessLogExemptions, [project]),
			"log_exclusion_filters":           (testLogExclusionFilters, [project]),
			"log_bucket_public_access":        (testLogBucketPublicAccess, [project]),
			"vpc_flow_logs_disabled":          (testVpcFlowLogsDisabled, [project]),
			"dns_logging_disabled":            (testDnsLoggingDisabled, [project]),
			"log_bucket_unlocked":             (testLogBucketUnlocked, [project]),
			"sink_to_external_project":        (testSinkToExternalProject, [project]),
			"log_router_iam_overly_permissive": (testLogRouterIamOverlyPermissive, [project]),
			"data_access_logs_not_enabled":    (testDataAccessLogsNotEnabled, [project]),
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
