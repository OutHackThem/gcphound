#!/usr/bin/env python3

import json
import csv
import argparse
import subprocess
from datetime import datetime

TESTS = {
	"topic_public_access": {
		"id": "PS-001",
		"name": "Topic Public Access",
		"description": "Check for topics allowing allUsers or allAuthenticatedUsers",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Public topic access allows anyone to publish malicious messages, enabling data injection, command injection via downstream consumers, or DoS attacks"
	},
	"subscription_public_access": {
		"id": "PS-002",
		"name": "Subscription Public Access",
		"description": "Check for subscriptions allowing public access",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Public subscription access allows unauthenticated data exfiltration of all messages including credentials, PII, and business-critical data"
	},
	"subscription_push_auth_missing": {
		"id": "PS-003",
		"name": "Push Subscription No Authentication",
		"description": "Check for push subscriptions without OIDC authentication",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Attacker can spoof push requests to the endpoint, injecting fake messages or causing application logic bypass"
	},
	"subscription_push_http": {
		"id": "PS-004",
		"name": "Push Endpoint Using HTTP",
		"description": "Check for push subscriptions using HTTP instead of HTTPS",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Messages transmitted in plaintext can be intercepted via MitM attacks, exposing sensitive data and auth tokens"
	},
	"topic_external_project_access": {
		"id": "PS-005",
		"name": "Topic Cross-Project Access",
		"description": "Check for topics accessible by external project service accounts",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: External project access enables lateral movement - compromised external project can publish malicious messages or exfiltrate data"
	},
	"subscription_external_project_access": {
		"id": "PS-006",
		"name": "Subscription Cross-Project Access",
		"description": "Check for subscriptions accessible by external project service accounts",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: External project can read all messages from subscription, enabling data exfiltration from compromised external project"
	},
	"push_endpoint_external_domain": {
		"id": "PS-007",
		"name": "Push Endpoint External Domain",
		"description": "Check for push endpoints pointing to non-GCP external domains",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: External push endpoints may exfiltrate data to attacker-controlled infrastructure or be targets for DNS hijacking"
	},
	"topic_overly_permissive_iam": {
		"id": "PS-008",
		"name": "Topic Overly Permissive IAM",
		"description": "Check for topics with domain-wide or overly permissive IAM bindings",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Domain-wide bindings (domain:) allow any user in organization to publish, enabling insider threats and credential abuse"
	},
	"subscription_no_expiration": {
		"id": "PS-009",
		"name": "Subscription No Expiration",
		"description": "Check for subscriptions with expiration disabled and external access",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Subscriptions without expiration combined with external access provide persistent unauthorized data access"
	},
	"bigquery_subscription_no_table_restriction": {
		"id": "PS-010",
		"name": "BigQuery Subscription Unrestricted",
		"description": "Check for BigQuery subscriptions writing to tables without restrictions",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Unrestricted BigQuery writes allow message injection to pollute analytics data or inject malicious payloads into data pipelines"
	}
}

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

# Print script banner
def printBanner():
	print("=" * 70)
	print("GCP PUB/SUB SECURITY SCANNER")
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

# PS-001: Check for topics allowing allUsers or allAuthenticatedUsers
def testTopicPublicAccess(project, topics):
	findings = []
	
	for topic in topics:
		topicFullName = topic.get("name", "")
		topicName     = topicFullName.split("/")[-1]
		
		# Get IAM policy
		policyJson = runCmd(
			f"gcloud pubsub topics get-iam-policy {topicName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member in ["allUsers", "allAuthenticatedUsers"]:
						findings.append({
							"resource": topicName,
							"resource_id": topicFullName,
							"project": project,
							"member": member,
							"role": role,
							"issue": f"Topic allows {member} with role {role} - enables unauthenticated message injection"
						})
	return findings

# PS-002: Check for subscriptions allowing public access
def testSubscriptionPublicAccess(project, subscriptions):
	findings = []
	
	for sub in subscriptions:
		subFullName = sub.get("name", "")
		subName     = subFullName.split("/")[-1]
		
		# Get IAM policy
		policyJson = runCmd(
			f"gcloud pubsub subscriptions get-iam-policy {subName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member in ["allUsers", "allAuthenticatedUsers"]:
						findings.append({
							"resource": subName,
							"resource_id": subFullName,
							"project": project,
							"member": member,
							"role": role,
							"issue": f"Subscription allows {member} with role {role} - enables unauthenticated data exfiltration"
						})
	return findings

# PS-003: Check for push subscriptions without OIDC authentication
def testSubscriptionPushAuthMissing(project, subscriptions):
	findings = []
	
	for sub in subscriptions:
		subFullName  = sub.get("name", "")
		subName      = subFullName.split("/")[-1]
		pushConfig   = sub.get("pushConfig", {})
		
		if pushConfig.get("pushEndpoint"):
			oidcToken = pushConfig.get("oidcToken", {})
			if not oidcToken.get("serviceAccountEmail"):
				findings.append({
					"resource": subName,
					"resource_id": subFullName,
					"project": project,
					"push_endpoint": pushConfig.get("pushEndpoint", ""),
					"issue": f"Push subscription has no OIDC auth - attacker can spoof requests to {pushConfig.get('pushEndpoint', '')}"
				})
	return findings

# PS-004: Check for push subscriptions using HTTP instead of HTTPS
def testSubscriptionPushHttp(project, subscriptions):
	findings = []
	
	for sub in subscriptions:
		subFullName  = sub.get("name", "")
		subName      = subFullName.split("/")[-1]
		pushConfig   = sub.get("pushConfig", {})
		pushEndpoint = pushConfig.get("pushEndpoint", "")
		
		if pushEndpoint and pushEndpoint.startswith("http://"):
			findings.append({
				"resource": subName,
				"resource_id": subFullName,
				"project": project,
				"push_endpoint": pushEndpoint,
				"issue": f"Push endpoint uses HTTP - messages interceptable via MitM at {pushEndpoint}"
			})
	return findings

# PS-005: Check for topics accessible by external project service accounts
def testTopicExternalProjectAccess(project, topics):
	findings = []
	
	for topic in topics:
		topicFullName = topic.get("name", "")
		topicName     = topicFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud pubsub topics get-iam-policy {topicName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					# Check for service accounts from different projects
					if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
						saProject = member.split("@")[1].split(".")[0] if "@" in member else ""
						if saProject and saProject != project:
							findings.append({
								"resource": topicName,
								"resource_id": topicFullName,
								"project": project,
								"member": member,
								"external_project": saProject,
								"role": role,
								"issue": f"Topic accessible by external project {saProject} SA with {role}"
							})
	return findings

# PS-006: Check for subscriptions accessible by external project service accounts
def testSubscriptionExternalProjectAccess(project, subscriptions):
	findings = []
	
	for sub in subscriptions:
		subFullName = sub.get("name", "")
		subName     = subFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud pubsub subscriptions get-iam-policy {subName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
						saProject = member.split("@")[1].split(".")[0] if "@" in member else ""
						if saProject and saProject != project:
							findings.append({
								"resource": subName,
								"resource_id": subFullName,
								"project": project,
								"member": member,
								"external_project": saProject,
								"role": role,
								"issue": f"Subscription accessible by external project {saProject} SA with {role}"
							})
	return findings

# PS-007: Check for push endpoints pointing to non-GCP external domains
def testPushEndpointExternalDomain(project, subscriptions):
	findings = []
	
	# Known GCP/safe domains
	safeDomains = [
		".run.app",  # Cloud Run
		".cloudfunctions.net",  # Cloud Functions
		".appspot.com",  # App Engine
		".googleapis.com",
		".cloud.goog"
	]
	
	for sub in subscriptions:
		subFullName  = sub.get("name", "")
		subName      = subFullName.split("/")[-1]
		pushConfig   = sub.get("pushConfig", {})
		pushEndpoint = pushConfig.get("pushEndpoint", "")
		
		if pushEndpoint:
			# Extract domain from URL
			try:
				from urllib.parse import urlparse
				parsed = urlparse(pushEndpoint)
				domain = parsed.netloc
				
				# Check if domain is external (not a known GCP domain)
				isSafe = any(safe in domain for safe in safeDomains)
				
				if not isSafe and domain:
					findings.append({
						"resource": subName,
						"resource_id": subFullName,
						"project": project,
						"push_endpoint": pushEndpoint,
						"external_domain": domain,
						"issue": f"Push endpoint targets external domain {domain} - potential data exfiltration"
					})
			except Exception:
				pass
	return findings

# PS-008: Check for topics with domain-wide or overly permissive IAM bindings
def testTopicOverlyPermissiveIam(project, topics):
	findings = []
	
	for topic in topics:
		topicFullName = topic.get("name", "")
		topicName     = topicFullName.split("/")[-1]
		
		policyJson = runCmd(
			f"gcloud pubsub topics get-iam-policy {topicName} --project={project} --format=json 2>/dev/null"
		)
		if policyJson:
			policy = json.loads(policyJson)
			for binding in policy.get("bindings", []):
				role = binding.get("role", "")
				for member in binding.get("members", []):
					# Check for domain-wide bindings
					if member.startswith("domain:"):
						findings.append({
							"resource": topicName,
							"resource_id": topicFullName,
							"project": project,
							"member": member,
							"role": role,
							"issue": f"Topic has domain-wide access {member} with {role} - any domain user can access"
						})
					# Check for group bindings with publisher/admin roles
					elif member.startswith("group:") and ("Publisher" in role or "Admin" in role or "Editor" in role):
						findings.append({
							"resource": topicName,
							"resource_id": topicFullName,
							"project": project,
							"member": member,
							"role": role,
							"issue": f"Topic grants {role} to group {member} - broad access risk"
						})
	return findings

# PS-009: Check for subscriptions with expiration disabled and external access
def testSubscriptionNoExpiration(project, subscriptions):
	findings = []
	
	for sub in subscriptions:
		subFullName = sub.get("name", "")
		subName     = subFullName.split("/")[-1]
		
		# Check if expiration is disabled (TTL empty or very long)
		expirationPolicy = sub.get("expirationPolicy", {})
		ttl              = expirationPolicy.get("ttl", "")
		
		# If no TTL or TTL is "never" (empty expirationPolicy means 31 days default, but explicit {} means never)
		hasNoExpiration = not ttl and "expirationPolicy" in sub
		
		if hasNoExpiration:
			# Check if subscription has external access
			policyJson = runCmd(
				f"gcloud pubsub subscriptions get-iam-policy {subName} --project={project} --format=json 2>/dev/null"
			)
			if policyJson:
				policy = json.loads(policyJson)
				for binding in policy.get("bindings", []):
					for member in binding.get("members", []):
						if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
							saProject = member.split("@")[1].split(".")[0] if "@" in member else ""
							if saProject and saProject != project:
								findings.append({
									"resource": subName,
									"resource_id": subFullName,
									"project": project,
									"member": member,
									"issue": f"Subscription never expires and accessible by external project - persistent unauthorized access"
								})
								break
	return findings

# PS-010: Check for BigQuery subscriptions without write restrictions
def testBigquerySubscriptionNoTableRestriction(project, subscriptions):
	findings = []
	
	for sub in subscriptions:
		subFullName    = sub.get("name", "")
		subName        = subFullName.split("/")[-1]
		bigqueryConfig = sub.get("bigqueryConfig", {})
		
		if bigqueryConfig:
			table = bigqueryConfig.get("table", "")
			# Check if subscription has public or broad access
			policyJson = runCmd(
				f"gcloud pubsub subscriptions get-iam-policy {subName} --project={project} --format=json 2>/dev/null"
			)
			if policyJson:
				policy = json.loads(policyJson)
				for binding in policy.get("bindings", []):
					for member in binding.get("members", []):
						if member in ["allUsers", "allAuthenticatedUsers"] or member.startswith("domain:"):
							findings.append({
								"resource": subName,
								"resource_id": subFullName,
								"project": project,
								"bigquery_table": table,
								"member": member,
								"issue": f"BigQuery subscription with broad access ({member}) writes to {table} - data injection risk"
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
				"member": finding.get("member", ""),
				"role": finding.get("role", ""),
				"push_endpoint": finding.get("push_endpoint", ""),
				"external_project": finding.get("external_project", ""),
				"external_domain": finding.get("external_domain", ""),
				"bigquery_table": finding.get("bigquery_table", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
					  "project", "resource", "resource_id", "member", "role", "push_endpoint",
					  "external_project", "external_domain", "bigquery_table", "issue", "risk_reason"]
		
		with open(csvFile, 'w', newline='') as f:
			writer = csv.DictWriter(f, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		
		print(f"\n[+] Results saved to: {csvFile}")
		return len(csvRows)
	return 0

def main():
	parser = argparse.ArgumentParser(
		description="GCP Pub/Sub Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python pubsub_security.py --project my-project
  python pubsub_security.py --project my-project --test topic_public_access
  python pubsub_security.py --csv results.csv
  python pubsub_security.py --list-tests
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

		# Fetch Pub/Sub topics
		topicsJson = runCmd(f"gcloud pubsub topics list --project={project} --format=json 2>/dev/null")
		topics     = json.loads(topicsJson) if topicsJson else []
		print(f"  Found {len(topics)} topic(s)")

		# Fetch Pub/Sub subscriptions
		subsJson      = runCmd(f"gcloud pubsub subscriptions list --project={project} --format=json 2>/dev/null")
		subscriptions = json.loads(subsJson) if subsJson else []
		print(f"  Found {len(subscriptions)} subscription(s)")

		if not topics and not subscriptions:
			print("  No resources to scan")
			continue

		# Run tests - exploitable security checks only
		testFunctions = {
			"topic_public_access": (testTopicPublicAccess, [project, topics]),
			"subscription_public_access": (testSubscriptionPublicAccess, [project, subscriptions]),
			"subscription_push_auth_missing": (testSubscriptionPushAuthMissing, [project, subscriptions]),
			"subscription_push_http": (testSubscriptionPushHttp, [project, subscriptions]),
			"topic_external_project_access": (testTopicExternalProjectAccess, [project, topics]),
			"subscription_external_project_access": (testSubscriptionExternalProjectAccess, [project, subscriptions]),
			"push_endpoint_external_domain": (testPushEndpointExternalDomain, [project, subscriptions]),
			"topic_overly_permissive_iam": (testTopicOverlyPermissiveIam, [project, topics]),
			"subscription_no_expiration": (testSubscriptionNoExpiration, [project, subscriptions]),
			"bigquery_subscription_no_table_restriction": (testBigquerySubscriptionNoTableRestriction, [project, subscriptions]),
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
