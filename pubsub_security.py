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
from urllib.parse import urlparse

# Optional progress bar - falls back to no-op if tqdm not installed
try:
	from tqdm import tqdm
except ImportError:
	def tqdm(iterable, **kwargs):
		return iterable
	tqdm.write = print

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

TEST_DEPENDENCIES = {
	"topic_public_access": {"topics", "topic_iam"},
	"subscription_public_access": {"subscriptions", "subscription_iam"},
	"subscription_push_auth_missing": {"subscriptions"},
	"subscription_push_http": {"subscriptions"},
	"topic_external_project_access": {"topics", "topic_iam"},
	"subscription_external_project_access": {"subscriptions", "subscription_iam"},
	"push_endpoint_external_domain": {"subscriptions"},
	"topic_overly_permissive_iam": {"topics", "topic_iam"},
	"subscription_no_expiration": {"subscriptions", "subscription_iam"},
	"bigquery_subscription_no_table_restriction": {"subscriptions", "subscription_iam"},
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
	print("GCP PUB/SUB SECURITY SCANNER")
	print(f"Scan Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
	print("=" * 70)


# Print all tests that will be executed

def printTests():
	print("\nTESTS TO BE EXECUTED:")
	print("-" * 70)
	for _, testInfo in TESTS.items():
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


def collectTopics(ctx):
	ctx["topics"] = runCmdJsonWithSpinner(
		["gcloud", "pubsub", "topics", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="pubsub.topics.list",
	)


def collectSubscriptions(ctx):
	ctx["subscriptions"] = runCmdJsonWithSpinner(
		["gcloud", "pubsub", "subscriptions", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="pubsub.subscriptions.list",
	)


def collectTopicIam(ctx):
	project = ctx["project"]
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]

	def fetch(topic):
		topicFullName = topic.get("name", "")
		topicName = topicFullName.split("/")[-1]
		policy = runCmdJson(
			["gcloud", "pubsub", "topics", "get-iam-policy", topicName, f"--project={project}", "--format=json"],
			expect="dict",
			errors=errors,
			label=f"pubsub.topics.get-iam-policy:{topicName}",
		)
		return topicFullName, policy

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, topic): topic for topic in ctx["topics"]}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting topic IAM", unit="topic", leave=False):
			topicFullName, policy = future.result()
			if topicFullName:
				ctx["topic_iam"][topicFullName] = policy


def collectSubscriptionIam(ctx):
	project = ctx["project"]
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]

	def fetch(sub):
		subFullName = sub.get("name", "")
		subName = subFullName.split("/")[-1]
		policy = runCmdJson(
			["gcloud", "pubsub", "subscriptions", "get-iam-policy", subName, f"--project={project}", "--format=json"],
			expect="dict",
			errors=errors,
			label=f"pubsub.subscriptions.get-iam-policy:{subName}",
		)
		return subFullName, policy

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, sub): sub for sub in ctx["subscriptions"]}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting subscription IAM", unit="subscription", leave=False):
			subFullName, policy = future.result()
			if subFullName:
				ctx["subscription_iam"][subFullName] = policy


# Evaluators

def evaluateTopicPublicAccess(ctx):
	findings = []
	for topic in ctx["topics"]:
		topicFullName = topic.get("name", "")
		topicName = topicFullName.split("/")[-1]
		policy = ctx["topic_iam"].get(topicFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member in ["allUsers", "allAuthenticatedUsers"]:
					findings.append({
						"resource": topicName,
						"resource_id": topicFullName,
						"project": ctx["project"],
						"member": member,
						"role": role,
						"issue": f"Topic allows {member} with role {role} - enables unauthenticated message injection",
					})
	return findings


def evaluateSubscriptionPublicAccess(ctx):
	findings = []
	for sub in ctx["subscriptions"]:
		subFullName = sub.get("name", "")
		subName = subFullName.split("/")[-1]
		policy = ctx["subscription_iam"].get(subFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member in ["allUsers", "allAuthenticatedUsers"]:
					findings.append({
						"resource": subName,
						"resource_id": subFullName,
						"project": ctx["project"],
						"member": member,
						"role": role,
						"issue": f"Subscription allows {member} with role {role} - enables unauthenticated data exfiltration",
					})
	return findings


def evaluateSubscriptionPushAuthMissing(ctx):
	findings = []
	for sub in ctx["subscriptions"]:
		subFullName = sub.get("name", "")
		subName = subFullName.split("/")[-1]
		pushConfig = sub.get("pushConfig", {})
		if pushConfig.get("pushEndpoint"):
			oidcToken = pushConfig.get("oidcToken", {})
			if not oidcToken.get("serviceAccountEmail"):
				findings.append({
					"resource": subName,
					"resource_id": subFullName,
					"project": ctx["project"],
					"push_endpoint": pushConfig.get("pushEndpoint", ""),
					"issue": f"Push subscription has no OIDC auth - attacker can spoof requests to {pushConfig.get('pushEndpoint', '')}",
				})
	return findings


def evaluateSubscriptionPushHttp(ctx):
	findings = []
	for sub in ctx["subscriptions"]:
		subFullName = sub.get("name", "")
		subName = subFullName.split("/")[-1]
		pushEndpoint = sub.get("pushConfig", {}).get("pushEndpoint", "")
		if pushEndpoint.startswith("http://"):
			findings.append({
				"resource": subName,
				"resource_id": subFullName,
				"project": ctx["project"],
				"push_endpoint": pushEndpoint,
				"issue": f"Push endpoint uses HTTP - messages interceptable via MitM at {pushEndpoint}",
			})
	return findings


def evaluateTopicExternalProjectAccess(ctx):
	findings = []
	project = ctx["project"]
	for topic in ctx["topics"]:
		topicFullName = topic.get("name", "")
		topicName = topicFullName.split("/")[-1]
		policy = ctx["topic_iam"].get(topicFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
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
							"issue": f"Topic accessible by external project {saProject} SA with {role}",
						})
	return findings


def evaluateSubscriptionExternalProjectAccess(ctx):
	findings = []
	project = ctx["project"]
	for sub in ctx["subscriptions"]:
		subFullName = sub.get("name", "")
		subName = subFullName.split("/")[-1]
		policy = ctx["subscription_iam"].get(subFullName, {})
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
							"issue": f"Subscription accessible by external project {saProject} SA with {role}",
						})
	return findings


def evaluatePushEndpointExternalDomain(ctx):
	findings = []
	safeDomains = [".run.app", ".cloudfunctions.net", ".appspot.com", ".googleapis.com", ".cloud.goog"]
	for sub in ctx["subscriptions"]:
		subFullName = sub.get("name", "")
		subName = subFullName.split("/")[-1]
		pushEndpoint = sub.get("pushConfig", {}).get("pushEndpoint", "")
		if pushEndpoint:
			try:
				domain = urlparse(pushEndpoint).netloc
				isSafe = any(safe in domain for safe in safeDomains)
				if not isSafe and domain:
					findings.append({
						"resource": subName,
						"resource_id": subFullName,
						"project": ctx["project"],
						"push_endpoint": pushEndpoint,
						"external_domain": domain,
						"issue": f"Push endpoint targets external domain {domain} - potential data exfiltration",
					})
			except Exception:
				pass
	return findings


def evaluateTopicOverlyPermissiveIam(ctx):
	findings = []
	for topic in ctx["topics"]:
		topicFullName = topic.get("name", "")
		topicName = topicFullName.split("/")[-1]
		policy = ctx["topic_iam"].get(topicFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member.startswith("domain:"):
					findings.append({
						"resource": topicName,
						"resource_id": topicFullName,
						"project": ctx["project"],
						"member": member,
						"role": role,
						"issue": f"Topic has domain-wide access {member} with {role} - any domain user can access",
					})
				elif member.startswith("group:") and ("Publisher" in role or "Admin" in role or "Editor" in role):
					findings.append({
						"resource": topicName,
						"resource_id": topicFullName,
						"project": ctx["project"],
						"member": member,
						"role": role,
						"issue": f"Topic grants {role} to group {member} - broad access risk",
					})
	return findings


def evaluateSubscriptionNoExpiration(ctx):
	findings = []
	project = ctx["project"]
	for sub in ctx["subscriptions"]:
		subFullName = sub.get("name", "")
		subName = subFullName.split("/")[-1]
		expirationPolicy = sub.get("expirationPolicy", {})
		ttl = expirationPolicy.get("ttl", "")
		hasNoExpiration = not ttl and "expirationPolicy" in sub
		if hasNoExpiration:
			policy = ctx["subscription_iam"].get(subFullName, {})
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
								"issue": "Subscription never expires and accessible by external project - persistent unauthorized access",
							})
							break
	return findings


def evaluateBigquerySubscriptionNoTableRestriction(ctx):
	findings = []
	for sub in ctx["subscriptions"]:
		subFullName = sub.get("name", "")
		subName = subFullName.split("/")[-1]
		bigqueryConfig = sub.get("bigqueryConfig", {})
		if bigqueryConfig:
			table = bigqueryConfig.get("table", "")
			policy = ctx["subscription_iam"].get(subFullName, {})
			for binding in policy.get("bindings", []):
				for member in binding.get("members", []):
					if member in ["allUsers", "allAuthenticatedUsers"] or member.startswith("domain:"):
						findings.append({
							"resource": subName,
							"resource_id": subFullName,
							"project": ctx["project"],
							"bigquery_table": table,
							"member": member,
							"issue": f"BigQuery subscription with broad access ({member}) writes to {table} - data injection risk",
						})
	return findings


TEST_EVALUATORS = {
	"topic_public_access": evaluateTopicPublicAccess,
	"subscription_public_access": evaluateSubscriptionPublicAccess,
	"subscription_push_auth_missing": evaluateSubscriptionPushAuthMissing,
	"subscription_push_http": evaluateSubscriptionPushHttp,
	"topic_external_project_access": evaluateTopicExternalProjectAccess,
	"subscription_external_project_access": evaluateSubscriptionExternalProjectAccess,
	"push_endpoint_external_domain": evaluatePushEndpointExternalDomain,
	"topic_overly_permissive_iam": evaluateTopicOverlyPermissiveIam,
	"subscription_no_expiration": evaluateSubscriptionNoExpiration,
	"bigquery_subscription_no_table_restriction": evaluateBigquerySubscriptionNoTableRestriction,
}


def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"workers": args.workers,
		"topics": [],
		"subscriptions": [],
		"topic_iam": {},
		"subscription_iam": {},
		"errors": [],
		"profile": {},
	}
	deps = getTestDependencies(selectedTests)
	phases = []
	if "topics" in deps or "topic_iam" in deps:
		phases.append("topics")
	if "subscriptions" in deps or "subscription_iam" in deps:
		phases.append("subscriptions")

	for phase in tqdm(phases, desc="    Core collection", unit="step", leave=False):
		if phase == "topics":
			start = time.time()
			collectTopics(ctx)
			ctx["profile"]["topics_collection_s"] = time.time() - start
			if "topic_iam" in deps and ctx["topics"]:
				start = time.time()
				collectTopicIam(ctx)
				ctx["profile"]["topic_iam_collection_s"] = time.time() - start
		elif phase == "subscriptions":
			start = time.time()
			collectSubscriptions(ctx)
			ctx["profile"]["subscriptions_collection_s"] = time.time() - start
			if "subscription_iam" in deps and ctx["subscriptions"]:
				start = time.time()
				collectSubscriptionIam(ctx)
				ctx["profile"]["subscription_iam_collection_s"] = time.time() - start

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
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", "project", "resource", "resource_id", "member", "role", "push_endpoint", "external_project", "external_domain", "bigquery_table", "issue", "risk_reason"]
		with open(csvFile, "w", newline="") as f:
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
	parser.add_argument("--workers", type=int, default=4, help="Max concurrent CLI collectors (default: 4)")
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
		print(f"PROJECT: {project} | Pub/Sub Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['topics'])} topic(s)")
		print(f"  Found {len(ctx['subscriptions'])} subscription(s)")

		if not ctx["topics"] and not ctx["subscriptions"]:
			print("  No resources to scan")
			continue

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
			allResults["findings"].setdefault(testKey, []).extend(findings)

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
