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

TEST_DEPENDENCIES = {
	"admin_activity_log_exemptions": {"project_policy"},
	"data_access_log_exemptions": {"project_policy"},
	"log_exclusion_filters": {"log_exclusions"},
	"log_bucket_public_access": {"log_buckets", "log_bucket_iam"},
	"vpc_flow_logs_disabled": {"subnets"},
	"dns_logging_disabled": {"dns_policies", "dns_zones"},
	"log_bucket_unlocked": {"log_buckets"},
	"sink_to_external_project": {"sinks", "storage_bucket_metadata"},
	"log_router_iam_overly_permissive": {"project_policy"},
	"data_access_logs_not_enabled": {"project_policy"},
}

SUSPICIOUS_PATTERNS = [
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

SENSITIVE_SERVICES = [
	"storage.googleapis.com",
	"bigquery.googleapis.com",
	"cloudkms.googleapis.com",
	"secretmanager.googleapis.com",
	"sqladmin.googleapis.com"
]

DANGEROUS_LOGGING_ROLES = [
	"roles/logging.admin",
	"roles/logging.configWriter",
	"roles/owner",
	"roles/editor"
]


# Execute command and return raw output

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


# Execute command and parse JSON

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


# Execute command and parse JSON with spinner/timing
def runCmdJsonWithSpinner(cmdArgs, expect="list", timeout=60, errors=None, label="", showProgress=True):
	defaultValue = [] if expect == "list" else {}
	result = {"data": defaultValue}
	isTty		 = sys.stdout.isatty()
	start		 = time.time()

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
			print(f"\r		{label} ... {frames[frameIndex % len(frames)]} {elapsed:.1f}s", end="", flush=True)
			frameIndex += 1
			thread.join(0.1)
		thread.join()
		elapsed = time.time() - start
		print(f"\r		{label} done in {elapsed:.1f}s{' ' * 24}")
	else:
		print(f"	  {label} started")
		thread.join()
		elapsed = time.time() - start
		print(f"	  {label} done in {elapsed:.1f}s")

	return result["data"]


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


# Resolve test dependency keys

def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


# Extract project from sink destination URI

def extractDestinationProject(destination):
	if "/projects/" not in destination:
		return ""
	return destination.split("/projects/")[1].split("/")[0]


# Extract bucket name from logging sink destination URI

def extractBucketName(destination):
	if not destination.startswith("storage.googleapis.com"):
		return ""
	tail = destination.replace("storage.googleapis.com", "").lstrip("/")
	if not tail:
		return ""
	return tail.split("/")[0]


# Collect project IAM policy once

def collectProjectPolicy(ctx):
	project = ctx["project"]
	ctx["project_policy"] = runCmdJsonWithSpinner(
		["gcloud", "projects", "get-iam-policy", project, "--format=json"],
		expect="dict",
		errors=ctx["errors"],
		label="projects.get-iam-policy",
	)


# Collect logging exclusions once

def collectLogExclusions(ctx):
	project = ctx["project"]
	ctx["log_exclusions"] = runCmdJsonWithSpinner(
		["gcloud", "alpha", "logging", "exclusions", "list", f"--project={project}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="logging.exclusions.list",
	)


# Collect logging buckets once

def collectLogBuckets(ctx):
	project = ctx["project"]
	ctx["log_buckets"] = runCmdJsonWithSpinner(
		["gcloud", "logging", "buckets", "list", f"--project={project}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="logging.buckets.list",
	)


# Collect IAM policy per log bucket

def collectLogBucketIam(ctx):
	project = ctx["project"]
	workers = max(1, ctx["workers"])
	errors	= ctx["errors"]

	def fetch(bucket):
		bucketFullName = bucket.get("name", "")
		if not bucketFullName:
			return "", {}
		policy = runCmdJson(
			["gcloud", "logging", "buckets", "get-iam-policy", bucketFullName, f"--project={project}", "--format=json"],
			expect="dict",
			errors=errors,
			label=f"logging.buckets.get-iam-policy:{bucketFullName}",
		)
		return bucketFullName, policy

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, bucket): bucket for bucket in ctx["log_buckets"]}
		for future in tqdm(as_completed(futures), total=len(futures), desc="	Collecting log bucket IAM", unit="bucket", leave=False):
			bucketFullName, policy = future.result()
			if bucketFullName:
				ctx["log_bucket_iam"][bucketFullName] = policy


# Collect subnets once

def collectSubnets(ctx):
	project = ctx["project"]
	ctx["subnets"] = runCmdJsonWithSpinner(
		["gcloud", "compute", "networks", "subnets", "list", f"--project={project}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="compute.subnets.list",
	)


# Collect DNS policies once

def collectDnsPolicies(ctx):
	project = ctx["project"]
	ctx["dns_policies"] = runCmdJsonWithSpinner(
		["gcloud", "dns", "policies", "list", f"--project={project}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="dns.policies.list",
	)


# Collect DNS managed zones once

def collectDnsZones(ctx):
	project = ctx["project"]
	ctx["dns_zones"] = runCmdJsonWithSpinner(
		["gcloud", "dns", "managed-zones", "list", f"--project={project}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="dns.managed-zones.list",
	)


# Collect sinks once

def collectSinks(ctx):
	project = ctx["project"]
	ctx["sinks"] = runCmdJsonWithSpinner(
		["gcloud", "logging", "sinks", "list", f"--project={project}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="logging.sinks.list",
	)


# Collect metadata for sink destination storage buckets

def collectStorageBucketMetadata(ctx):
	workers = max(1, ctx["workers"])
	errors	= ctx["errors"]
	bucketNames = sorted({
		extractBucketName(sink.get("destination", ""))
		for sink in ctx["sinks"]
		if extractBucketName(sink.get("destination", ""))
	})

	def fetch(bucketName):
		metadata = runCmdJson(
			["gcloud", "storage", "buckets", "describe", f"gs://{bucketName}", "--format=json"],
			expect="dict",
			errors=errors,
			label=f"storage.buckets.describe:{bucketName}",
		)
		return bucketName, metadata

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, bucketName): bucketName for bucketName in bucketNames}
		for future in tqdm(as_completed(futures), total=len(futures), desc="	Collecting storage bucket metadata", unit="bucket", leave=False):
			bucketName, metadata = future.result()
			ctx["storage_bucket_metadata"][bucketName] = metadata


# Build project context and collect only required dependencies

def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"workers": args.workers,
		"project_policy": {},
		"log_exclusions": [],
		"log_buckets": [],
		"log_bucket_iam": {},
		"subnets": [],
		"dns_policies": [],
		"dns_zones": [],
		"sinks": [],
		"storage_bucket_metadata": {},
		"errors": [],
		"profile": {},
	}

	deps = getTestDependencies(selectedTests)
	phases = []

	if "project_policy" in deps:
		phases.append("project_policy")
	if "log_exclusions" in deps:
		phases.append("log_exclusions")
	if "log_buckets" in deps or "log_bucket_iam" in deps:
		phases.append("log_buckets")
	if "subnets" in deps:
		phases.append("subnets")
	if "dns_policies" in deps:
		phases.append("dns_policies")
	if "dns_zones" in deps:
		phases.append("dns_zones")
	if "sinks" in deps or "storage_bucket_metadata" in deps:
		phases.append("sinks")

	for phase in tqdm(phases, desc="	Core collection", unit="step", leave=False):
		if phase == "project_policy":
			start = time.time()
			collectProjectPolicy(ctx)
			ctx["profile"]["project_policy_collection_s"] = time.time() - start
		elif phase == "log_exclusions":
			start = time.time()
			collectLogExclusions(ctx)
			ctx["profile"]["log_exclusions_collection_s"] = time.time() - start
		elif phase == "log_buckets":
			start = time.time()
			collectLogBuckets(ctx)
			ctx["profile"]["log_buckets_collection_s"] = time.time() - start
			if "log_bucket_iam" in deps and ctx["log_buckets"]:
				start = time.time()
				collectLogBucketIam(ctx)
				ctx["profile"]["log_bucket_iam_collection_s"] = time.time() - start
		elif phase == "subnets":
			start = time.time()
			collectSubnets(ctx)
			ctx["profile"]["subnets_collection_s"] = time.time() - start
		elif phase == "dns_policies":
			start = time.time()
			collectDnsPolicies(ctx)
			ctx["profile"]["dns_policies_collection_s"] = time.time() - start
		elif phase == "dns_zones":
			start = time.time()
			collectDnsZones(ctx)
			ctx["profile"]["dns_zones_collection_s"] = time.time() - start
		elif phase == "sinks":
			start = time.time()
			collectSinks(ctx)
			ctx["profile"]["sinks_collection_s"] = time.time() - start
			if "storage_bucket_metadata" in deps and ctx["sinks"]:
				start = time.time()
				collectStorageBucketMetadata(ctx)
				ctx["profile"]["storage_bucket_metadata_collection_s"] = time.time() - start

	return ctx


# LOG-001 evaluator

def evaluateAdminActivityLogExemptions(ctx):
	findings = []
	policy = ctx["project_policy"]

	for config in policy.get("auditConfigs", []):
		service = config.get("service", "")
		for logConfig in config.get("auditLogConfigs", []):
			exempted = logConfig.get("exemptedMembers", [])
			logType = logConfig.get("logType", "")
			if exempted and logType in ["ADMIN_READ", "ADMIN_WRITE"]:
				for member in exempted:
					findings.append({
						"resource": ctx["project"],
						"project": ctx["project"],
						"service": service,
						"member": member,
						"log_type": logType,
						"issue": f"Member {member} exempted from {logType} logs - can perform admin actions without audit trail"
					})

	return findings


# LOG-002 evaluator

def evaluateDataAccessLogExemptions(ctx):
	findings = []
	policy = ctx["project_policy"]

	for config in policy.get("auditConfigs", []):
		service = config.get("service", "")
		for logConfig in config.get("auditLogConfigs", []):
			exempted = logConfig.get("exemptedMembers", [])
			logType = logConfig.get("logType", "")
			if exempted and logType in ["DATA_READ", "DATA_WRITE"]:
				for member in exempted:
					findings.append({
						"resource": ctx["project"],
						"project": ctx["project"],
						"service": service,
						"member": member,
						"log_type": logType,
						"issue": f"Member {member} exempted from {logType} logs - can access data without audit trail"
					})

	return findings


# LOG-003 evaluator

def evaluateLogExclusionFilters(ctx):
	findings = []

	for exclusion in ctx["log_exclusions"]:
		name	   = exclusion.get("name", "").split("/")[-1]
		filterExpr = exclusion.get("filter", "")
		disabled   = exclusion.get("disabled", False)

		if disabled:
			continue

		for pattern in SUSPICIOUS_PATTERNS:
			if pattern.lower() in filterExpr.lower():
				findings.append({
					"resource": name,
					"project": ctx["project"],
					"filter": filterExpr[:100],
					"suspicious_pattern": pattern,
					"issue": f"Exclusion filter may hide security events: {pattern}"
				})
				break

		if "audit" in filterExpr.lower() or "admin" in filterExpr.lower():
			findings.append({
				"resource": name,
				"project": ctx["project"],
				"filter": filterExpr[:100],
				"issue": "Exclusion filter affects audit logs - review for security impact"
			})

	return findings


# LOG-004 evaluator

def evaluateLogBucketPublicAccess(ctx):
	findings = []

	for bucket in ctx["log_buckets"]:
		bucketFullName = bucket.get("name", "")
		shortName	   = bucketFullName.split("/")[-1]
		policy		   = ctx["log_bucket_iam"].get(bucketFullName, {})

		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member in ["allUsers", "allAuthenticatedUsers"]:
					findings.append({
						"resource": shortName,
						"project": ctx["project"],
						"role": role,
						"member": member,
						"issue": f"Log bucket has public access via {member} - logs exposed to everyone"
					})
				elif member.startswith("domain:"):
					findings.append({
						"resource": shortName,
						"project": ctx["project"],
						"role": role,
						"member": member,
						"issue": "Log bucket has domain-wide access - all domain users can read logs"
					})

	return findings


# LOG-005 evaluator

def evaluateVpcFlowLogsDisabled(ctx):
	findings = []
	seenSubnets = set()

	for subnet in ctx["subnets"]:
		subnetName	   = subnet.get("name", "")
		subnetId	   = subnet.get("id", "")
		selfLink	   = subnet.get("selfLink", "")
		region		   = subnet.get("region", "").split("/")[-1]
		network		   = subnet.get("network", "").split("/")[-1]
		ipRange		   = subnet.get("ipCidrRange", "")
		enableFlowLogs = subnet.get("enableFlowLogs", False)
		logConfig	   = subnet.get("logConfig", {})
		purpose		   = subnet.get("purpose", "")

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
				"project": ctx["project"],
				"issue": f"VPC Flow Logs disabled on {network}/{subnetName} ({region}) - cannot detect lateral movement"
			})

	return findings


# LOG-006 evaluator

def evaluateDnsLoggingDisabled(ctx):
	findings = []
	hasLogging = any(policy.get("enableLogging", False) for policy in ctx["dns_policies"])

	if ctx["dns_zones"] and not hasLogging:
		findings.append({
			"resource": ctx["project"],
			"project": ctx["project"],
			"zones_count": len(ctx["dns_zones"]),
			"issue": f"DNS logging disabled for {len(ctx['dns_zones'])} zone(s) - cannot detect C2 or DNS tunneling"
		})

	return findings


# LOG-007 evaluator

def evaluateLogBucketUnlocked(ctx):
	findings = []

	for bucket in ctx["log_buckets"]:
		bucketName = bucket.get("name", "").split("/")[-1]
		locked = bucket.get("locked", False)
		retentionDays = bucket.get("retentionDays", 30)

		if bucketName in ["_Required", "_Default"]:
			continue

		if not locked and retentionDays > 30:
			findings.append({
				"resource": bucketName,
				"project": ctx["project"],
				"retention_days": retentionDays,
				"issue": f"Log bucket with {retentionDays}-day retention is not locked - can be deleted to destroy evidence"
			})

	return findings


# LOG-008 evaluator

def evaluateSinkToExternalProject(ctx):
	findings = []
	project	 = ctx["project"]

	for sink in ctx["sinks"]:
		sinkName	= sink.get("name", "")
		destination = sink.get("destination", "")

		if sinkName.startswith("_"):
			continue

		if "bigquery.googleapis.com" in destination:
			destProject = extractDestinationProject(destination)
			if destProject and destProject != project:
				findings.append({
					"resource": sinkName,
					"project": project,
					"destination_project": destProject,
					"destination": destination,
					"issue": f"Logs exported to external project {destProject} - verify this is authorized"
				})

		elif destination.startswith("storage.googleapis.com"):
			bucketName = extractBucketName(destination)
			bucketMetadata = ctx["storage_bucket_metadata"].get(bucketName, {})
			if not bucketMetadata:
				findings.append({
					"resource": sinkName,
					"project": project,
					"destination": destination,
					"issue": f"Logs exported to bucket {bucketName} - verify ownership and access"
				})

		elif "pubsub.googleapis.com" in destination:
			destProject = extractDestinationProject(destination)
			if destProject and destProject != project:
				findings.append({
					"resource": sinkName,
					"project": project,
					"destination_project": destProject,
					"destination": destination,
					"issue": f"Logs exported to external Pub/Sub in {destProject} - verify this is authorized"
				})

	return findings


# LOG-009 evaluator

def evaluateLogRouterIamOverlyPermissive(ctx):
	findings = []
	policy	= ctx["project_policy"]
	project = ctx["project"]

	for binding in policy.get("bindings", []):
		role = binding.get("role", "")
		if role not in DANGEROUS_LOGGING_ROLES:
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
					"issue": "Domain-wide logging admin access - any domain user can modify logging"
				})
			elif member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
				saEmail	  = member.replace("serviceAccount:", "")
				saProject = saEmail.split("@")[1].split(".")[0] if "@" in saEmail else ""
				if saProject and saProject not in ["cloudservices", "developer", "system", project]:
					findings.append({
						"resource": project,
						"project": project,
						"role": role,
						"member": member,
						"external_project": saProject,
						"issue": f"External SA from {saProject} has {role} - can modify logging config"
					})

	return findings


# LOG-010 evaluator

def evaluateDataAccessLogsNotEnabled(ctx):
	findings = []
	policy = ctx["project_policy"]

	configuredServices = set()
	allServicesConfigured = False

	for config in policy.get("auditConfigs", []):
		service = config.get("service", "")
		if service == "allServices":
			allServicesConfigured = True
			break
		configuredServices.add(service)

	if not allServicesConfigured:
		for service in SENSITIVE_SERVICES:
			if service not in configuredServices:
				serviceShort = service.replace(".googleapis.com", "")
				findings.append({
					"resource": ctx["project"],
					"project": ctx["project"],
					"service": service,
					"issue": f"Data Access logs not enabled for {serviceShort} - cannot detect data theft"
				})

	return findings


TEST_EVALUATORS = {
	"admin_activity_log_exemptions": evaluateAdminActivityLogExemptions,
	"data_access_log_exemptions": evaluateDataAccessLogExemptions,
	"log_exclusion_filters": evaluateLogExclusionFilters,
	"log_bucket_public_access": evaluateLogBucketPublicAccess,
	"vpc_flow_logs_disabled": evaluateVpcFlowLogsDisabled,
	"dns_logging_disabled": evaluateDnsLoggingDisabled,
	"log_bucket_unlocked": evaluateLogBucketUnlocked,
	"sink_to_external_project": evaluateSinkToExternalProject,
	"log_router_iam_overly_permissive": evaluateLogRouterIamOverlyPermissive,
	"data_access_logs_not_enabled": evaluateDataAccessLogsNotEnabled,
}


# Run selected evaluator

def runEvaluator(testKey, ctx):
	return TEST_EVALUATORS[testKey](ctx)


# Save all findings to CSV file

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
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", "project", "resource", "resource_id", "network", "region", "service", "member", "issue", "risk_reason"]
		with open(csvFile, "w", newline="") as fileObj:
			writer = csv.DictWriter(fileObj, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
	else:
		print("\n[+] No findings to save")


# Print profile timing when requested

def printProfile(projectProfile):
	if not projectProfile:
		return
	print("\nPROFILE TIMINGS")
	print("-" * 70)
	for label, elapsed in projectProfile.items():
		print(f"  {label}: {elapsed:.2f}s")


# Parse args and run scan

def main():
	parser = argparse.ArgumentParser(
		description="GCP Logging & Monitoring Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python logging_monitoring_security.py --project my-project
  python logging_monitoring_security.py --project my-project --test vpc_flow_logs_disabled
  python logging_monitoring_security.py --list-tests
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

	printBanner()
	printTests()

	projects = getProjects(args.project)
	if not projects:
		print("ERROR: No projects found.")
		return

	selectedTests = [args.test] if args.test else list(TESTS.keys())
	invalidTests = [testKey for testKey in selectedTests if testKey not in TESTS]
	if invalidTests:
		print(f"ERROR: Unknown test(s): {', '.join(invalidTests)}")
		print("Use --list-tests to view valid test keys.")
		return

	print(f"\nScanning {len(projects)} project(s)...\n")

	allResults = {
		"scan_time": datetime.now().isoformat(),
		"projects_scanned": len(projects),
		"findings": {},
	}
	profileByProject = {}

	for project in projects:
		print(f"\n{'=' * 70}")
		print(f"PROJECT: {project} | Logging/Monitoring Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)

		for testKey in selectedTests:
			testInfo = TESTS[testKey]
			print(f"\n\t[{testInfo['id']}] Running: {testInfo['name']}...")

			start = time.time()
			findings = runEvaluator(testKey, ctx)
			ctx["profile"][f"eval_{testKey}_s"] = time.time() - start

			if findings:
				print(f"\t	FAIL: {len(findings)} finding(s)")
				for finding in findings:
					print(f"\t\t- {finding.get('resource', 'N/A')}: {finding.get('issue', '')}")
			else:
				print("\t  PASS: No issues found")

			if testKey not in allResults["findings"]:
				allResults["findings"][testKey] = []
			allResults["findings"][testKey].extend(findings)

		if ctx["errors"]:
			print(f"\n	WARN: {len(ctx['errors'])} collector/evaluator command error(s) encountered")

		if args.profile:
			profileByProject[project] = ctx["profile"]

	print("\n" + "=" * 70)
	print("SCAN SUMMARY")
	print("=" * 70)

	totalFindings = sum(len(findings) for findings in allResults["findings"].values())
	print(f"\nTotal Findings: {totalFindings}")
	print(f"Projects Scanned: {allResults['projects_scanned']}")
	print()

	for testKey, findings in allResults["findings"].items():
		if findings:
			testInfo = TESTS[testKey]
			print(f"  [{testInfo['id']}] {testInfo['name']}: {len(findings)} finding(s) [{testInfo['severity']}]")

	if args.profile and profileByProject:
		for project in projects:
			if project in profileByProject:
				print(f"\nProject {project}")
				printProfile(profileByProject[project])

	if args.output == "json":
		print("\n" + json.dumps(allResults, indent=2))

	if args.csv:
		saveFindingsToCsv(allResults, args.csv)


if __name__ == "__main__":
	main()
