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
	"bucket_public_access": {
		"id": "GCS-001",
		"name": "Bucket Public Access",
		"description": "Check for buckets accessible by allUsers or allAuthenticatedUsers",
		"severity": "CRITICAL",
		"cis_benchmark": "5.1",
		"risk_reason": "Publicly accessible buckets expose data to anyone on the internet, leading to data breaches"
	},
	"bucket_uniform_access_disabled": {
		"id": "GCS-002",
		"name": "Uniform Bucket Access",
		"description": "Check for buckets without uniform bucket-level access",
		"severity": "MEDIUM",
		"cis_benchmark": "5.2",
		"risk_reason": "Mixed ACLs and IAM policies create confusing access controls that may lead to unintended access"
	},
	"bucket_logging_disabled": {
		"id": "GCS-003",
		"name": "Bucket Logging",
		"description": "Check for buckets without access logging enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "5.3",
		"risk_reason": "Without access logging, unauthorized data access or exfiltration cannot be detected or investigated"
	},
	"bucket_not_encrypted_cmek": {
		"id": "GCS-004",
		"name": "Bucket CMEK Encryption",
		"description": "Check for buckets not using CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without CMEK, encryption keys cannot be revoked if compromised; Google manages key lifecycle"
	},
	"bucket_cors_overly_permissive": {
		"id": "GCS-005",
		"name": "Bucket CORS Policy",
		"description": "Check for buckets with overly permissive CORS",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Permissive CORS allows any website to access bucket data via browsers, enabling cross-site data theft"
	},
	"bucket_public_prevention_not_enforced": {
		"id": "GCS-006",
		"name": "Public Access Prevention",
		"description": "Check for buckets without public access prevention enforced",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without public access prevention, buckets can be accidentally made public through IAM misconfigurations"
	},
	"bucket_vpc_sc_missing": {
		"id": "GCS-007",
		"name": "VPC-SC Protection Missing",
		"description": "Check if Cloud Storage is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Buckets not in VPC-SC perimeter can be accessed from external projects for data exfiltration"
	},
	"bucket_overly_permissive_iam": {
		"id": "GCS-008",
		"name": "Overly Permissive IAM",
		"description": "Check for buckets with overly permissive IAM roles",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Broad roles like storage.admin or domain-wide access enable unauthorized data access or deletion"
	},
	"bucket_cross_project_access": {
		"id": "GCS-009",
		"name": "Cross-Project Access",
		"description": "Check for buckets accessible by external project service accounts",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Service accounts from external projects can access bucket data, enabling cross-project data theft"
	},
	"bucket_default_sa_access": {
		"id": "GCS-010",
		"name": "Default Service Account Access",
		"description": "Check for default service accounts with bucket access",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Default compute SAs with bucket access enable privilege escalation from any compromised workload"
	},
	"bucket_legacy_acl": {
		"id": "GCS-011",
		"name": "Legacy ACL Permissions",
		"description": "Check for buckets with legacy ACLs when uniform access is disabled",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Legacy ACLs can grant access that bypasses IAM policies, creating shadow access paths"
	},
	"bucket_object_public_access": {
		"id": "GCS-012",
		"name": "Public Objects in Bucket",
		"description": "Check for individual objects with public access in private buckets",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Individual objects may be public even if bucket is private, exposing sensitive data"
	},
	"bucket_sensitive_file_patterns": {
		"id": "GCS-013",
		"name": "Sensitive Files Exposed",
		"description": "Check for buckets containing potentially sensitive files",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Buckets containing secrets, credentials, or PII files are high-value targets for attackers"
	},
	"bucket_requester_pays_disabled": {
		"id": "GCS-014",
		"name": "Requester Pays Disabled",
		"description": "Check public buckets without requester pays to prevent cost abuse",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Public buckets without requester pays can lead to denial-of-wallet attacks via excessive downloads"
	}
}

TEST_DEPENDENCIES = {
	"bucket_public_access": {"buckets", "bucket_iam"},
	"bucket_uniform_access_disabled": {"buckets"},
	"bucket_logging_disabled": {"buckets"},
	"bucket_not_encrypted_cmek": {"buckets"},
	"bucket_cors_overly_permissive": {"buckets"},
	"bucket_public_prevention_not_enforced": {"buckets"},
	"bucket_vpc_sc_missing": {"vpc_perimeters"},
	"bucket_overly_permissive_iam": {"buckets", "bucket_iam"},
	"bucket_cross_project_access": {"buckets", "bucket_iam"},
	"bucket_default_sa_access": {"buckets", "bucket_iam"},
	"bucket_legacy_acl": {"buckets", "bucket_acl"},
	"bucket_object_public_access": {"buckets", "bucket_objects", "object_acl"},
	"bucket_sensitive_file_patterns": {"buckets", "bucket_objects"},
	"bucket_requester_pays_disabled": {"buckets", "bucket_iam"},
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
	print("GCP CLOUD STORAGE SECURITY SCANNER")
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


def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


def collectCoreData(ctx, deps):
	project = ctx["project"]
	errors = ctx["errors"]
	steps = []
	if "buckets" in deps:
		steps.append("buckets")
	if "vpc_perimeters" in deps:
		steps.append("vpc_perimeters")

	for step in tqdm(steps, desc="    Core collection", unit="step", leave=False):
		if step == "buckets":
			ctx["buckets"] = runCmdJsonWithSpinner(
				["gcloud", "storage", "buckets", "list", f"--project={project}", "--format=json"],
				expect="list",
				errors=errors,
				label="storage.buckets.list",
			)
		elif step == "vpc_perimeters":
			ctx["vpc_perimeters"] = runCmdJsonWithSpinner(
				["gcloud", "access-context-manager", "perimeters", "list", "--format=json"],
				expect="list",
				errors=errors,
				label="acm.perimeters.list",
			)


def collectBucketIamPolicies(ctx, workers):
	errors = ctx["errors"]
	bucketNames = [b.get("name", "") for b in ctx["buckets"] if b.get("name", "")]

	def fetch(bucketName):
		policy = runCmdJson(
			["gsutil", "iam", "get", f"gs://{bucketName}"],
			expect="dict",
			errors=errors,
			label=f"gsutil.iam.get.{bucketName}",
		)
		return bucketName, policy

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {executor.submit(fetch, name): name for name in bucketNames}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting bucket IAM", unit="bucket", leave=False):
			bucketName, policy = future.result()
			ctx["bucket_iam_policies"][bucketName] = policy


def collectBucketAcls(ctx, workers):
	errors = ctx["errors"]
	bucketNames = [b.get("name", "") for b in ctx["buckets"] if b.get("name", "")]

	def fetch(bucketName):
		acl = runCmdJson(
			["gsutil", "acl", "get", f"gs://{bucketName}"],
			expect="list",
			errors=errors,
			label=f"gsutil.acl.get.bucket.{bucketName}",
		)
		return bucketName, acl

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {executor.submit(fetch, name): name for name in bucketNames}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting bucket ACLs", unit="bucket", leave=False):
			bucketName, acl = future.result()
			ctx["bucket_acls"][bucketName] = acl


def collectBucketObjects(ctx, workers, maxObjects):
	errors = ctx["errors"]
	bucketNames = [b.get("name", "") for b in ctx["buckets"] if b.get("name", "")]

	def fetch(bucketName):
		output, err = runCmdRaw(
			["gcloud", "storage", "objects", "list", f"gs://{bucketName}", f"--limit={maxObjects}", "--format=value(name)"],
		)
		if err:
			errors.append(f"storage.objects.list.{bucketName}: {err}")
			return bucketName, []
		objects = [line.strip() for line in output.split("\n") if line.strip()] if output else []
		return bucketName, objects

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {executor.submit(fetch, name): name for name in bucketNames}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting bucket objects", unit="bucket", leave=False):
			bucketName, objects = future.result()
			ctx["bucket_objects"][bucketName] = objects
			ctx["sample_object"][bucketName] = objects[0] if objects else ""


def collectObjectAcls(ctx, workers):
	errors = ctx["errors"]
	samples = [(bucketName, objName) for bucketName, objName in ctx["sample_object"].items() if objName]

	def fetch(bucketName, objName):
		acl = runCmdJson(
			["gsutil", "acl", "get", f"gs://{bucketName}/{objName}"],
			expect="list",
			errors=errors,
			label=f"gsutil.acl.get.object.{bucketName}",
		)
		return bucketName, acl

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {executor.submit(fetch, bucketName, objName): bucketName for bucketName, objName in samples}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting object ACLs", unit="object", leave=False):
			bucketName, acl = future.result()
			ctx["object_acls"][bucketName] = acl


# GCS-001
def evaluateBucketPublicAccess(ctx):
	findings = []
	for bucket in ctx["buckets"]:
		bucketName = bucket.get("name", "")
		policy = ctx["bucket_iam_policies"].get(bucketName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member in ["allUsers", "allAuthenticatedUsers"]:
					findings.append({
						"resource": bucketName,
						"project": ctx["project"],
						"role": role,
						"member": member,
						"issue": f"Bucket has public access via {member}",
					})
	return findings


# GCS-002
def evaluateBucketUniformAccessDisabled(ctx):
	findings = []
	for bucket in ctx["buckets"]:
		uniformAccess = bucket.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {})
		if not uniformAccess.get("enabled", False):
			findings.append({
				"resource": bucket.get("name", ""),
				"project": ctx["project"],
				"issue": "Uniform bucket-level access is not enabled",
			})
	return findings


# GCS-003
def evaluateBucketLoggingDisabled(ctx):
	findings = []
	for bucket in ctx["buckets"]:
		if not bucket.get("logging", {}).get("logBucket"):
			findings.append({
				"resource": bucket.get("name", ""),
				"project": ctx["project"],
				"issue": "Access logging is not enabled",
			})
	return findings


# GCS-004
def evaluateBucketNotEncryptedCmek(ctx):
	findings = []
	for bucket in ctx["buckets"]:
		if not bucket.get("encryption", {}).get("defaultKmsKeyName"):
			findings.append({
				"resource": bucket.get("name", ""),
				"project": ctx["project"],
				"issue": "Bucket not using CMEK encryption (using Google-managed keys)",
			})
	return findings


# GCS-005
def evaluateBucketCorsOverlyPermissive(ctx):
	findings = []
	for bucket in ctx["buckets"]:
		for corsRule in bucket.get("cors", []):
			origins = corsRule.get("origin", [])
			if "*" in origins:
				findings.append({
					"resource": bucket.get("name", ""),
					"project": ctx["project"],
					"origins": origins,
					"issue": "CORS allows all origins (*)",
				})
	return findings


# GCS-006
def evaluateBucketPublicPreventionNotEnforced(ctx):
	findings = []
	for bucket in ctx["buckets"]:
		prevention = bucket.get("iamConfiguration", {}).get("publicAccessPrevention", "")
		if prevention != "enforced":
			findings.append({
				"resource": bucket.get("name", ""),
				"project": ctx["project"],
				"current_setting": prevention or "inherited",
				"issue": "Public access prevention is not enforced",
			})
	return findings


# GCS-007
def evaluateBucketVpcScMissing(ctx):
	findings = []
	projectProtected = False
	for perimeter in ctx["vpc_perimeters"]:
		resources = perimeter.get("status", {}).get("resources", [])
		restrictedServices = perimeter.get("status", {}).get("restrictedServices", [])
		if any(ctx["project"] in resource for resource in resources) and "storage.googleapis.com" in restrictedServices:
			projectProtected = True
			break
	if not projectProtected:
		findings.append({
			"resource": ctx["project"],
			"project": ctx["project"],
			"issue": "Project is not protected by VPC Service Controls for Cloud Storage",
		})
	return findings


# GCS-008
def evaluateBucketOverlyPermissiveIam(ctx):
	findings = []
	dangerousRoles = ["roles/storage.admin", "roles/storage.objectAdmin", "roles/owner", "roles/editor"]
	for bucket in ctx["buckets"]:
		bucketName = bucket.get("name", "")
		policy = ctx["bucket_iam_policies"].get(bucketName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role not in dangerousRoles:
				continue
			for member in binding.get("members", []):
				if member.startswith("domain:"):
					findings.append({
						"resource": bucketName,
						"project": ctx["project"],
						"role": role,
						"member": member,
						"issue": f"Domain-wide {role} access granted",
					})
				elif member == "allAuthenticatedUsers":
					findings.append({
						"resource": bucketName,
						"project": ctx["project"],
						"role": role,
						"member": member,
						"issue": f"allAuthenticatedUsers has {role} access",
					})
	return findings


# GCS-009
def evaluateBucketCrossProjectAccess(ctx):
	findings = []
	for bucket in ctx["buckets"]:
		bucketName = bucket.get("name", "")
		policy = ctx["bucket_iam_policies"].get(bucketName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
					saEmail = member.replace("serviceAccount:", "")
					saProject = saEmail.split("@")[1].split(".")[0]
					if saProject != ctx["project"] and saProject not in ["cloudservices", "developer"]:
						findings.append({
							"resource": bucketName,
							"project": ctx["project"],
							"external_project": saProject,
							"service_account": saEmail,
							"role": role,
							"issue": f"Bucket accessible by external project: {saProject}",
						})
	return findings


# GCS-010
def evaluateBucketDefaultSaAccess(ctx):
	findings = []
	dataRoles = [
		"roles/storage.objectViewer",
		"roles/storage.objectCreator",
		"roles/storage.objectAdmin",
		"roles/storage.admin",
	]
	for bucket in ctx["buckets"]:
		bucketName = bucket.get("name", "")
		policy = ctx["bucket_iam_policies"].get(bucketName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role not in dataRoles:
				continue
			for member in binding.get("members", []):
				if (
					"compute@developer.gserviceaccount.com" in member
					or "@appspot.gserviceaccount.com" in member
					or "@cloudservices.gserviceaccount.com" in member
				):
					findings.append({
						"resource": bucketName,
						"project": ctx["project"],
						"service_account": member,
						"role": role,
						"issue": f"Default service account has {role} access",
					})
	return findings


# GCS-011
def evaluateBucketLegacyAcl(ctx):
	findings = []
	for bucket in ctx["buckets"]:
		bucketName = bucket.get("name", "")
		uniformAccess = bucket.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {})
		if uniformAccess.get("enabled", False):
			continue
		for entry in ctx["bucket_acls"].get(bucketName, []):
			entity = entry.get("entity", "")
			if "allUsers" in entity or "allAuthenticatedUsers" in entity:
				findings.append({
					"resource": bucketName,
					"project": ctx["project"],
					"entity": entity,
					"acl_role": entry.get("role", ""),
					"issue": f"Legacy ACL grants {entry.get('role', '')} to {entity}",
				})
	return findings


# GCS-012
def evaluateBucketObjectPublicAccess(ctx):
	findings = []
	for bucket in ctx["buckets"]:
		bucketName = bucket.get("name", "")
		uniformAccess = bucket.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {})
		if uniformAccess.get("enabled", False):
			continue
		for entry in ctx["object_acls"].get(bucketName, []):
			entity = entry.get("entity", "")
			if "allUsers" in entity or "allAuthenticatedUsers" in entity:
				findings.append({
					"resource": bucketName,
					"project": ctx["project"],
					"issue": "Bucket has objects with individual public ACLs - review all objects",
				})
				break
	return findings


# GCS-013
def evaluateBucketSensitiveFilePatterns(ctx):
	findings = []
	sensitivePatterns = [
		".pem", ".key", ".p12", ".pfx", "credentials", "secrets", "password", ".env",
		"config.json", "settings.json", "id_rsa", "id_dsa", "id_ecdsa", "service-account", "serviceaccount",
	]
	for bucket in ctx["buckets"]:
		bucketName = bucket.get("name", "")
		objects = ctx["bucket_objects"].get(bucketName, [])
		sensitiveFound = []
		for obj in objects:
			objLower = obj.lower()
			if any(pattern in objLower for pattern in sensitivePatterns):
				sensitiveFound.append(obj.split("/")[-1])
		if sensitiveFound:
			findings.append({
				"resource": bucketName,
				"project": ctx["project"],
				"sensitive_files": ", ".join(sensitiveFound[:5]),
				"issue": f"Bucket contains potentially sensitive files: {', '.join(sensitiveFound[:3])}...",
			})
	return findings


# GCS-014
def evaluateBucketRequesterPaysDisabled(ctx):
	findings = []
	for bucket in ctx["buckets"]:
		bucketName = bucket.get("name", "")
		requesterPays = bucket.get("billing", {}).get("requesterPays", False)
		publicPrevention = bucket.get("iamConfiguration", {}).get("publicAccessPrevention", "")
		if publicPrevention == "enforced":
			continue
		policy = ctx["bucket_iam_policies"].get(bucketName, {})
		isPublic = False
		for binding in policy.get("bindings", []):
			members = binding.get("members", [])
			if "allUsers" in members or "allAuthenticatedUsers" in members:
				isPublic = True
				break
		if isPublic and not requesterPays:
			findings.append({
				"resource": bucketName,
				"project": ctx["project"],
				"issue": "Public bucket without requester pays - vulnerable to cost abuse",
			})
	return findings


TEST_EVALUATORS = {
	"bucket_public_access": evaluateBucketPublicAccess,
	"bucket_uniform_access_disabled": evaluateBucketUniformAccessDisabled,
	"bucket_logging_disabled": evaluateBucketLoggingDisabled,
	"bucket_not_encrypted_cmek": evaluateBucketNotEncryptedCmek,
	"bucket_cors_overly_permissive": evaluateBucketCorsOverlyPermissive,
	"bucket_public_prevention_not_enforced": evaluateBucketPublicPreventionNotEnforced,
	"bucket_vpc_sc_missing": evaluateBucketVpcScMissing,
	"bucket_overly_permissive_iam": evaluateBucketOverlyPermissiveIam,
	"bucket_cross_project_access": evaluateBucketCrossProjectAccess,
	"bucket_default_sa_access": evaluateBucketDefaultSaAccess,
	"bucket_legacy_acl": evaluateBucketLegacyAcl,
	"bucket_object_public_access": evaluateBucketObjectPublicAccess,
	"bucket_sensitive_file_patterns": evaluateBucketSensitiveFilePatterns,
	"bucket_requester_pays_disabled": evaluateBucketRequesterPaysDisabled,
}


def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"buckets": [],
		"vpc_perimeters": [],
		"bucket_iam_policies": {},
		"bucket_acls": {},
		"bucket_objects": {},
		"sample_object": {},
		"object_acls": {},
		"errors": [],
		"profile": {},
	}
	deps = getTestDependencies(selectedTests)

	start = time.time()
	collectCoreData(ctx, deps)
	ctx["profile"]["core_collection_s"] = time.time() - start

	if "bucket_iam" in deps:
		start = time.time()
		collectBucketIamPolicies(ctx, args.workers)
		ctx["profile"]["bucket_iam_collection_s"] = time.time() - start

	if "bucket_acl" in deps:
		start = time.time()
		collectBucketAcls(ctx, args.workers)
		ctx["profile"]["bucket_acl_collection_s"] = time.time() - start

	if "bucket_objects" in deps or "object_acl" in deps:
		start = time.time()
		collectBucketObjects(ctx, args.workers, args.max_objects_per_bucket)
		ctx["profile"]["bucket_objects_collection_s"] = time.time() - start

	if "object_acl" in deps:
		start = time.time()
		collectObjectAcls(ctx, args.workers)
		ctx["profile"]["object_acl_collection_s"] = time.time() - start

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
		description="GCP Cloud Storage Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python cloud_storage_security.py --project my-project
  python cloud_storage_security.py --project my-project --test bucket_public_access
  python cloud_storage_security.py --list-tests
		"""
	)
	parser.add_argument("--project", help="Specific GCP project ID to scan")
	parser.add_argument("--test", help="Run specific test only")
	parser.add_argument("--list-tests", action="store_true", help="List all available tests")
	parser.add_argument("--output", choices=["text", "json"], default="text", help="Output format")
	parser.add_argument("--csv", help="Save results to CSV file (e.g., results.csv)")
	parser.add_argument("--workers", type=int, default=4, help="Max concurrent gcloud collectors (default: 4)")
	parser.add_argument("--max-objects-per-bucket", type=int, default=100, help="Max objects sampled per bucket (default: 100)")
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
	if args.max_objects_per_bucket < 1:
		print("ERROR: --max-objects-per-bucket must be >= 1")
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
		print(f"PROJECT: {project} | Cloud Storage Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['buckets'])} bucket(s)")
		if not ctx["buckets"]:
			print("  No buckets to scan")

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
