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
	"secret_public_access": {
		"id": "SM-001",
		"name": "Secret Public Access",
		"description": "Check for secrets allowing allUsers or allAuthenticatedUsers",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Publicly accessible secrets allow unauthenticated credential theft - immediate full compromise"
	},
	"secret_broad_access": {
		"id": "SM-002",
		"name": "Broad Secret Access",
		"description": "Check for secrets with domain-wide or group-based accessor permissions",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Domain/group access to secrets enables any compromised user to steal credentials"
	},
	"secret_external_project_access": {
		"id": "SM-003",
		"name": "External Project Access",
		"description": "Check for secrets accessible by service accounts from other projects",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Compromised external project can access secrets via cross-project SA binding"
	},
	"secret_default_sa_access": {
		"id": "SM-004",
		"name": "Default Service Account Access",
		"description": "Check for secrets accessible by compute/app engine default service accounts",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Default SAs are commonly compromised via SSRF/metadata - grants instant secret access"
	},
	"secret_editor_owner_access": {
		"id": "SM-005",
		"name": "Editor/Owner Secret Access",
		"description": "Check for secrets with project editor/owner having accessor role",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Editor/Owner roles inherit secret access, expanding blast radius of IAM compromise"
	},
	"secret_public_manager_access": {
		"id": "SM-006",
		"name": "Public Secret Management",
		"description": "Check for secrets where allUsers or allAuthenticatedUsers can manage versions",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Public management access allows attacker to inject malicious secret values"
	},
	"secret_accessor_and_version_manager": {
		"id": "SM-007",
		"name": "Combined Accessor and Manager",
		"description": "Check for principals with both secret accessor and version manager roles",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Combined roles allow reading current secrets AND injecting backdoor values"
	},
	"secret_latest_alias_enabled": {
		"id": "SM-008",
		"name": "Latest Version Alias Accessible",
		"description": "Check for secrets where latest alias can be accessed by broad principals",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Latest alias access combined with broad permissions enables credential harvesting"
	},
	"secret_no_iam_conditions": {
		"id": "SM-009",
		"name": "Secret Access Without Conditions",
		"description": "Check for sensitive secrets with accessor bindings lacking IAM conditions",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Unconditional access enables credential theft from any location/time"
	},
	"secret_service_account_key_access": {
		"id": "SM-010",
		"name": "SA Key with Secret Access",
		"description": "Check for service accounts with user-managed keys that can access secrets",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "EXPLOIT: Leaked SA keys with secret access provide permanent credential exfiltration path"
	}
}

TEST_DEPENDENCIES = {
	"secret_public_access": {"secrets", "secret_iam"},
	"secret_broad_access": {"secrets", "secret_iam"},
	"secret_external_project_access": {"secrets", "secret_iam"},
	"secret_default_sa_access": {"secrets", "secret_iam"},
	"secret_editor_owner_access": {"secrets", "secret_iam", "project_policy"},
	"secret_public_manager_access": {"secrets", "secret_iam"},
	"secret_accessor_and_version_manager": {"secrets", "secret_iam"},
	"secret_latest_alias_enabled": {"secrets", "secret_iam", "secret_versions"},
	"secret_no_iam_conditions": {"secrets", "secret_iam"},
	"secret_service_account_key_access": {"secrets", "secret_iam", "service_accounts_with_keys"},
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
	print("GCP SECRET MANAGER SECURITY SCANNER")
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
	projectsOutput, _, _ = runCmdRaw(["gcloud", "projects", "list", "--format=value(projectId)"], label="projects.list")
	if not projectsOutput:
		return []
	return projectsOutput.strip().split("\n")


def getSecretName(secret):
	return secret.get("name", "").split("/")[-1]


def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


def collectSecrets(ctx):
	ctx["secrets"] = runCmdJsonWithSpinner(
		["gcloud", "secrets", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="secrets.list",
		profile=ctx["command_timings"],
	)


def collectSecretIam(ctx):
	project = ctx["project"]
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]
	profile = ctx["command_timings"]

	def fetch(secret):
		secretName = getSecretName(secret)
		policy = runCmdJson(
			["gcloud", "secrets", "get-iam-policy", secretName, f"--project={project}", "--format=json"],
			expect="dict",
			errors=errors,
			label=f"secrets.get-iam-policy:{secretName}",
			profile=profile,
		)
		return secret.get("name", ""), policy

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, secret): secret for secret in ctx["secrets"]}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Secret IAM", unit="secret", leave=False):
			fullName, policy = future.result()
			if fullName:
				ctx["secret_iam"][fullName] = policy


def collectProjectPolicy(ctx):
	ctx["project_policy"] = runCmdJsonWithSpinner(
		["gcloud", "projects", "get-iam-policy", ctx["project"], "--format=json"],
		expect="dict",
		errors=ctx["errors"],
		label="projects.get-iam-policy",
		profile=ctx["command_timings"],
	)


def collectSecretVersions(ctx):
	project = ctx["project"]
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]
	profile = ctx["command_timings"]

	def fetch(secret):
		secretName = getSecretName(secret)
		versions = runCmdJson(
			["gcloud", "secrets", "versions", "list", secretName, f"--project={project}", "--format=json"],
			expect="list",
			errors=errors,
			label=f"secrets.versions.list:{secretName}",
			profile=profile,
		)
		return secret.get("name", ""), versions

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, secret): secret for secret in ctx["secrets"]}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Secret versions", unit="secret", leave=False):
			fullName, versions = future.result()
			if fullName:
				ctx["secret_versions"][fullName] = versions


def collectServiceAccountsWithKeys(ctx):
	project = ctx["project"]
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]
	profile = ctx["command_timings"]

	saList = runCmdJsonWithSpinner(
		["gcloud", "iam", "service-accounts", "list", f"--project={project}", "--format=json"],
		expect="list",
		errors=errors,
		label="iam.service-accounts.list",
		profile=profile,
	)

	def fetch(sa):
		saEmail = sa.get("email", "")
		keys = runCmdJson(
			[
				"gcloud", "iam", "service-accounts", "keys", "list",
				f"--iam-account={saEmail}",
				"--managed-by=user",
				"--format=json",
			],
			expect="list",
			errors=errors,
			label=f"iam.service-accounts.keys.list:{saEmail}",
			profile=profile,
		)
		return saEmail, keys

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, sa): sa for sa in saList if sa.get("email", "")}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    SA user keys", unit="sa", leave=False):
			saEmail, keys = future.result()
			if keys:
				ctx["service_accounts_with_keys"].add(saEmail)


# SM-001

def evaluateSecretPublicAccess(ctx):
	findings = []
	for secret in ctx["secrets"]:
		secretFullName = secret.get("name", "")
		secretName = getSecretName(secret)
		policy = ctx["secret_iam"].get(secretFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member in ["allUsers", "allAuthenticatedUsers"]:
					findings.append({
						"resource": secretName,
						"resource_id": secretFullName,
						"project": ctx["project"],
						"member": member,
						"role": role,
						"issue": f"Secret publicly accessible via {member} with {role} - credential theft possible",
					})
	return findings


# SM-002

def evaluateSecretBroadAccess(ctx):
	findings = []
	accessorRoles = ["roles/secretmanager.secretAccessor", "roles/secretmanager.admin"]
	for secret in ctx["secrets"]:
		secretFullName = secret.get("name", "")
		secretName = getSecretName(secret)
		policy = ctx["secret_iam"].get(secretFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role in accessorRoles:
				for member in binding.get("members", []):
					if member.startswith("domain:") or member.startswith("group:"):
						findings.append({
							"resource": secretName,
							"resource_id": secretFullName,
							"project": ctx["project"],
							"role": role,
							"member": member,
							"issue": f"Secret has broad access via {member} - any member can access credentials",
						})
	return findings


# SM-003

def evaluateSecretExternalProjectAccess(ctx):
	findings = []
	project = ctx["project"]
	accessorRoles = ["roles/secretmanager.secretAccessor", "roles/secretmanager.admin", "roles/secretmanager.viewer"]
	for secret in ctx["secrets"]:
		secretFullName = secret.get("name", "")
		secretName = getSecretName(secret)
		policy = ctx["secret_iam"].get(secretFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role in accessorRoles:
				for member in binding.get("members", []):
					if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
						saEmail = member.replace("serviceAccount:", "")
						saProject = saEmail.split("@")[1].split(".")[0] if "@" in saEmail else ""
						if saProject and saProject != project:
							findings.append({
								"resource": secretName,
								"resource_id": secretFullName,
								"project": project,
								"member": member,
								"external_project": saProject,
								"role": role,
								"issue": f"Secret accessible by external project {saProject} SA - cross-project credential theft",
							})
	return findings


# SM-004

def evaluateSecretDefaultSaAccess(ctx):
	findings = []
	project = ctx["project"]
	accessorRoles = ["roles/secretmanager.secretAccessor", "roles/secretmanager.admin"]
	defaultSaPatterns = [
		f"{project}@appspot.gserviceaccount.com",
		f"{project}@developer.gserviceaccount.com",
		"-compute@developer.gserviceaccount.com",
	]
	for secret in ctx["secrets"]:
		secretFullName = secret.get("name", "")
		secretName = getSecretName(secret)
		policy = ctx["secret_iam"].get(secretFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role in accessorRoles:
				for member in binding.get("members", []):
					if member.startswith("serviceAccount:"):
						saEmail = member.replace("serviceAccount:", "")
						if any(pattern in saEmail for pattern in defaultSaPatterns):
							findings.append({
								"resource": secretName,
								"resource_id": secretFullName,
								"project": project,
								"member": member,
								"role": role,
								"issue": f"Secret accessible by default SA {saEmail} - SSRF/metadata attacks can steal credentials",
							})
	return findings


# SM-005

def evaluateSecretEditorOwnerAccess(ctx):
	findings = []
	project = ctx["project"]
	editorsOwners = set()
	for binding in ctx["project_policy"].get("bindings", []):
		role = binding.get("role", "")
		if role in ["roles/owner", "roles/editor"]:
			for member in binding.get("members", []):
				editorsOwners.add(member)
	if not editorsOwners:
		return findings

	for secret in ctx["secrets"]:
		secretFullName = secret.get("name", "")
		secretName = getSecretName(secret)
		policy = ctx["secret_iam"].get(secretFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if "secretAccessor" in role or "secretmanager.admin" in role:
				for member in binding.get("members", []):
					if member in editorsOwners:
						findings.append({
							"resource": secretName,
							"resource_id": secretFullName,
							"project": project,
							"member": member,
							"role": role,
							"issue": f"Editor/Owner {member} has explicit secret access - expanded blast radius",
						})
	return findings


# SM-006

def evaluateSecretPublicManagerAccess(ctx):
	findings = []
	managerRoles = ["roles/secretmanager.admin", "roles/secretmanager.secretVersionManager", "roles/secretmanager.secretVersionAdder"]
	for secret in ctx["secrets"]:
		secretFullName = secret.get("name", "")
		secretName = getSecretName(secret)
		policy = ctx["secret_iam"].get(secretFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role in managerRoles:
				for member in binding.get("members", []):
					if member in ["allUsers", "allAuthenticatedUsers"]:
						findings.append({
							"resource": secretName,
							"resource_id": secretFullName,
							"project": ctx["project"],
							"member": member,
							"role": role,
							"issue": f"Anyone can manage secret versions via {member} - backdoor injection possible",
						})
	return findings


# SM-007

def evaluateSecretAccessorAndVersionManager(ctx):
	findings = []
	for secret in ctx["secrets"]:
		secretFullName = secret.get("name", "")
		secretName = getSecretName(secret)
		policy = ctx["secret_iam"].get(secretFullName, {})
		memberRoles = {}
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				memberRoles.setdefault(member, []).append(role)
		for member, roles in memberRoles.items():
			hasAccessor = any("Accessor" in r or "admin" in r.lower() for r in roles)
			hasManager = any("Manager" in r or "Adder" in r or "admin" in r.lower() for r in roles)
			if hasAccessor and hasManager and "admin" not in str(roles).lower():
				findings.append({
					"resource": secretName,
					"resource_id": secretFullName,
					"project": ctx["project"],
					"member": member,
					"roles": ", ".join(roles),
					"issue": f"{member} can read AND write secrets - full credential control",
				})
	return findings


# SM-008

def evaluateSecretLatestAliasEnabled(ctx):
	findings = []
	for secret in ctx["secrets"]:
		secretFullName = secret.get("name", "")
		secretName = getSecretName(secret)
		versions = ctx["secret_versions"].get(secretFullName, [])
		hasLatest = any(v.get("state") == "ENABLED" for v in versions)
		if not hasLatest:
			continue
		policy = ctx["secret_iam"].get(secretFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if "Accessor" in role or "admin" in role.lower():
				for member in binding.get("members", []):
					if member.startswith("domain:") or member.startswith("group:"):
						findings.append({
							"resource": secretName,
							"resource_id": secretFullName,
							"project": ctx["project"],
							"member": member,
							"role": role,
							"issue": f"Latest secret version accessible by {member} - active credential exposure",
						})
						break
	return findings


# SM-009

def evaluateSecretNoIamConditions(ctx):
	findings = []
	sensitivePatterns = ["prod", "api", "key", "password", "token", "credential", "auth", "db"]
	for secret in ctx["secrets"]:
		secretFullName = secret.get("name", "")
		secretName = getSecretName(secret)
		if not any(p in secretName.lower() for p in sensitivePatterns):
			continue
		policy = ctx["secret_iam"].get(secretFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			condition = binding.get("condition", {})
			if "Accessor" in role or "admin" in role.lower():
				if condition:
					continue
				for member in binding.get("members", []):
					if member.startswith("user:") or member.startswith("serviceAccount:"):
						findings.append({
							"resource": secretName,
							"resource_id": secretFullName,
							"project": ctx["project"],
							"member": member,
							"role": role,
							"issue": f"Sensitive secret '{secretName}' has unconditional access for {member}",
						})
	return findings


# SM-010

def evaluateSecretServiceAccountKeyAccess(ctx):
	findings = []
	sasWithKeys = ctx["service_accounts_with_keys"]
	if not sasWithKeys:
		return findings

	for secret in ctx["secrets"]:
		secretFullName = secret.get("name", "")
		secretName = getSecretName(secret)
		policy = ctx["secret_iam"].get(secretFullName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if "Accessor" in role or "admin" in role.lower():
				for member in binding.get("members", []):
					if member.startswith("serviceAccount:"):
						saEmail = member.replace("serviceAccount:", "")
						if saEmail in sasWithKeys:
							findings.append({
								"resource": secretName,
								"resource_id": secretFullName,
								"project": ctx["project"],
								"member": member,
								"role": role,
								"issue": "SA with user-managed keys can access secret - leaked key = credential theft",
							})
	return findings


TEST_EVALUATORS = {
	"secret_public_access": evaluateSecretPublicAccess,
	"secret_broad_access": evaluateSecretBroadAccess,
	"secret_external_project_access": evaluateSecretExternalProjectAccess,
	"secret_default_sa_access": evaluateSecretDefaultSaAccess,
	"secret_editor_owner_access": evaluateSecretEditorOwnerAccess,
	"secret_public_manager_access": evaluateSecretPublicManagerAccess,
	"secret_accessor_and_version_manager": evaluateSecretAccessorAndVersionManager,
	"secret_latest_alias_enabled": evaluateSecretLatestAliasEnabled,
	"secret_no_iam_conditions": evaluateSecretNoIamConditions,
	"secret_service_account_key_access": evaluateSecretServiceAccountKeyAccess,
}


def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"workers": args.workers,
		"secrets": [],
		"secret_iam": {},
		"secret_versions": {},
		"project_policy": {},
		"service_accounts_with_keys": set(),
		"errors": [],
		"profile": {},
		"command_timings": [],
	}
	deps = getTestDependencies(selectedTests)
	phases = []
	if "secrets" in deps or "secret_iam" in deps or "secret_versions" in deps:
		phases.append("secrets")
	if "project_policy" in deps:
		phases.append("project_policy")
	if "service_accounts_with_keys" in deps:
		phases.append("service_accounts_with_keys")

	for phase in tqdm(phases, desc="    Core collection", unit="step", leave=False):
		if phase == "secrets":
			start = time.time()
			collectSecrets(ctx)
			ctx["profile"]["secrets_collection_s"] = time.time() - start

			if "secret_iam" in deps and ctx["secrets"]:
				start = time.time()
				collectSecretIam(ctx)
				ctx["profile"]["secret_iam_collection_s"] = time.time() - start

			if "secret_versions" in deps and ctx["secrets"]:
				start = time.time()
				collectSecretVersions(ctx)
				ctx["profile"]["secret_versions_collection_s"] = time.time() - start

		elif phase == "project_policy":
			start = time.time()
			collectProjectPolicy(ctx)
			ctx["profile"]["project_policy_collection_s"] = time.time() - start

		elif phase == "service_accounts_with_keys":
			start = time.time()
			collectServiceAccountsWithKeys(ctx)
			ctx["profile"]["service_accounts_with_keys_collection_s"] = time.time() - start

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
				"external_project": finding.get("external_project", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", "project", "resource", "resource_id", "member", "role", "external_project", "issue", "risk_reason"]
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
		description="GCP Secret Manager Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python secret_manager_security.py --project my-project
  python secret_manager_security.py --project my-project --test secret_public_access
  python secret_manager_security.py --list-tests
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
		print(f"PROJECT: {project} | Secret Manager Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['secrets'])} secret(s)")
		if not ctx["secrets"]:
			print("  No secrets to scan")
			continue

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
			allResults["findings"].setdefault(testKey, []).extend(findings)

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
