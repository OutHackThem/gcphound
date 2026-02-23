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
	"function_public_access": {
		"id": "CF-001",
		"name": "Function Public Access",
		"description": "Check for functions allowing allUsers or allAuthenticatedUsers",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Publicly accessible functions can be invoked by anyone, exposing business logic and potentially sensitive operations"
	},
	"function_https_only": {
		"id": "CF-002",
		"name": "HTTPS Only Trigger",
		"description": "Check if HTTP-triggered functions require HTTPS",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions allowing HTTP can have credentials and data intercepted via man-in-the-middle attacks"
	},
	"function_ingress_all": {
		"id": "CF-003",
		"name": "Ingress All Traffic",
		"description": "Check for functions allowing all ingress traffic",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions allowing all ingress can be called from anywhere, bypassing network security controls"
	},
	"function_default_sa": {
		"id": "CF-004",
		"name": "Default Service Account",
		"description": "Check for functions using default service account",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Default service accounts have excessive permissions that violate least-privilege principles"
	},
	"function_secrets_in_env": {
		"id": "CF-005",
		"name": "Secrets in Environment",
		"description": "Check for potential secrets in environment variables",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Secrets in environment variables can be leaked via logs, error messages, or debugging interfaces"
	},
	"function_vpc_connector": {
		"id": "CF-006",
		"name": "VPC Connector",
		"description": "Check for functions without VPC connector",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions without VPC connector cannot access private resources and use public IPs for egress"
	},
	"function_admin_permissions": {
		"id": "CF-007",
		"name": "Admin Permissions",
		"description": "Check for functions with overly broad admin IAM permissions",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions with admin permissions can be exploited to compromise the entire project if the function is vulnerable"
	},
	"function_runtime_deprecated": {
		"id": "CF-008",
		"name": "Deprecated Runtime",
		"description": "Check for functions using deprecated runtimes",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Deprecated runtimes no longer receive security patches, exposing functions to known vulnerabilities"
	},
	"function_audit_logs": {
		"id": "CF-009",
		"name": "Function Audit Logging",
		"description": "Check if audit logging is enabled for Cloud Functions",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without audit logging, function invocations and modifications cannot be tracked for security investigation"
	},
	"function_cmek_missing": {
		"id": "CF-010",
		"name": "CMEK Encryption Missing",
		"description": "Check for functions not using customer-managed encryption keys",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Function code and data at rest uses Google-managed keys; if compromised, you cannot revoke access. CMEK provides control over encryption key lifecycle"
	},
	"function_vpc_sc_missing": {
		"id": "CF-011",
		"name": "VPC-SC Protection Missing",
		"description": "Check if functions are protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions not in VPC Service Controls perimeter can be exploited for data exfiltration even with VPC connector. Attackers could use function as pivot to reach protected APIs"
	},
	"function_cross_project_invoke": {
		"id": "CF-012",
		"name": "Cross-Project Invocation",
		"description": "Check if function service account can invoke functions in other projects",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Service account can invoke functions in other projects, enabling lateral movement if compromised. Attacker could call sensitive functions in production from dev"
	},
	"function_egress_unrestricted": {
		"id": "CF-013",
		"name": "Egress Settings Unrestricted",
		"description": "Check for functions without egress restrictions through VPC connector",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Functions with unrestricted egress can exfiltrate data to any external endpoint. Attacker could send stolen data to external C2 server"
	},
	"function_build_sa_overprivileged": {
		"id": "CF-014",
		"name": "Build Service Account Overprivileged",
		"description": "Check if Cloud Build SA used for function deployment has excessive permissions",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Cloud Build SA used for function deployment has excessive permissions. If source repo is compromised, attacker gains all permissions of build SA"
	},
	"function_secret_manager_not_used": {
		"id": "CF-015",
		"name": "Secret Manager Not Used",
		"description": "Check for functions with secrets in env vars instead of Secret Manager references",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Function accesses secrets via env vars instead of Secret Manager. Secrets in env vars are visible in logs, Cloud Console, and function metadata"
	},
	"function_gen1_legacy": {
		"id": "CF-016",
		"name": "Gen1 Function (Legacy)",
		"description": "Check for functions using Gen1 environment instead of Gen2",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Gen1 functions lack security features available in Gen2: concurrency controls, min instances without cold start security, and better network isolation"
	},
	"function_source_public": {
		"id": "CF-017",
		"name": "Source Repository Public",
		"description": "Check if function source is from a publicly accessible repository",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Function source is stored in a public Cloud Source Repository or connected to public GitHub repo. Attacker could view source code for vulnerabilities"
	}
}

DEPRECATED_RUNTIMES = [
	"nodejs8", "nodejs10", "nodejs12", "nodejs14",
	"python37", "python38",
	"go111", "go113",
	"java11",
	"dotnet3",
	"ruby26", "ruby27"
]

TEST_DEPENDENCIES = {
	"function_public_access": {"functions", "function_iam"},
	"function_https_only": {"functions"},
	"function_ingress_all": {"functions"},
	"function_default_sa": {"functions"},
	"function_secrets_in_env": {"functions"},
	"function_vpc_connector": {"functions"},
	"function_admin_permissions": {"functions", "function_iam"},
	"function_runtime_deprecated": {"functions"},
	"function_audit_logs": {"project_policy"},
	"function_cmek_missing": {"functions"},
	"function_vpc_sc_missing": {"vpc_perimeters"},
	"function_cross_project_invoke": {"functions", "asset_policy_search"},
	"function_egress_unrestricted": {"functions"},
	"function_build_sa_overprivileged": {"project_number", "project_policy"},
	"function_secret_manager_not_used": {"functions"},
	"function_gen1_legacy": {"functions"},
	"function_source_public": {"functions", "repo_policies"},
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
	print("GCP CLOUD FUNCTIONS SECURITY SCANNER")
	print(f"Scan Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
	print("=" * 70)


# Print all tests that will be executed

def printTests():
	print("\nTESTS TO BE EXECUTED:")
	print("-" * 70)
	for _, testInfo in TESTS.items():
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


# Extract function name and region from full resource path

def parseFunctionRef(func):
	fullName = func.get("name", "")
	parts = fullName.split("/")
	funcName = parts[-1] if parts else ""
	region = ""
	if "locations" in parts:
		idx = parts.index("locations")
		if idx + 1 < len(parts):
			region = parts[idx + 1]
	return funcName, region


def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


def collectCoreFunctions(ctx):
	project = ctx["project"]
	ctx["functions"] = runCmdJsonWithSpinner(
		["gcloud", "functions", "list", f"--project={project}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="functions.list",
	)


def collectFunctionIam(ctx):
	project = ctx["project"]
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]

	def fetch(func):
		funcName, region = parseFunctionRef(func)
		if not funcName or not region:
			return "", {}
		policy = runCmdJson(
			[
				"gcloud", "functions", "get-iam-policy", funcName,
				f"--region={region}",
				f"--project={project}",
				"--format=json",
			],
			expect="dict",
			errors=errors,
			label=f"functions.get-iam-policy:{funcName}",
		)
		return func.get("name", ""), policy

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, func): func for func in ctx["functions"]}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting function IAM", unit="function", leave=False):
			name, policy = future.result()
			if name:
				ctx["function_iam"][name] = policy


def collectProjectPolicy(ctx):
	project = ctx["project"]
	ctx["project_policy"] = runCmdJsonWithSpinner(
		["gcloud", "projects", "get-iam-policy", project, "--format=json"],
		expect="dict",
		errors=ctx["errors"],
		label="projects.get-iam-policy",
	)


def collectVpcPerimeters(ctx):
	ctx["vpc_perimeters"] = runCmdJsonWithSpinner(
		["gcloud", "access-context-manager", "perimeters", "list", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="access-context-manager.perimeters.list",
	)


def collectProjectNumber(ctx):
	project = ctx["project"]
	projectInfo = runCmdJsonWithSpinner(
		["gcloud", "projects", "describe", project, "--format=json"],
		expect="dict",
		errors=ctx["errors"],
		label="projects.describe",
	)
	ctx["project_number"] = str(projectInfo.get("projectNumber", "")).strip()


def collectAssetPolicySearch(ctx):
	project = ctx["project"]
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]
	saSet = set()
	for func in ctx["functions"]:
		sa = func.get("serviceAccountEmail", "")
		if sa:
			saSet.add(sa)

	def fetch(serviceAccount):
		policies = runCmdJson(
			[
				"gcloud", "asset", "search-all-iam-policies",
				f"--query=policy:{serviceAccount}",
				"--format=json",
			],
			expect="list",
			errors=errors,
			label=f"asset.search-all-iam-policies:{serviceAccount}",
		)
		return serviceAccount, policies

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, sa): sa for sa in saSet}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Asset policy search", unit="service_account", leave=False):
			sa, policies = future.result()
			ctx["asset_policies_by_sa"][sa] = policies


def collectRepoPolicies(ctx):
	project = ctx["project"]
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]
	repos = set()
	for func in ctx["functions"]:
		repoSource = func.get("buildConfig", {}).get("source", {}).get("repoSource", {})
		repoName = repoSource.get("repoName", "")
		if repoName:
			repos.add(repoName)

	def fetch(repoName):
		policy = runCmdJson(
			["gcloud", "source", "repos", "get-iam-policy", repoName, f"--project={project}", "--format=json"],
			expect="dict",
			errors=errors,
			label=f"source.repos.get-iam-policy:{repoName}",
		)
		return repoName, policy

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, repo): repo for repo in repos}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Source repo policies", unit="repo", leave=False):
			repoName, policy = future.result()
			ctx["repo_policies"][repoName] = policy


# CF-001

def evaluateFunctionPublicAccess(ctx):
	findings = []
	project = ctx["project"]
	for func in ctx["functions"]:
		funcName, region = parseFunctionRef(func)
		policy = ctx["function_iam"].get(func.get("name", ""), {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member in ["allUsers", "allAuthenticatedUsers"]:
					findings.append({
						"resource": funcName,
						"region": region,
						"project": project,
						"member": member,
						"role": role,
						"issue": f"Function allows {member} with role {role}",
					})
	return findings


# CF-002

def evaluateFunctionHttpsOnly(ctx):
	findings = []
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		trigger = func.get("httpsTrigger", {})
		if trigger:
			securityLevel = trigger.get("securityLevel", "")
			if securityLevel != "SECURE_ALWAYS":
				findings.append({
					"resource": funcName,
					"project": ctx["project"],
					"security_level": securityLevel or "NOT_SET",
					"issue": "HTTP function does not enforce HTTPS",
				})
	return findings


# CF-003

def evaluateFunctionIngressAll(ctx):
	findings = []
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		ingressSettings = func.get("ingressSettings", "ALLOW_ALL")
		if ingressSettings == "ALLOW_ALL":
			findings.append({
				"resource": funcName,
				"project": ctx["project"],
				"ingress": ingressSettings,
				"issue": "Function allows all ingress traffic",
			})
	return findings


# CF-004

def evaluateFunctionDefaultSa(ctx):
	findings = []
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		serviceAccount = func.get("serviceAccountEmail", "")
		if "@appspot.gserviceaccount.com" in serviceAccount or "-compute@developer.gserviceaccount.com" in serviceAccount:
			findings.append({
				"resource": funcName,
				"project": ctx["project"],
				"service_account": serviceAccount,
				"issue": "Function uses default service account",
			})
	return findings


# CF-005

def evaluateFunctionSecretsInEnv(ctx):
	findings = []
	sensitiveKeywords = ["password", "secret", "key", "token", "api_key", "apikey", "credential", "auth", "private", "access_key"]
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		for envName, envValue in func.get("environmentVariables", {}).items():
			envLower = envName.lower()
			for keyword in sensitiveKeywords:
				if keyword in envLower:
					if not str(envValue).startswith("projects/") and not str(envValue).startswith("${"):
						findings.append({
							"resource": funcName,
							"project": ctx["project"],
							"env_var": envName,
							"issue": f"Potentially sensitive env var '{envName}' may contain plaintext secret",
						})
					break
	return findings


# CF-006

def evaluateFunctionVpcConnector(ctx):
	findings = []
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		if not func.get("vpcConnector", ""):
			findings.append({
				"resource": funcName,
				"project": ctx["project"],
				"issue": "Function has no VPC connector configured",
			})
	return findings


# CF-007

def evaluateFunctionAdminPermissions(ctx):
	findings = []
	adminRoles = ["roles/owner", "roles/editor", "roles/cloudfunctions.admin"]
	project = ctx["project"]
	for func in ctx["functions"]:
		funcName, region = parseFunctionRef(func)
		policy = ctx["function_iam"].get(func.get("name", ""), {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role in adminRoles:
				for member in binding.get("members", []):
					if not member.startswith("serviceAccount:"):
						findings.append({
							"resource": funcName,
							"region": region,
							"project": project,
							"role": role,
							"member": member,
							"issue": f"Function has admin role {role} granted to {member}",
						})
	return findings


# CF-008

def evaluateFunctionRuntimeDeprecated(ctx):
	findings = []
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		runtime = func.get("runtime", "")
		if runtime in DEPRECATED_RUNTIMES:
			findings.append({
				"resource": funcName,
				"project": ctx["project"],
				"runtime": runtime,
				"issue": f"Function uses deprecated runtime ({runtime})",
			})
	return findings


# CF-009

def evaluateFunctionAuditLogs(ctx):
	findings = []
	policy = ctx["project_policy"]
	cfLogging = False
	for config in policy.get("auditConfigs", []):
		service = config.get("service", "")
		if service in ["allServices", "cloudfunctions.googleapis.com"]:
			for logConfig in config.get("auditLogConfigs", []):
				if logConfig.get("logType") in ["DATA_READ", "DATA_WRITE"]:
					cfLogging = True
					break
	if not cfLogging:
		findings.append({
			"resource": ctx["project"],
			"issue": "Data access audit logging not enabled for Cloud Functions",
		})
	return findings


# CF-010

def evaluateFunctionCmekMissing(ctx):
	findings = []
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		if not func.get("kmsKeyName", ""):
			findings.append({
				"resource": funcName,
				"project": ctx["project"],
				"issue": "Function does not use customer-managed encryption key (CMEK)",
			})
	return findings


# CF-011

def evaluateFunctionVpcScMissing(ctx):
	project = ctx["project"]
	projectProtected = False
	for perimeter in ctx["vpc_perimeters"]:
		for resource in perimeter.get("status", {}).get("resources", []):
			if project in resource:
				projectProtected = True
				break
		if projectProtected:
			break
	if not projectProtected:
		return [{
			"resource": project,
			"issue": "Project is not protected by VPC Service Controls perimeter",
		}]
	return []


# CF-012

def evaluateFunctionCrossProjectInvoke(ctx):
	findings = []
	project = ctx["project"]
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		serviceAccount = func.get("serviceAccountEmail", "")
		if not serviceAccount:
			continue
		for policy in ctx["asset_policies_by_sa"].get(serviceAccount, []):
			resource = policy.get("resource", "")
			if "cloudfunctions.googleapis.com" in resource and project not in resource:
				for binding in policy.get("policy", {}).get("bindings", []):
					if "invoker" in binding.get("role", "").lower():
						findings.append({
							"resource": funcName,
							"project": project,
							"service_account": serviceAccount,
							"target_resource": resource,
							"issue": f"Function SA can invoke functions in other projects: {resource}",
						})
	return findings


# CF-013

def evaluateFunctionEgressUnrestricted(ctx):
	findings = []
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		vpcConnector = func.get("vpcConnector", "")
		egressSettings = func.get("vpcConnectorEgressSettings", "")
		if vpcConnector:
			if egressSettings != "PRIVATE_RANGES_ONLY":
				findings.append({
					"resource": funcName,
					"project": ctx["project"],
					"egress_settings": egressSettings or "ALL_TRAFFIC",
					"issue": "Function with VPC connector allows egress to public internet",
				})
		else:
			findings.append({
				"resource": funcName,
				"project": ctx["project"],
				"issue": "Function without VPC connector has unrestricted public egress",
			})
	return findings


# CF-014

def evaluateFunctionBuildSaOverprivileged(ctx):
	findings = []
	project = ctx["project"]
	projectNumber = ctx["project_number"]
	if not projectNumber:
		return findings
	buildSa = f"{projectNumber}@cloudbuild.gserviceaccount.com"
	dangerousRoles = [
		"roles/owner", "roles/editor",
		"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator",
		"roles/cloudfunctions.admin", "roles/run.admin"
	]
	for binding in ctx["project_policy"].get("bindings", []):
		role = binding.get("role", "")
		members = binding.get("members", [])
		if f"serviceAccount:{buildSa}" in members and role in dangerousRoles:
			findings.append({
				"resource": buildSa,
				"project": project,
				"role": role,
				"issue": f"Cloud Build SA has dangerous role: {role}",
			})
	return findings


# CF-015

def evaluateFunctionSecretManagerNotUsed(ctx):
	findings = []
	sensitiveKeywords = ["password", "secret", "key", "token", "api_key", "apikey", "credential", "auth", "private", "access_key"]
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		envVars = func.get("environmentVariables", {})
		secretEnvVars = func.get("secretEnvironmentVariables", [])
		for envName, envValue in envVars.items():
			envLower = envName.lower()
			for keyword in sensitiveKeywords:
				if keyword in envLower:
					hasSecretRef = any(sev.get("key") == envName for sev in secretEnvVars)
					isSecretRef = str(envValue).startswith("projects/") and "/secrets/" in str(envValue)
					if not hasSecretRef and not isSecretRef:
						findings.append({
							"resource": funcName,
							"project": ctx["project"],
							"env_var": envName,
							"issue": f"Sensitive env var '{envName}' should use Secret Manager instead of plaintext",
						})
					break
	return findings


# CF-016

def evaluateFunctionGen1Legacy(ctx):
	findings = []
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		environment = func.get("environment", "GEN_1")
		if environment != "GEN_2":
			findings.append({
				"resource": funcName,
				"project": ctx["project"],
				"environment": environment or "GEN_1",
				"issue": "Function uses Gen1 environment - lacks Gen2 security features",
			})
	return findings


# CF-017

def evaluateFunctionSourcePublic(ctx):
	findings = []
	for func in ctx["functions"]:
		funcName, _ = parseFunctionRef(func)
		sourceRepo = func.get("sourceRepository", {})
		if sourceRepo:
			url = sourceRepo.get("url", "")
			if "github.com" in url.lower():
				findings.append({
					"resource": funcName,
					"project": ctx["project"],
					"source_url": url,
					"issue": "Function source is from GitHub - verify repository is not public",
				})

		repoSource = func.get("buildConfig", {}).get("source", {}).get("repoSource", {})
		repoName = repoSource.get("repoName", "")
		if repoName:
			policy = ctx["repo_policies"].get(repoName, {})
			for binding in policy.get("bindings", []):
				members = binding.get("members", [])
				if "allUsers" in members or "allAuthenticatedUsers" in members:
					findings.append({
						"resource": funcName,
						"project": ctx["project"],
						"repository": repoName,
						"issue": f"Function source repository '{repoName}' is publicly accessible",
					})
	return findings


TEST_EVALUATORS = {
	"function_public_access": evaluateFunctionPublicAccess,
	"function_https_only": evaluateFunctionHttpsOnly,
	"function_ingress_all": evaluateFunctionIngressAll,
	"function_default_sa": evaluateFunctionDefaultSa,
	"function_secrets_in_env": evaluateFunctionSecretsInEnv,
	"function_vpc_connector": evaluateFunctionVpcConnector,
	"function_admin_permissions": evaluateFunctionAdminPermissions,
	"function_runtime_deprecated": evaluateFunctionRuntimeDeprecated,
	"function_audit_logs": evaluateFunctionAuditLogs,
	"function_cmek_missing": evaluateFunctionCmekMissing,
	"function_vpc_sc_missing": evaluateFunctionVpcScMissing,
	"function_cross_project_invoke": evaluateFunctionCrossProjectInvoke,
	"function_egress_unrestricted": evaluateFunctionEgressUnrestricted,
	"function_build_sa_overprivileged": evaluateFunctionBuildSaOverprivileged,
	"function_secret_manager_not_used": evaluateFunctionSecretManagerNotUsed,
	"function_gen1_legacy": evaluateFunctionGen1Legacy,
	"function_source_public": evaluateFunctionSourcePublic,
}


def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"workers": args.workers,
		"functions": [],
		"function_iam": {},
		"project_policy": {},
		"project_number": "",
		"vpc_perimeters": [],
		"asset_policies_by_sa": {},
		"repo_policies": {},
		"errors": [],
		"profile": {},
	}
	deps = getTestDependencies(selectedTests)
	steps = []

	if "functions" in deps or "function_iam" in deps or "asset_policy_search" in deps or "repo_policies" in deps:
		steps.append("functions")
	if "project_policy" in deps:
		steps.append("project_policy")
	if "vpc_perimeters" in deps:
		steps.append("vpc_perimeters")
	if "project_number" in deps:
		steps.append("project_number")

	for step in tqdm(steps, desc="    Core collection", unit="step", leave=False):
		if step == "functions":
			start = time.time()
			collectCoreFunctions(ctx)
			ctx["profile"]["functions_collection_s"] = time.time() - start
			if "function_iam" in deps and ctx["functions"]:
				start = time.time()
				collectFunctionIam(ctx)
				ctx["profile"]["function_iam_collection_s"] = time.time() - start
			if "asset_policy_search" in deps and ctx["functions"]:
				start = time.time()
				collectAssetPolicySearch(ctx)
				ctx["profile"]["asset_policy_search_collection_s"] = time.time() - start
			if "repo_policies" in deps and ctx["functions"]:
				start = time.time()
				collectRepoPolicies(ctx)
				ctx["profile"]["repo_policy_collection_s"] = time.time() - start
		elif step == "project_policy":
			start = time.time()
			collectProjectPolicy(ctx)
			ctx["profile"]["project_policy_collection_s"] = time.time() - start
		elif step == "vpc_perimeters":
			start = time.time()
			collectVpcPerimeters(ctx)
			ctx["profile"]["vpc_perimeter_collection_s"] = time.time() - start
		elif step == "project_number":
			start = time.time()
			collectProjectNumber(ctx)
			ctx["profile"]["project_number_collection_s"] = time.time() - start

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
				"region": finding.get("region", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", "project", "resource", "region", "issue", "risk_reason"]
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
		description="GCP Cloud Functions Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python cloud_functions_security.py --project my-project
  python cloud_functions_security.py --project my-project --test function_public_access
  python cloud_functions_security.py --list-tests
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
		print(f"PROJECT: {project} | Cloud Functions Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['functions'])} function(s)")

		if not ctx["functions"]:
			print("  No functions to scan")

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
