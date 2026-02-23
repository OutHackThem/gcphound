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
	"sa_admin_privileges": {
		"id": "IAM-001",
		"name": "Service Account Admin Privileges",
		"description": "Check for service accounts with admin/owner roles",
		"severity": "HIGH",
		"cis_benchmark": "1.5",
		"risk_reason": "Service accounts with admin privileges can be exploited to gain full control of all project resources if compromised"
	},
	"sa_user_managed_keys": {
		"id": "IAM-002",
		"name": "User-Managed SA Keys",
		"description": "Check for service accounts with user-managed keys",
		"severity": "HIGH",
		"cis_benchmark": "1.4",
		"risk_reason": "User-managed keys can be leaked in code repos, logs, or stolen from developer machines providing persistent unauthorized access"
	},
	"sa_domain_wide_delegation": {
		"id": "IAM-003",
		"name": "Domain-Wide Delegation Enabled",
		"description": "Check for service accounts with domain-wide delegation to Google Workspace",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Domain-wide delegation allows SA to impersonate ANY user in Google Workspace, enabling access to Gmail, Drive, and all Workspace data"
	},
	"separation_of_duties": {
		"id": "IAM-004",
		"name": "Separation of Duties Violation",
		"description": "Check for users with both SA Admin and SA User roles",
		"severity": "HIGH",
		"cis_benchmark": "1.8",
		"risk_reason": "Users who can both create and impersonate service accounts can create backdoor accounts and bypass audit trails"
	},
	"sa_impersonation_permissions": {
		"id": "IAM-005",
		"name": "SA Token Creator Permissions",
		"description": "Check for excessive service account token creator permissions",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Token creator permissions allow generating access tokens for SAs, enabling privilege escalation to any SA they can impersonate"
	},
	"external_users": {
		"id": "IAM-006",
		"name": "External Users with Access",
		"description": "Check for external (non-organization) users with project access",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "External users are outside organizational security controls (MFA, SSO) and can be used for persistent access after employee departure"
	},
	"default_sa_usage": {
		"id": "IAM-007",
		"name": "Default Service Account Usage",
		"description": "Check for default service accounts with IAM bindings",
		"severity": "HIGH",
		"cis_benchmark": "1.6",
		"risk_reason": "Default compute SA has Editor role by default - any compromised VM/function can escalate to project-wide access"
	},
	"overly_permissive_bindings": {
		"id": "IAM-008",
		"name": "Public IAM Bindings",
		"description": "Check for allUsers or allAuthenticatedUsers in IAM bindings",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "allUsers grants access to anyone on internet, allAuthenticatedUsers to any Google account - complete access control bypass"
	},
	"kms_admin_separation": {
		"id": "IAM-009",
		"name": "KMS Admin Separation Violation",
		"description": "Check for users with both KMS admin and encrypter/decrypter roles",
		"severity": "HIGH",
		"cis_benchmark": "1.11",
		"risk_reason": "KMS admin + encrypter allows creating keys and decrypting all data, bypassing key custody and audit controls"
	},
	"sa_cross_project_access": {
		"id": "IAM-010",
		"name": "Cross-Project SA Access",
		"description": "Check for service accounts from other projects with access",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "External project SAs can access resources, enabling lateral movement if another project is compromised"
	},
	"sa_token_creator_on_self": {
		"id": "IAM-011",
		"name": "SA Token Creator on Self",
		"description": "Check for service accounts that can create tokens for themselves",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "SAs with token creator on themselves can generate infinite access tokens, creating persistent access even if original key is rotated"
	},
	"org_level_admin_bindings": {
		"id": "IAM-012",
		"name": "Organization-Level Admin Bindings",
		"description": "Check for admin roles granted at organization level",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Organization-level admin roles grant access to ALL projects, enabling complete infrastructure takeover from single compromised identity"
	},
	"workload_identity_high_privilege": {
		"id": "IAM-013",
		"name": "Workload Identity High Privilege",
		"description": "Check for Kubernetes workload identity bindings to high-privilege SAs",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "GKE pods with workload identity to admin SAs can escalate from container compromise to full project access"
	}
}

TEST_DEPENDENCIES = {
	"sa_admin_privileges": {"iam_policy"},
	"sa_user_managed_keys": {"service_accounts", "sa_keys"},
	"sa_domain_wide_delegation": {"service_accounts", "sa_details", "sa_keys"},
	"separation_of_duties": {"iam_policy"},
	"sa_impersonation_permissions": {"iam_policy"},
	"external_users": {"iam_policy", "organizations"},
	"default_sa_usage": {"iam_policy", "service_accounts"},
	"overly_permissive_bindings": {"iam_policy"},
	"kms_admin_separation": {"iam_policy"},
	"sa_cross_project_access": {"iam_policy"},
	"sa_token_creator_on_self": {"service_accounts", "sa_policies"},
	"org_level_admin_bindings": {"organizations", "org_policies"},
	"workload_identity_high_privilege": {"iam_policy", "sa_policies"},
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
	print("GCP IAM SECURITY SCANNER")
	print(f"Scan Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
	print("=" * 70)


# Print all tests that will be executed
def printTests():
	print("\nTESTS TO BE EXECUTED:")
	print("-" * 70)
	for testKey, testInfo in TESTS.items():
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


def collectCoreProjectData(ctx, neededDeps):
	project = ctx["project"]
	errors = ctx["errors"]
	steps = []
	if "iam_policy" in neededDeps:
		steps.append("iam_policy")
	if "service_accounts" in neededDeps or "sa_keys" in neededDeps or "sa_details" in neededDeps or "sa_policies" in neededDeps:
		steps.append("service_accounts")
	if "organizations" in neededDeps or "org_policies" in neededDeps:
		steps.append("organizations")

	for step in tqdm(steps, desc="    Core collection", unit="step", leave=False):
		if step == "iam_policy":
			ctx["iam_policy"] = runCmdJsonWithSpinner(
				["gcloud", "projects", "get-iam-policy", project, "--format=json"],
				expect="dict",
				errors=errors,
				label="projects.get-iam-policy",
			)
		elif step == "service_accounts":
			ctx["service_accounts"] = runCmdJsonWithSpinner(
				["gcloud", "iam", "service-accounts", "list", f"--project={project}", "--format=json"],
				expect="list",
				errors=errors,
				label="iam.service-accounts.list",
			)
		elif step == "organizations":
			ctx["organizations"] = runCmdJsonWithSpinner(
				["gcloud", "organizations", "list", "--format=json"],
				expect="list",
				errors=errors,
				label="organizations.list",
			)


def collectSaKeys(ctx, workers):
	project = ctx["project"]
	errors = ctx["errors"]
	saEmails = [sa.get("email", "") for sa in ctx["service_accounts"] if sa.get("email", "")]

	def fetch(email):
		keys = runCmdJson(
			[
				"gcloud",
				"iam",
				"service-accounts",
				"keys",
				"list",
				f"--iam-account={email}",
				f"--project={project}",
				"--format=json",
			],
			expect="list",
			errors=errors,
			label=f"service-accounts.keys.list.{email}",
		)
		return email, keys

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {executor.submit(fetch, email): email for email in saEmails}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting SA keys", unit="sa", leave=False):
			email, keys = future.result()
			ctx["sa_keys"][email] = keys


def collectSaDetails(ctx, workers):
	project = ctx["project"]
	errors = ctx["errors"]
	saEmails = [sa.get("email", "") for sa in ctx["service_accounts"] if sa.get("email", "")]

	def fetch(email):
		details = runCmdJson(
			[
				"gcloud",
				"iam",
				"service-accounts",
				"describe",
				email,
				f"--project={project}",
				"--format=json",
			],
			expect="dict",
			errors=errors,
			label=f"service-accounts.describe.{email}",
		)
		return email, details

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {executor.submit(fetch, email): email for email in saEmails}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting SA details", unit="sa", leave=False):
			email, details = future.result()
			ctx["sa_details"][email] = details


def collectSaPolicies(ctx, workers):
	project = ctx["project"]
	errors = ctx["errors"]
	saEmails = [sa.get("email", "") for sa in ctx["service_accounts"] if sa.get("email", "")]

	def fetch(email):
		policy = runCmdJson(
			[
				"gcloud",
				"iam",
				"service-accounts",
				"get-iam-policy",
				email,
				f"--project={project}",
				"--format=json",
			],
			expect="dict",
			errors=errors,
			label=f"service-accounts.get-iam-policy.{email}",
		)
		return email, policy

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {executor.submit(fetch, email): email for email in saEmails}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting SA policies", unit="sa", leave=False):
			email, policy = future.result()
			ctx["sa_policies"][email] = policy


def collectOrgPolicies(ctx, workers):
	errors = ctx["errors"]
	orgIds = []
	for org in ctx["organizations"]:
		orgName = org.get("name", "")
		orgId = orgName.replace("organizations/", "") if orgName else ""
		if orgId:
			orgIds.append(orgId)

	def fetch(orgId):
		policy = runCmdJson(
			["gcloud", "organizations", "get-iam-policy", orgId, "--format=json"],
			expect="dict",
			errors=errors,
			label=f"organizations.get-iam-policy.{orgId}",
		)
		return orgId, policy

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {executor.submit(fetch, orgId): orgId for orgId in orgIds}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting org policies", unit="org", leave=False):
			orgId, policy = future.result()
			ctx["org_policies"][orgId] = policy


# IAM-001: Check for service accounts with admin/owner roles
def evaluateSaAdminPrivileges(ctx):
	findings = []
	adminRoles = [
		"roles/owner",
		"roles/editor",
		"roles/iam.securityAdmin",
		"roles/iam.serviceAccountAdmin",
		"roles/resourcemanager.projectIamAdmin",
	]

	for binding in ctx["iam_policy"].get("bindings", []):
		role = binding.get("role", "")
		if role not in adminRoles:
			continue
		for member in binding.get("members", []):
			if member.startswith("serviceAccount:"):
				findings.append({
					"resource": member.replace("serviceAccount:", ""),
					"project": ctx["project"],
					"role": role,
					"issue": f"Service account has admin role: {role}",
				})
	return findings


# IAM-002: Check for service accounts with user-managed keys
def evaluateSaUserManagedKeys(ctx):
	findings = []
	for sa in ctx["service_accounts"]:
		email = sa.get("email", "")
		if not email:
			continue
		keys = ctx["sa_keys"].get(email, [])
		userManagedKeys = [k for k in keys if k.get("keyType") == "USER_MANAGED"]
		if userManagedKeys:
			findings.append({
				"resource": email,
				"project": ctx["project"],
				"key_count": len(userManagedKeys),
				"issue": f"Service account has {len(userManagedKeys)} user-managed key(s) - potential credential leak vector",
			})
	return findings


# IAM-003: Check for service accounts with domain-wide delegation enabled
def evaluateSaDomainWideDelegation(ctx):
	findings = []
	for sa in ctx["service_accounts"]:
		email = sa.get("email", "")
		if not email:
			continue
		saDetail = ctx["sa_details"].get(email, {})
		oauth2ClientId = saDetail.get("oauth2ClientId", "")
		if not oauth2ClientId:
			continue
		keys = ctx["sa_keys"].get(email, [])
		userKeys = [k for k in keys if k.get("keyType") == "USER_MANAGED"]
		if userKeys:
			findings.append({
				"resource": email,
				"project": ctx["project"],
				"oauth2_client_id": oauth2ClientId,
				"issue": "SA has OAuth2 client ID and user-managed keys - check Workspace admin for domain-wide delegation grants",
			})
	return findings


# IAM-004: Check for users with both SA Admin and SA User roles
def evaluateSeparationOfDuties(ctx):
	findings = []
	saAdmins = set()
	saUsers = set()

	for binding in ctx["iam_policy"].get("bindings", []):
		role = binding.get("role", "")
		members = binding.get("members", [])
		if role == "roles/iam.serviceAccountAdmin":
			saAdmins.update(members)
		elif role == "roles/iam.serviceAccountUser":
			saUsers.update(members)

	for member in saAdmins.intersection(saUsers):
		findings.append({
			"resource": member,
			"project": ctx["project"],
			"issue": "Member has both serviceAccountAdmin and serviceAccountUser roles",
		})
	return findings


# IAM-005: Check for excessive service account impersonation permissions
def evaluateSaImpersonationPermissions(ctx):
	findings = []
	impersonationRoles = [
		"roles/iam.serviceAccountTokenCreator",
		"roles/iam.serviceAccountUser",
	]

	for binding in ctx["iam_policy"].get("bindings", []):
		role = binding.get("role", "")
		if role not in impersonationRoles:
			continue
		for member in binding.get("members", []):
			if member.startswith("user:") or member.startswith("serviceAccount:"):
				findings.append({
					"resource": member,
					"project": ctx["project"],
					"role": role,
					"issue": f"Member has service account impersonation permission via {role}",
				})
	return findings


# IAM-006: Check for external (non-organization) users with access
def evaluateExternalUsers(ctx):
	findings = []
	orgDomains = [org.get("displayName", "") for org in ctx["organizations"] if org.get("displayName", "")]

	for binding in ctx["iam_policy"].get("bindings", []):
		role = binding.get("role", "")
		for member in binding.get("members", []):
			if not member.startswith("user:"):
				continue
			email = member.replace("user:", "")
			domain = email.split("@")[-1] if "@" in email else ""
			if orgDomains and domain not in orgDomains:
				findings.append({
					"resource": email,
					"project": ctx["project"],
					"role": role,
					"domain": domain,
					"issue": f"External user ({domain}) has {role} access",
				})
	return findings


# IAM-007: Check for resources using default service accounts
def evaluateDefaultSaUsage(ctx):
	findings = []
	for sa in ctx["service_accounts"]:
		email = sa.get("email", "")
		displayName = sa.get("displayName", "")
		isDefault = (
			"-compute@developer.gserviceaccount.com" in email
			or "@appspot.gserviceaccount.com" in email
			or displayName == "Compute Engine default service account"
		)
		if not isDefault:
			continue
		for binding in ctx["iam_policy"].get("bindings", []):
			if f"serviceAccount:{email}" in binding.get("members", []):
				findings.append({
					"resource": email,
					"project": ctx["project"],
					"role": binding.get("role", ""),
					"issue": "Default service account is being used",
				})
				break
	return findings


# IAM-008: Check for allUsers or allAuthenticatedUsers in IAM bindings
def evaluateOverlyPermissiveBindings(ctx):
	findings = []
	for binding in ctx["iam_policy"].get("bindings", []):
		role = binding.get("role", "")
		for member in binding.get("members", []):
			if member in ["allUsers", "allAuthenticatedUsers"]:
				findings.append({
					"resource": member,
					"project": ctx["project"],
					"role": role,
					"issue": f"Public access ({member}) granted for role {role}",
				})
	return findings


# IAM-009: Check for proper KMS admin/encrypter role separation
def evaluateKmsAdminSeparation(ctx):
	findings = []
	kmsAdmins = set()
	kmsEncrypters = set()

	for binding in ctx["iam_policy"].get("bindings", []):
		role = binding.get("role", "")
		members = binding.get("members", [])
		if role == "roles/cloudkms.admin":
			kmsAdmins.update(members)
		elif role in [
			"roles/cloudkms.cryptoKeyEncrypter",
			"roles/cloudkms.cryptoKeyEncrypterDecrypter",
			"roles/cloudkms.cryptoKeyDecrypter",
		]:
			kmsEncrypters.update(members)

	for member in kmsAdmins.intersection(kmsEncrypters):
		findings.append({
			"resource": member,
			"project": ctx["project"],
			"issue": "Member has both KMS admin and encrypter/decrypter roles (can create keys and decrypt all data)",
		})
	return findings


# IAM-010: Check for service accounts from other projects with access
def evaluateSaCrossProjectAccess(ctx):
	findings = []
	for binding in ctx["iam_policy"].get("bindings", []):
		role = binding.get("role", "")
		for member in binding.get("members", []):
			if not member.startswith("serviceAccount:") or ".iam.gserviceaccount.com" not in member:
				continue
			saEmail = member.replace("serviceAccount:", "")
			saProject = saEmail.split("@")[1].split(".")[0]
			if saProject in ["cloudservices", "developer", "system"]:
				continue
			if saProject != ctx["project"]:
				findings.append({
					"resource": saEmail,
					"project": ctx["project"],
					"source_project": saProject,
					"role": role,
					"issue": f"External project SA ({saProject}) has {role} access - lateral movement risk",
				})
	return findings


# IAM-011: Check for service accounts that can create tokens for themselves
def evaluateSaTokenCreatorOnSelf(ctx):
	findings = []
	for sa in ctx["service_accounts"]:
		email = sa.get("email", "")
		if not email:
			continue
		policy = ctx["sa_policies"].get(email, {})
		for binding in policy.get("bindings", []):
			if binding.get("role", "") != "roles/iam.serviceAccountTokenCreator":
				continue
			if f"serviceAccount:{email}" in binding.get("members", []):
				findings.append({
					"resource": email,
					"project": ctx["project"],
					"issue": "SA can create tokens for itself - persistent access even after key rotation",
				})
				break
	return findings


# IAM-012: Check for admin roles granted at organization level
def evaluateOrgLevelAdminBindings(ctx):
	findings = []
	adminRoles = [
		"roles/owner",
		"roles/editor",
		"roles/resourcemanager.organizationAdmin",
		"roles/iam.organizationRoleAdmin",
		"roles/resourcemanager.folderAdmin",
	]

	for org in ctx["organizations"]:
		orgId = org.get("name", "").replace("organizations/", "")
		if not orgId:
			continue
		orgPolicy = ctx["org_policies"].get(orgId, {})
		for binding in orgPolicy.get("bindings", []):
			role = binding.get("role", "")
			if role not in adminRoles:
				continue
			for member in binding.get("members", []):
				findings.append({
					"resource": member,
					"project": f"org:{orgId}",
					"role": role,
					"issue": f"Organization-level {role} grants access to ALL projects",
				})
	return findings


# IAM-013: Check for Kubernetes workload identity bindings to high-privilege SAs
def evaluateWorkloadIdentityHighPrivilege(ctx):
	findings = []
	highPrivilegeRoles = [
		"roles/owner",
		"roles/editor",
		"roles/storage.admin",
		"roles/bigquery.admin",
		"roles/compute.admin",
		"roles/container.admin",
	]

	highPrivSas = set()
	for binding in ctx["iam_policy"].get("bindings", []):
		role = binding.get("role", "")
		if role not in highPrivilegeRoles:
			continue
		for member in binding.get("members", []):
			if member.startswith("serviceAccount:"):
				highPrivSas.add(member.replace("serviceAccount:", ""))

	for saEmail in highPrivSas:
		if not saEmail.endswith(".iam.gserviceaccount.com"):
			continue
		policy = ctx["sa_policies"].get(saEmail, {})
		for binding in policy.get("bindings", []):
			if binding.get("role", "") != "roles/iam.workloadIdentityUser":
				continue
			for member in binding.get("members", []):
				if "serviceAccount:" in member and ".svc.id.goog" in member:
					findings.append({
						"resource": saEmail,
						"project": ctx["project"],
						"k8s_identity": member,
						"issue": "High-privilege SA bound to K8s workload identity - pod escape = project admin",
					})
	return findings


TEST_EVALUATORS = {
	"sa_admin_privileges": evaluateSaAdminPrivileges,
	"sa_user_managed_keys": evaluateSaUserManagedKeys,
	"sa_domain_wide_delegation": evaluateSaDomainWideDelegation,
	"separation_of_duties": evaluateSeparationOfDuties,
	"sa_impersonation_permissions": evaluateSaImpersonationPermissions,
	"external_users": evaluateExternalUsers,
	"default_sa_usage": evaluateDefaultSaUsage,
	"overly_permissive_bindings": evaluateOverlyPermissiveBindings,
	"kms_admin_separation": evaluateKmsAdminSeparation,
	"sa_cross_project_access": evaluateSaCrossProjectAccess,
	"sa_token_creator_on_self": evaluateSaTokenCreatorOnSelf,
	"org_level_admin_bindings": evaluateOrgLevelAdminBindings,
	"workload_identity_high_privilege": evaluateWorkloadIdentityHighPrivilege,
}


def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"iam_policy": {},
		"service_accounts": [],
		"organizations": [],
		"sa_keys": {},
		"sa_details": {},
		"sa_policies": {},
		"org_policies": {},
		"errors": [],
		"profile": {},
	}
	deps = getTestDependencies(selectedTests)

	start = time.time()
	collectCoreProjectData(ctx, deps)
	ctx["profile"]["core_collection_s"] = time.time() - start

	if "sa_keys" in deps:
		start = time.time()
		collectSaKeys(ctx, args.workers)
		ctx["profile"]["sa_keys_collection_s"] = time.time() - start

	if "sa_details" in deps:
		start = time.time()
		collectSaDetails(ctx, args.workers)
		ctx["profile"]["sa_details_collection_s"] = time.time() - start

	if "sa_policies" in deps:
		start = time.time()
		collectSaPolicies(ctx, args.workers)
		ctx["profile"]["sa_policies_collection_s"] = time.time() - start

	if "org_policies" in deps:
		start = time.time()
		collectOrgPolicies(ctx, args.workers)
		ctx["profile"]["org_policies_collection_s"] = time.time() - start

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
		description="GCP IAM Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python iam_security.py --project my-project
  python iam_security.py --project my-project --test sa_admin_privileges
  python iam_security.py --list-tests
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
		print(f"PROJECT: {project} | IAM Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['service_accounts'])} service account(s)")
		print(f"  Found {len(ctx['iam_policy'].get('bindings', []))} IAM binding(s)")

		for testKey in selectedTests:
			testInfo = TESTS[testKey]
			print(f"  [{testInfo['id']}] Running: {testInfo['name']}...")
			start = time.time()

			findings = runEvaluator(testKey, ctx)

			elapsed = time.time() - start

			if findings:
				print(f"      FAIL: {len(findings)} finding(s)")
				for finding in findings:
					print(f"        - {finding.get('resource', 'N/A')}: {finding.get('issue', '')}")
			else:
				print(f"      PASS")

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
