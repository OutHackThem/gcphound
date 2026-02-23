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
	"key_public_access": {
		"id": "KMS-001",
		"name": "Key Public Access",
		"description": "Check for keys with allUsers or allAuthenticatedUsers access",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Public key access allows anyone to encrypt (potentially malicious data) or decrypt your data, completely bypassing encryption controls"
	},
	"key_algorithm_weak": {
		"id": "KMS-002",
		"name": "Weak Key Algorithm",
		"description": "Check for keys using weak or deprecated algorithms",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "2048-bit RSA keys can be factored by well-resourced attackers, and weak algorithms may be broken in the future exposing historical data"
	},
	"admin_encrypter_separation": {
		"id": "KMS-003",
		"name": "Admin/Encrypter Role Separation",
		"description": "Check for users with both KMS admin and encrypter/decrypter roles",
		"severity": "HIGH",
		"cis_benchmark": "1.11",
		"risk_reason": "Users with both admin and encrypter roles can create keys and decrypt all data, bypassing key custody and audit controls"
	},
	"key_decrypter_permissions": {
		"id": "KMS-004",
		"name": "Overly Permissive Decrypter Access",
		"description": "Check for excessive decrypter permissions on keys",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Broad decrypter access allows any member to decrypt sensitive data encrypted with the key, bypassing application-level access controls"
	},
	"key_cross_project_access": {
		"id": "KMS-005",
		"name": "Cross-Project Key Access",
		"description": "Check for keys accessible by external project service accounts",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "External projects with key access can decrypt your data, enabling data exfiltration if another project is compromised"
	},
	"asymmetric_key_signer_public": {
		"id": "KMS-006",
		"name": "Asymmetric Signing Key Public Access",
		"description": "Check for asymmetric signing keys with broad access",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Public signing key access allows attackers to sign malicious content (code, tokens, certificates) that will be trusted by your systems"
	},
	"key_import_material": {
		"id": "KMS-007",
		"name": "Imported Key Material",
		"description": "Check for keys with imported (externally generated) key material",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Imported keys may have been compromised at source or during import, and cannot benefit from Google-generated key randomness"
	},
	"key_vpc_sc_missing": {
		"id": "KMS-008",
		"name": "VPC Service Controls Missing",
		"description": "Check if project with KMS keys is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC-SC, keys can be used from any network including attacker-controlled environments via stolen credentials"
	},
	"key_destroy_no_protection": {
		"id": "KMS-009",
		"name": "Key Destruction Not Protected",
		"description": "Check for keys without destruction protection (short scheduled destruction period)",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Keys with short destruction schedules (24h) can be permanently destroyed by attackers before recovery, causing permanent data loss"
	}
}

TEST_DEPENDENCIES = {
	"key_public_access": {"kms_inventory", "key_iam"},
	"key_algorithm_weak": {"kms_inventory"},
	"admin_encrypter_separation": {"project_policy"},
	"key_decrypter_permissions": {"kms_inventory", "key_iam"},
	"key_cross_project_access": {"kms_inventory", "key_iam"},
	"asymmetric_key_signer_public": {"kms_inventory", "key_iam"},
	"key_import_material": {"kms_inventory"},
	"key_vpc_sc_missing": {"vpc_policies", "vpc_perimeters"},
	"key_destroy_no_protection": {"kms_inventory"},
}


# Execute shell command and return output/error

def runCmdRaw(cmdArgs, timeout=60):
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


# Execute command and parse JSON response

def runCmdJson(cmdArgs, expect="list", timeout=60, errors=None, label="", profile=None, useSpinner=False):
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


def runCmdJsonWithSpinner(cmdArgs, expect="list", timeout=60, errors=None, label="", profile=None, showProgress=True):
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
			useSpinner=False,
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
	print("GCP CLOUD KMS SECURITY SCANNER")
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


# Resolve data dependencies for selected tests

def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


# Collect KMS inventory: locations, keyrings, keys

def collectKmsInventory(ctx):
	project = ctx["project"]
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	workers = max(1, ctx["workers"])

	locations = runCmdJsonWithSpinner(
		["gcloud", "kms", "locations", "list", f"--project={project}", "--format=json"],
		expect="list",
		errors=errors,
		label="kms.locations.list",
		profile=profile,
	)
	ctx["locations"] = locations

	def listKeyrings(locationId):
		keyrings = runCmdJson(
			["gcloud", "kms", "keyrings", "list", f"--location={locationId}", f"--project={project}", "--format=json"],
			expect="list",
			errors=errors,
			label=f"kms.keyrings.list:{locationId}",
			profile=profile,
		)
		return locationId, keyrings

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {
			executor.submit(listKeyrings, loc.get("locationId", "")): loc.get("locationId", "")
			for loc in locations if loc.get("locationId", "")
		}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Keyring inventory", unit="location", leave=False):
			locationId, keyrings = future.result()
			ctx["keyrings_by_location"][locationId] = keyrings
			ctx["keyrings"].extend(keyrings)

	def listKeys(keyring):
		keyringName = keyring.get("name", "")
		parts = keyringName.split("/")
		locationId = parts[parts.index("locations") + 1] if "locations" in parts else ""
		keyringId = parts[parts.index("keyRings") + 1] if "keyRings" in parts else keyringName
		keys = runCmdJson(
			["gcloud", "kms", "keys", "list", f"--location={locationId}", f"--keyring={keyringId}", f"--project={project}", "--format=json"],
			expect="list",
			errors=errors,
			label=f"kms.keys.list:{locationId}/{keyringId}",
			profile=profile,
		)
		for key in keys:
			key["_location"] = locationId
			key["_keyring"] = keyringId
		return keyringName, keys

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(listKeys, keyring): keyring for keyring in ctx["keyrings"]}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Key inventory", unit="keyring", leave=False):
			keyringName, keys = future.result()
			ctx["keys_by_keyring"][keyringName] = keys
			ctx["keys"].extend(keys)


# Collect key IAM policies once per key

def collectKeyIam(ctx):
	project = ctx["project"]
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	workers = max(1, ctx["workers"])

	def fetch(key):
		keyName = key.get("name", "")
		parts = keyName.split("/")
		locationId = key.get("_location", "") or (parts[parts.index("locations") + 1] if "locations" in parts else "")
		keyringId = key.get("_keyring", "") or (parts[parts.index("keyRings") + 1] if "keyRings" in parts else "")
		keyId = parts[parts.index("cryptoKeys") + 1] if "cryptoKeys" in parts else keyName
		policy = runCmdJson(
			[
				"gcloud", "kms", "keys", "get-iam-policy", keyId,
				f"--location={locationId}",
				f"--keyring={keyringId}",
				f"--project={project}",
				"--format=json",
			],
			expect="dict",
			errors=errors,
			label=f"kms.key.get-iam-policy:{keyId}",
			profile=profile,
		)
		return keyName, policy

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, key): key for key in ctx["keys"]}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Key IAM policies", unit="key", leave=False):
			keyName, policy = future.result()
			ctx["key_iam"][keyName] = policy


# Collect project IAM policy

def collectProjectPolicy(ctx):
	project = ctx["project"]
	ctx["project_policy"] = runCmdJsonWithSpinner(
		["gcloud", "projects", "get-iam-policy", project, "--format=json"],
		expect="dict",
		errors=ctx["errors"],
		label="projects.get-iam-policy",
		profile=ctx["command_timings"],
	)


# Collect VPC-SC policies and perimeters

def collectVpcSc(ctx):
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	workers = max(1, ctx["workers"])

	ctx["vpc_policies"] = runCmdJsonWithSpinner(
		["gcloud", "access-context-manager", "policies", "list", "--format=json"],
		expect="list",
		errors=errors,
		label="access-context-manager.policies.list",
		profile=profile,
	)

	def fetch(policy):
		policyName = policy.get("name", "").split("/")[-1]
		perimeters = runCmdJson(
			["gcloud", "access-context-manager", "perimeters", "list", f"--policy={policyName}", "--format=json"],
			expect="list",
			errors=errors,
			label=f"access-context-manager.perimeters.list:{policyName}",
			profile=profile,
		)
		return policyName, perimeters

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, policy): policy for policy in ctx["vpc_policies"]}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    VPC-SC perimeters", unit="policy", leave=False):
			policyName, perimeters = future.result()
			ctx["vpc_perimeters_by_policy"][policyName] = perimeters


# KMS-001: Check for keys with allUsers or allAuthenticatedUsers access

def evaluateKeyPublicAccess(ctx):
	findings = []
	for key in ctx["keys"]:
		keyName = key.get("name", "")
		shortName = keyName.split("/")[-1]
		policy = ctx["key_iam"].get(keyName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member in ["allUsers", "allAuthenticatedUsers"]:
					findings.append({
						"resource": shortName,
						"project": ctx["project"],
						"role": role,
						"member": member,
						"issue": f"Key has public access via {member} - anyone can use this key",
					})
	return findings


# KMS-002: Check for keys using weak or deprecated algorithms

def evaluateKeyAlgorithmWeak(ctx):
	findings = []
	for key in ctx["keys"]:
		keyName = key.get("name", "").split("/")[-1]
		algorithm = key.get("versionTemplate", {}).get("algorithm", "")
		if "2048" in algorithm:
			findings.append({
				"resource": keyName,
				"project": ctx["project"],
				"algorithm": algorithm,
				"issue": "Key uses 2048-bit RSA which may be breakable by quantum computers or well-funded adversaries",
			})
	return findings


# KMS-003: Check for users with both KMS admin and encrypter/decrypter roles

def evaluateAdminEncrypterSeparation(ctx):
	findings = []
	policy = ctx["project_policy"]
	kmsAdmins = set()
	kmsCryptoUsers = set()
	for binding in policy.get("bindings", []):
		role = binding.get("role", "")
		members = binding.get("members", [])
		if role == "roles/cloudkms.admin":
			kmsAdmins.update(members)
		elif role in ["roles/cloudkms.cryptoKeyEncrypter", "roles/cloudkms.cryptoKeyEncrypterDecrypter", "roles/cloudkms.cryptoKeyDecrypter"]:
			kmsCryptoUsers.update(members)
	for member in kmsAdmins.intersection(kmsCryptoUsers):
		findings.append({
			"resource": member,
			"project": ctx["project"],
			"issue": "Member has both KMS admin and encrypter/decrypter roles - can create keys and decrypt all data",
		})
	return findings


# KMS-004: Check for excessive decrypter permissions on keys

def evaluateKeyDecrypterPermissions(ctx):
	findings = []
	for key in ctx["keys"]:
		keyName = key.get("name", "")
		shortName = keyName.split("/")[-1]
		policy = ctx["key_iam"].get(keyName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if "Decrypt" in role or "cryptoKeyEncrypterDecrypter" in role:
				for member in binding.get("members", []):
					if member.startswith("domain:"):
						findings.append({
							"resource": shortName,
							"project": ctx["project"],
							"role": role,
							"member": member,
							"issue": "Domain-wide decrypt access - entire domain can decrypt data",
						})
					elif "allUsers" in member or "allAuthenticatedUsers" in member:
						findings.append({
							"resource": shortName,
							"project": ctx["project"],
							"role": role,
							"member": member,
							"issue": f"Public decrypt access via {member}",
						})
	return findings


# KMS-005: Check for keys accessible by external project service accounts

def evaluateKeyCrossProjectAccess(ctx):
	findings = []
	project = ctx["project"]
	for key in ctx["keys"]:
		keyName = key.get("name", "")
		shortName = keyName.split("/")[-1]
		policy = ctx["key_iam"].get(keyName, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
					saEmail = member.replace("serviceAccount:", "")
					saProject = saEmail.split("@")[1].split(".")[0]
					if saProject not in ["cloudservices", "developer", "system"] and saProject != project:
						findings.append({
							"resource": shortName,
							"project": project,
							"external_project": saProject,
							"role": role,
							"issue": f"Key accessible by external project {saProject} - lateral movement risk",
						})
	return findings


# KMS-006: Check for asymmetric signing keys with broad access

def evaluateAsymmetricKeySignerPublic(ctx):
	findings = []
	for key in ctx["keys"]:
		keyName = key.get("name", "")
		shortName = keyName.split("/")[-1]
		purpose = key.get("purpose", "")
		if purpose not in ["ASYMMETRIC_SIGN", "MAC"]:
			continue
		policy = ctx["key_iam"].get(keyName, {})
		signerCount = 0
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if "Sign" in role or "signer" in role.lower():
				members = binding.get("members", [])
				signerCount += len(members)
				for member in members:
					if "allUsers" in member or "allAuthenticatedUsers" in member:
						findings.append({
							"resource": shortName,
							"project": ctx["project"],
							"purpose": purpose,
							"issue": "Signing key has public signer access - anyone can sign content as your organization",
						})
		if signerCount > 10:
			findings.append({
				"resource": shortName,
				"project": ctx["project"],
				"purpose": purpose,
				"signer_count": signerCount,
				"issue": f"Signing key has {signerCount} signers - review for least privilege",
			})
	return findings


# KMS-007: Check for keys with imported key material

def evaluateKeyImportMaterial(ctx):
	findings = []
	for key in ctx["keys"]:
		if key.get("importOnly", False):
			findings.append({
				"resource": key.get("name", "").split("/")[-1],
				"project": ctx["project"],
				"issue": "Key uses imported material - verify source security and import process integrity",
			})
	return findings


# KMS-008: Check if project with KMS keys is protected by VPC Service Controls

def evaluateKeyVpcScMissing(ctx):
	project = ctx["project"]
	projectInPerimeter = False
	kmsProtected = False

	for policy in ctx["vpc_policies"]:
		policyName = policy.get("name", "").split("/")[-1]
		for perimeter in ctx["vpc_perimeters_by_policy"].get(policyName, []):
			resources = perimeter.get("status", {}).get("resources", [])
			restrictedServices = perimeter.get("status", {}).get("restrictedServices", [])
			for resource in resources:
				if f"projects/{project}" in resource:
					projectInPerimeter = True
					if "cloudkms.googleapis.com" in restrictedServices:
						kmsProtected = True
					break
			if kmsProtected:
				break
		if kmsProtected:
			break

	if not projectInPerimeter:
		return [{
			"resource": project,
			"project": project,
			"issue": "Project not in VPC-SC perimeter - keys can be used from any network",
		}]
	if not kmsProtected:
		return [{
			"resource": project,
			"project": project,
			"issue": "KMS not in VPC-SC restricted services - keys can be used from outside perimeter",
		}]
	return []


# KMS-009: Check for keys with short destruction schedule

def evaluateKeyDestroyNoProtection(ctx):
	findings = []
	for key in ctx["keys"]:
		destroyScheduledDuration = key.get("destroyScheduledDuration", "86400s")
		try:
			durationSeconds = int(str(destroyScheduledDuration).rstrip("s"))
			durationDays = durationSeconds / 86400
			if durationDays < 7:
				findings.append({
					"resource": key.get("name", "").split("/")[-1],
					"project": ctx["project"],
					"destruction_window_days": durationDays,
					"issue": f"Key can be permanently destroyed in {durationDays:.1f} days - extend to prevent malicious destruction",
				})
		except (ValueError, AttributeError):
			continue
	return findings


TEST_EVALUATORS = {
	"key_public_access": evaluateKeyPublicAccess,
	"key_algorithm_weak": evaluateKeyAlgorithmWeak,
	"admin_encrypter_separation": evaluateAdminEncrypterSeparation,
	"key_decrypter_permissions": evaluateKeyDecrypterPermissions,
	"key_cross_project_access": evaluateKeyCrossProjectAccess,
	"asymmetric_key_signer_public": evaluateAsymmetricKeySignerPublic,
	"key_import_material": evaluateKeyImportMaterial,
	"key_vpc_sc_missing": evaluateKeyVpcScMissing,
	"key_destroy_no_protection": evaluateKeyDestroyNoProtection,
}


# Build project context once and collect required dependencies

def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"workers": args.workers,
		"locations": [],
		"keyrings": [],
		"keys": [],
		"keyrings_by_location": {},
		"keys_by_keyring": {},
		"key_iam": {},
		"project_policy": {},
		"vpc_policies": [],
		"vpc_perimeters_by_policy": {},
		"errors": [],
		"profile": {},
		"command_timings": [],
	}
	deps = getTestDependencies(selectedTests)
	steps = []

	if "kms_inventory" in deps or "key_iam" in deps:
		steps.append("kms_inventory")
	if "project_policy" in deps:
		steps.append("project_policy")
	if "vpc_policies" in deps or "vpc_perimeters" in deps:
		steps.append("vpc_sc")

	for step in tqdm(steps, desc="    Core collection", unit="step", leave=False):
		if step == "kms_inventory":
			start = time.time()
			collectKmsInventory(ctx)
			ctx["profile"]["kms_inventory_s"] = time.time() - start
			if "key_iam" in deps and ctx["keys"]:
				start = time.time()
				collectKeyIam(ctx)
				ctx["profile"]["key_iam_s"] = time.time() - start
		elif step == "project_policy":
			start = time.time()
			collectProjectPolicy(ctx)
			ctx["profile"]["project_policy_s"] = time.time() - start
		elif step == "vpc_sc":
			start = time.time()
			collectVpcSc(ctx)
			ctx["profile"]["vpc_sc_s"] = time.time() - start

	return ctx


# Run evaluator for selected test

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
		return len(csvRows)
	print("\n[+] No findings to save")
	return 0


# Main entry point

def main():
	parser = argparse.ArgumentParser(
		description="GCP Cloud KMS Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python kms_security.py --project my-project
  python kms_security.py --project my-project --test key_public_access
  python kms_security.py --list-tests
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
		print(f"PROJECT: {project} | KMS Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['keyrings'])} keyring(s)")
		print(f"  Found {len(ctx['keys'])} key(s)")

		if not ctx["keys"] and not ctx["keyrings"]:
			print("  No KMS resources to scan")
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

			if testKey not in allResults["findings"]:
				allResults["findings"][testKey] = []
			allResults["findings"][testKey].extend(findings)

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
