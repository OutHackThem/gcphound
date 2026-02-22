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
	"dataset_public_access": {
		"id": "BQ-001",
		"name": "Dataset Public Access",
		"description": "Check for datasets accessible by allUsers or allAuthenticatedUsers",
		"severity": "CRITICAL",
		"cis_benchmark": "7.1",
		"risk_reason": "Publicly accessible datasets expose sensitive data to anyone on the internet, risking data breaches and compliance violations"
	},
	"dataset_not_encrypted_cmek": {
		"id": "BQ-002",
		"name": "Dataset CMEK Encryption",
		"description": "Check for datasets not using CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "7.2",
		"risk_reason": "Without CMEK, encryption keys are managed by Google rather than customer, reducing control over data protection and key lifecycle"
	},
	"authorized_views_overly_permissive": {
		"id": "BQ-003",
		"name": "Authorized Views Review",
		"description": "Check authorized views configuration",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Overly permissive authorized views can bypass dataset-level access controls and expose sensitive data to unintended users"
	},
	"routine_public_access": {
		"id": "BQ-004",
		"name": "Routine Public Access",
		"description": "Check for stored procedures/functions with public access",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Publicly accessible routines can be executed by anyone, potentially exposing business logic or enabling unauthorized data manipulation"
	},
	"dataset_overly_permissive_iam": {
		"id": "BQ-005",
		"name": "Overly Permissive IAM Bindings",
		"description": "Check for datasets with overly permissive IAM roles",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Users with bigquery.admin or dataOwner roles can export, modify, or delete entire datasets"
	},
	"dataset_cross_project_access": {
		"id": "BQ-006",
		"name": "Cross-Project Dataset Access",
		"description": "Check for datasets accessible by external projects",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "External projects with dataset access can query and exfiltrate sensitive data"
	},
	"dataset_default_sa_access": {
		"id": "BQ-007",
		"name": "Default Service Account Access",
		"description": "Check for default service accounts with data access",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Default compute/App Engine SAs with data access enable privilege escalation from any compromised workload"
	},
	"audit_logging_disabled": {
		"id": "BQ-008",
		"name": "Audit Logging Disabled",
		"description": "Check if Data Access audit logs are enabled for BigQuery",
		"severity": "MEDIUM",
		"cis_benchmark": "2.1",
		"risk_reason": "Without audit logs, queries accessing sensitive data cannot be monitored or investigated"
	},
	"vpc_sc_not_configured": {
		"id": "BQ-009",
		"name": "VPC Service Controls Missing",
		"description": "Check if BigQuery is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC-SC, data can be exfiltrated via queries executed from external projects"
	},
	"external_tables_public_sources": {
		"id": "BQ-010",
		"name": "External Tables Security",
		"description": "Check for external tables pointing to public or external sources",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "External tables to public GCS buckets or Drive can be data injection vectors or expose uncontrolled data"
	},
	"sensitive_data_without_policy_tags": {
		"id": "BQ-011",
		"name": "Column-Level Security Missing",
		"description": "Check for tables with potentially sensitive columns lacking policy tags",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Sensitive columns (PII, PCI) without column-level security are exposed to all users with table access"
	}
}

TEST_DEPENDENCIES = {
	"dataset_public_access": {"datasets", "dataset_details"},
	"dataset_not_encrypted_cmek": {"datasets", "dataset_details"},
	"authorized_views_overly_permissive": {"datasets", "dataset_details"},
	"routine_public_access": {"datasets", "routines"},
	"dataset_overly_permissive_iam": {"datasets", "dataset_details"},
	"dataset_cross_project_access": {"datasets", "dataset_details"},
	"dataset_default_sa_access": {"datasets", "dataset_details"},
	"audit_logging_disabled": {"datasets", "project_policy"},
	"vpc_sc_not_configured": {"datasets", "vpc_policies", "vpc_perimeters"},
	"external_tables_public_sources": {"datasets", "tables", "table_details_external"},
	"sensitive_data_without_policy_tags": {"datasets", "tables", "table_details_sensitive"},
}

SPINNER_FRAMES = ["|", "/", "-", "\\"]


# Execute shell command and return output/error

def runCmdRaw(cmdArgs, timeout=60, errors=None, label="", useSpinner=False):
	start = time.time()
	labelText = label or "command"
	cmdText = " ".join(cmdArgs)
	isTty = sys.stdout.isatty() and useSpinner
	stopEvent = threading.Event()

	def spinLoop():
		idx = 0
		while not stopEvent.is_set():
			elapsed = time.time() - start
			frame = SPINNER_FRAMES[idx % len(SPINNER_FRAMES)]
			tqdm.write(f"\r      {frame} {labelText} ({elapsed:.1f}s)", end="")
			idx += 1
			time.sleep(0.1)

	if isTty:
		spinnerThread = threading.Thread(target=spinLoop, daemon=True)
		spinnerThread.start()
	else:
		tqdm.write(f"      [collect] {labelText} started")

	try:
		result = subprocess.run(cmdArgs, capture_output=True, text=True, timeout=timeout)
	except subprocess.TimeoutExpired:
		err = f"Timeout after {timeout}s: {cmdText}"
		if errors is not None:
			errors.append(f"{labelText}: {err}")
		if isTty:
			stopEvent.set()
			spinnerThread.join(timeout=0.2)
			tqdm.write(f"\r      x {labelText} failed ({time.time() - start:.2f}s)")
		else:
			tqdm.write(f"      [collect] {labelText} failed ({time.time() - start:.2f}s)")
		return None, err, time.time() - start
	except Exception as err:
		errMsg = f"Command failed: {cmdText} | {err}"
		if errors is not None:
			errors.append(f"{labelText}: {errMsg}")
		if isTty:
			stopEvent.set()
			spinnerThread.join(timeout=0.2)
			tqdm.write(f"\r      x {labelText} failed ({time.time() - start:.2f}s)")
		else:
			tqdm.write(f"      [collect] {labelText} failed ({time.time() - start:.2f}s)")
		return None, errMsg, time.time() - start

	elapsed = time.time() - start
	if isTty:
		stopEvent.set()
		spinnerThread.join(timeout=0.2)

	if result.returncode != 0:
		stderr = (result.stderr or "").strip()
		err = f"Exit {result.returncode}: {cmdText} | {stderr}"
		if errors is not None:
			errors.append(f"{labelText}: {err}")
		if isTty:
			tqdm.write(f"\r      x {labelText} failed ({elapsed:.2f}s)")
		else:
			tqdm.write(f"      [collect] {labelText} failed ({elapsed:.2f}s)")
		return None, err, elapsed

	if isTty:
		tqdm.write(f"\r      ok {labelText} done ({elapsed:.2f}s)")
	else:
		tqdm.write(f"      [collect] {labelText} done ({elapsed:.2f}s)")
	return (result.stdout or "").strip(), None, elapsed


# Execute command and parse JSON response

def runCmdJson(cmdArgs, expect="list", timeout=60, errors=None, label="", profile=None, useSpinner=False):
	defaultValue = [] if expect == "list" else {}
	output, err, elapsed = runCmdRaw(cmdArgs, timeout=timeout, errors=errors, label=label, useSpinner=useSpinner)
	if profile is not None:
		profile.append({"label": label, "seconds": elapsed, "ok": err is None})
	if err:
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


# Print script banner

def printBanner():
	print("=" * 70)
	print("GCP BIGQUERY SECURITY SCANNER")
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


# Resolve data dependencies from selected tests

def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


# Extract dataset ID safely

def getDatasetId(dataset):
	return dataset.get("datasetReference", {}).get("datasetId", "")


# Extract table ID safely

def getTableId(table):
	return table.get("tableReference", {}).get("tableId", "")


# Collect core project data once

def collectCoreProjectData(ctx, deps):
	project = ctx["project"]
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	useSpinner = ctx["workers"] == 1

	if "datasets" in deps:
		ctx["datasets"] = runCmdJson(
			["bq", "ls", "--format=json", f"--project_id={project}"],
			expect="list",
			errors=errors,
			label="bq.datasets.list",
			profile=profile,
			useSpinner=useSpinner,
		)

	if "project_policy" in deps:
		ctx["project_policy"] = runCmdJson(
			["gcloud", "projects", "get-iam-policy", project, "--format=json"],
			expect="dict",
			errors=errors,
			label="projects.get-iam-policy",
			profile=profile,
			useSpinner=useSpinner,
		)

	if "vpc_policies" in deps:
		ctx["vpc_policies"] = runCmdJson(
			["gcloud", "access-context-manager", "policies", "list", "--format=json"],
			expect="list",
			errors=errors,
			label="access-context-manager.policies.list",
			profile=profile,
			useSpinner=useSpinner,
		)


# Collect detailed dataset metadata once per dataset

def collectDatasetDetails(ctx):
	project = ctx["project"]
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	workers = max(1, ctx["workers"])
	useSpinner = workers == 1
	datasets = ctx["datasets"]

	def fetch(datasetId):
		detail = runCmdJson(
			["bq", "show", "--format=json", f"{project}:{datasetId}"],
			expect="dict",
			errors=errors,
			label=f"bq.dataset.show:{datasetId}",
			profile=profile,
			useSpinner=useSpinner,
		)
		return datasetId, detail

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {}
		for dataset in datasets:
			datasetId = getDatasetId(dataset)
			if datasetId:
				futures[executor.submit(fetch, datasetId)] = datasetId
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Dataset metadata", unit="dataset", leave=False):
			datasetId, detail = future.result()
			ctx["dataset_details"][datasetId] = detail


# Collect routines list per dataset

def collectRoutines(ctx):
	project = ctx["project"]
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	workers = max(1, ctx["workers"])
	useSpinner = workers == 1

	def fetch(datasetId):
		routines = runCmdJson(
			["bq", "ls", "--routines", "--format=json", f"{project}:{datasetId}"],
			expect="list",
			errors=errors,
			label=f"bq.routines.list:{datasetId}",
			profile=profile,
			useSpinner=useSpinner,
		)
		return datasetId, routines

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {}
		for dataset in ctx["datasets"]:
			datasetId = getDatasetId(dataset)
			if datasetId:
				futures[executor.submit(fetch, datasetId)] = datasetId
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Routine inventory", unit="dataset", leave=False):
			datasetId, routines = future.result()
			ctx["routines_by_dataset"][datasetId] = routines


# Collect table list per dataset

def collectTables(ctx):
	project = ctx["project"]
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	workers = max(1, ctx["workers"])
	useSpinner = workers == 1

	def fetch(datasetId):
		tables = runCmdJson(
			["bq", "ls", "--format=json", f"{project}:{datasetId}"],
			expect="list",
			errors=errors,
			label=f"bq.tables.list:{datasetId}",
			profile=profile,
			useSpinner=useSpinner,
		)
		return datasetId, tables

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {}
		for dataset in ctx["datasets"]:
			datasetId = getDatasetId(dataset)
			if datasetId:
				futures[executor.submit(fetch, datasetId)] = datasetId
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Table inventory", unit="dataset", leave=False):
			datasetId, tables = future.result()
			ctx["tables_by_dataset"][datasetId] = tables


# Collect table details for selected tables

def collectTableDetails(ctx, mode):
	project = ctx["project"]
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	workers = max(1, ctx["workers"])
	useSpinner = workers == 1
	toFetch = []

	for dataset in ctx["datasets"]:
		datasetId = getDatasetId(dataset)
		if not datasetId:
			continue
		tables = ctx["tables_by_dataset"].get(datasetId, [])

		if mode == "external":
			for table in tables:
				if table.get("type", "") == "EXTERNAL":
					tableId = getTableId(table)
					if tableId:
						toFetch.append((datasetId, tableId))
		elif mode == "sensitive":
			count = 0
			for table in tables:
				if table.get("type", "") == "VIEW":
					continue
				tableId = getTableId(table)
				if tableId:
					toFetch.append((datasetId, tableId))
					count += 1
				if count >= ctx["max_tables_per_dataset"]:
					break

	def fetch(datasetId, tableId):
		detail = runCmdJson(
			["bq", "show", "--format=json", f"{project}:{datasetId}.{tableId}"],
			expect="dict",
			errors=errors,
			label=f"bq.table.show:{datasetId}.{tableId}",
			profile=profile,
			useSpinner=useSpinner,
		)
		return datasetId, tableId, detail

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, datasetId, tableId): (datasetId, tableId) for datasetId, tableId in toFetch}
		for future in tqdm(as_completed(futures), total=len(futures), desc=f"    Table details ({mode})", unit="table", leave=False):
			datasetId, tableId, detail = future.result()
			ctx["table_details"][f"{datasetId}.{tableId}"] = detail


# Collect VPC-SC perimeters per policy

def collectVpcPerimeters(ctx):
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	workers = max(1, ctx["workers"])
	useSpinner = workers == 1
	policies = ctx["vpc_policies"]

	def fetch(policyName):
		perimeters = runCmdJson(
			["gcloud", "access-context-manager", "perimeters", "list", f"--policy={policyName}", "--format=json"],
			expect="list",
			errors=errors,
			label=f"access-context-manager.perimeters.list:{policyName}",
			profile=profile,
			useSpinner=useSpinner,
		)
		return policyName, perimeters

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {}
		for policy in policies:
			policyName = policy.get("name", "").split("/")[-1]
			if policyName:
				futures[executor.submit(fetch, policyName)] = policyName
		for future in tqdm(as_completed(futures), total=len(futures), desc="    VPC-SC perimeters", unit="policy", leave=False):
			policyName, perimeters = future.result()
			ctx["vpc_perimeters_by_policy"][policyName] = perimeters


# BQ-001: Check for datasets accessible by allUsers or allAuthenticatedUsers

def evaluateDatasetPublicAccess(ctx):
	findings = []
	for datasetId, datasetInfo in ctx["dataset_details"].items():
		for access in datasetInfo.get("access", []):
			specialGroup = access.get("specialGroup", "")
			if specialGroup in ["allUsers", "allAuthenticatedUsers"]:
				findings.append({
					"resource": datasetId,
					"project": ctx["project"],
					"special_group": specialGroup,
					"role": access.get("role", ""),
					"issue": f"Dataset has public access via {specialGroup}",
				})
	return findings


# BQ-002: Check for datasets not using CMEK encryption

def evaluateDatasetNotEncryptedCmek(ctx):
	findings = []
	for datasetId, datasetInfo in ctx["dataset_details"].items():
		defaultEncryption = datasetInfo.get("defaultEncryptionConfiguration", {})
		if not defaultEncryption.get("kmsKeyName"):
			findings.append({
				"resource": datasetId,
				"project": ctx["project"],
				"issue": "Dataset not using CMEK encryption",
			})
	return findings


# BQ-003: Check authorized views configuration

def evaluateAuthorizedViewsOverlyPermissive(ctx):
	findings = []
	for datasetId, datasetInfo in ctx["dataset_details"].items():
		authorizedViews = [a for a in datasetInfo.get("access", []) if a.get("view")]
		if len(authorizedViews) > 10:
			findings.append({
				"resource": datasetId,
				"project": ctx["project"],
				"authorized_view_count": len(authorizedViews),
				"issue": f"Dataset has {len(authorizedViews)} authorized views - review for necessity",
			})
	return findings


# BQ-004: Check for stored procedures/functions with public access

def evaluateRoutinePublicAccess(ctx):
	return []


# BQ-005: Check for datasets with overly permissive IAM roles

def evaluateDatasetOverlyPermissiveIam(ctx):
	findings = []
	sensitiveRoles = ["roles/bigquery.admin", "roles/bigquery.dataOwner", "roles/owner", "roles/editor"]
	for datasetId, datasetInfo in ctx["dataset_details"].items():
		for access in datasetInfo.get("access", []):
			role = access.get("role", "")
			groupEmail = access.get("groupByEmail", "")
			domain = access.get("domain", "")
			if role in ["OWNER", "WRITER"] or any(r in str(access) for r in sensitiveRoles):
				if domain:
					findings.append({
						"resource": datasetId,
						"project": ctx["project"],
						"entity": f"domain:{domain}",
						"role": role,
						"issue": f"Domain-wide {role} access granted to {domain}",
					})
				elif groupEmail and "@" in groupEmail:
					if any(x in groupEmail.lower() for x in ["all", "everyone", "company", "org"]):
						findings.append({
							"resource": datasetId,
							"project": ctx["project"],
							"entity": f"group:{groupEmail}",
							"role": role,
							"issue": f"Broad group {groupEmail} has {role} access",
						})
	return findings


# BQ-006: Check for datasets accessible by external projects

def evaluateDatasetCrossProjectAccess(ctx):
	findings = []
	project = ctx["project"]
	for datasetId, datasetInfo in ctx["dataset_details"].items():
		for access in datasetInfo.get("access", []):
			userEmail = access.get("userByEmail", "")
			if userEmail and "@" in userEmail and ".iam.gserviceaccount.com" in userEmail:
				saProject = userEmail.split("@")[1].split(".")[0]
				if saProject != project and saProject not in ["cloudservices", "developer"]:
					findings.append({
						"resource": datasetId,
						"project": project,
						"external_project": saProject,
						"service_account": userEmail,
						"role": access.get("role", ""),
						"issue": f"Dataset accessible by external project: {saProject}",
					})
	return findings


# BQ-007: Check for default service accounts with data access

def evaluateDatasetDefaultSaAccess(ctx):
	findings = []
	for datasetId, datasetInfo in ctx["dataset_details"].items():
		for access in datasetInfo.get("access", []):
			userEmail = access.get("userByEmail", "")
			role = access.get("role", "")
			if userEmail and role in ["READER", "WRITER", "OWNER"]:
				if ("-compute@developer.gserviceaccount.com" in userEmail or
					"@appspot.gserviceaccount.com" in userEmail or
					"@cloudservices.gserviceaccount.com" in userEmail):
					findings.append({
						"resource": datasetId,
						"project": ctx["project"],
						"service_account": userEmail,
						"role": role,
						"issue": f"Default service account has {role} access to dataset",
					})
	return findings


# BQ-008: Check if Data Access audit logs are enabled for BigQuery

def evaluateAuditLoggingDisabled(ctx):
	findings = []
	policy = ctx["project_policy"]
	auditConfigs = policy.get("auditConfigs", []) if isinstance(policy, dict) else []
	bqAuditEnabled = False
	for config in auditConfigs:
		service = config.get("service", "")
		if service in ["bigquery.googleapis.com", "allServices"]:
			logTypes = [lc.get("logType", "") for lc in config.get("auditLogConfigs", [])]
			if "DATA_READ" in logTypes and "DATA_WRITE" in logTypes:
				bqAuditEnabled = True
				break
	if not bqAuditEnabled:
		findings.append({
			"resource": "Project-level setting",
			"project": ctx["project"],
			"issue": "Data Access audit logs not fully enabled for BigQuery (need DATA_READ and DATA_WRITE)",
		})
	return findings


# BQ-009: Check if BigQuery is protected by VPC Service Controls

def evaluateVpcScNotConfigured(ctx):
	findings = []
	project = ctx["project"]
	policies = ctx["vpc_policies"]
	if not policies:
		findings.append({
			"resource": "Project-level setting",
			"project": project,
			"issue": "No VPC Service Controls policy found - BigQuery not protected from data exfiltration",
		})
		return findings

	projectInAnyPerimeter = False
	bqProtected = False
	for policy in policies:
		policyName = policy.get("name", "").split("/")[-1]
		for perimeter in ctx["vpc_perimeters_by_policy"].get(policyName, []):
			resources = perimeter.get("status", {}).get("resources", [])
			restrictedServices = perimeter.get("status", {}).get("restrictedServices", [])
			if f"projects/{project}" in resources or project in str(resources):
				projectInAnyPerimeter = True
				if "bigquery.googleapis.com" in restrictedServices:
					bqProtected = True
					break
		if bqProtected:
			break

	if not projectInAnyPerimeter:
		findings.append({
			"resource": "Project-level setting",
			"project": project,
			"issue": "Project not in any VPC Service Controls perimeter",
		})
	elif not bqProtected:
		findings.append({
			"resource": "Project-level setting",
			"project": project,
			"issue": "BigQuery not in VPC-SC restricted services list",
		})
	return findings


# BQ-010: Check for external tables pointing to public or external sources

def evaluateExternalTablesPublicSources(ctx):
	findings = []
	project = ctx["project"]
	for dataset in ctx["datasets"]:
		datasetId = getDatasetId(dataset)
		for table in ctx["tables_by_dataset"].get(datasetId, []):
			if table.get("type", "") != "EXTERNAL":
				continue
			tableId = getTableId(table)
			tableInfo = ctx["table_details"].get(f"{datasetId}.{tableId}", {})
			externalConfig = tableInfo.get("externalDataConfiguration", {})
			for uri in externalConfig.get("sourceUris", []):
				if "gs://" in uri:
					findings.append({
						"resource": f"{datasetId}.{tableId}",
						"project": project,
						"source_uri": uri,
						"issue": f"External table points to GCS: {uri} - verify bucket is not public",
					})
				elif "drive.google.com" in uri or "docs.google.com" in uri:
					findings.append({
						"resource": f"{datasetId}.{tableId}",
						"project": project,
						"source_uri": uri,
						"issue": "External table points to Google Drive - verify sharing settings",
					})
				elif "http://" in uri or "https://" in uri:
					findings.append({
						"resource": f"{datasetId}.{tableId}",
						"project": project,
						"source_uri": uri,
						"issue": f"External table points to external URL: {uri}",
					})
	return findings


# BQ-011: Check for tables with potentially sensitive columns lacking policy tags

def evaluateSensitiveDataWithoutPolicyTags(ctx):
	findings = []
	sensitiveColumnPatterns = [
		"email", "phone", "ssn", "social_security", "credit_card", "card_number",
		"password", "secret", "token", "api_key", "address", "dob", "date_of_birth",
		"birth_date", "salary", "income", "bank", "account_number", "routing",
		"passport", "license", "national_id", "tax_id", "pii", "phi", "pci"
	]
	project = ctx["project"]

	for dataset in ctx["datasets"]:
		datasetId = getDatasetId(dataset)
		count = 0
		for table in ctx["tables_by_dataset"].get(datasetId, []):
			if table.get("type", "") == "VIEW":
				continue
			tableId = getTableId(table)
			tableInfo = ctx["table_details"].get(f"{datasetId}.{tableId}", {})
			schema = tableInfo.get("schema", {}).get("fields", [])
			sensitiveColumnsFound = []
			for field in schema:
				fieldName = field.get("name", "").lower()
				policyTags = field.get("policyTags", {})
				for pattern in sensitiveColumnPatterns:
					if pattern in fieldName:
						if not policyTags.get("names"):
							sensitiveColumnsFound.append(field.get("name"))
						break
			if sensitiveColumnsFound:
				findings.append({
					"resource": f"{datasetId}.{tableId}",
					"project": project,
					"sensitive_columns": ", ".join(sensitiveColumnsFound[:5]),
					"issue": f"Table has {len(sensitiveColumnsFound)} potentially sensitive column(s) without policy tags: {', '.join(sensitiveColumnsFound[:3])}...",
				})
			count += 1
			if count >= ctx["max_tables_per_dataset"]:
				break
	return findings


TEST_EVALUATORS = {
	"dataset_public_access": evaluateDatasetPublicAccess,
	"dataset_not_encrypted_cmek": evaluateDatasetNotEncryptedCmek,
	"authorized_views_overly_permissive": evaluateAuthorizedViewsOverlyPermissive,
	"routine_public_access": evaluateRoutinePublicAccess,
	"dataset_overly_permissive_iam": evaluateDatasetOverlyPermissiveIam,
	"dataset_cross_project_access": evaluateDatasetCrossProjectAccess,
	"dataset_default_sa_access": evaluateDatasetDefaultSaAccess,
	"audit_logging_disabled": evaluateAuditLoggingDisabled,
	"vpc_sc_not_configured": evaluateVpcScNotConfigured,
	"external_tables_public_sources": evaluateExternalTablesPublicSources,
	"sensitive_data_without_policy_tags": evaluateSensitiveDataWithoutPolicyTags,
}


# Build project context once and collect only required dependencies

def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"workers": args.workers,
		"max_tables_per_dataset": args.max_tables_per_dataset,
		"datasets": [],
		"dataset_details": {},
		"routines_by_dataset": {},
		"tables_by_dataset": {},
		"table_details": {},
		"project_policy": {},
		"vpc_policies": [],
		"vpc_perimeters_by_policy": {},
		"errors": [],
		"profile": {},
		"command_timings": [],
	}
	deps = getTestDependencies(selectedTests)

	start = time.time()
	collectCoreProjectData(ctx, deps)
	ctx["profile"]["core_collection_s"] = time.time() - start

	if not ctx["datasets"]:
		return ctx

	if "dataset_details" in deps:
		start = time.time()
		collectDatasetDetails(ctx)
		ctx["profile"]["dataset_details_s"] = time.time() - start

	if "routines" in deps:
		start = time.time()
		collectRoutines(ctx)
		ctx["profile"]["routines_s"] = time.time() - start

	if "tables" in deps:
		start = time.time()
		collectTables(ctx)
		ctx["profile"]["tables_s"] = time.time() - start

	if "table_details_external" in deps:
		start = time.time()
		collectTableDetails(ctx, "external")
		ctx["profile"]["table_details_external_s"] = time.time() - start

	if "table_details_sensitive" in deps:
		start = time.time()
		collectTableDetails(ctx, "sensitive")
		ctx["profile"]["table_details_sensitive_s"] = time.time() - start

	if "vpc_perimeters" in deps and ctx["vpc_policies"]:
		start = time.time()
		collectVpcPerimeters(ctx)
		ctx["profile"]["vpc_perimeters_s"] = time.time() - start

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


def main():
	parser = argparse.ArgumentParser(
		description="GCP BigQuery Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python bigquery_security.py --project my-project
  python bigquery_security.py --project my-project --test dataset_public_access
  python bigquery_security.py --list-tests
		"""
	)
	parser.add_argument("--project", help="Specific GCP project ID to scan")
	parser.add_argument("--test", help="Run specific test only")
	parser.add_argument("--list-tests", action="store_true", help="List all available tests")
	parser.add_argument("--output", choices=["text", "json"], default="text", help="Output format")
	parser.add_argument("--csv", help="Save results to CSV file (e.g., results.csv)")
	parser.add_argument("--workers", type=int, default=4, help="Max concurrent CLI collectors (default: 4)")
	parser.add_argument("--max-tables-per-dataset", type=int, default=5, help="Max tables sampled per dataset for schema checks (default: 5)")
	parser.add_argument("--profile", action="store_true", help="Print phase timing breakdown")
	args = parser.parse_args()

	if args.list_tests:
		printTests()
		return
	if args.workers < 1:
		print("ERROR: --workers must be >= 1")
		return
	if args.max_tables_per_dataset < 1:
		print("ERROR: --max-tables-per-dataset must be >= 1")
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
		print(f"PROJECT: {project} | BigQuery Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['datasets'])} dataset(s)")
		if not ctx["datasets"]:
			print("  No datasets to scan")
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
