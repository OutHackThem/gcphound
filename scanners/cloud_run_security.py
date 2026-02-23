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
	"service_public_access": {
		"id": "RUN-001",
		"name": "Service Public Access",
		"description": "Check for services allowing unauthenticated access",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Unauthenticated access allows anyone on the internet to invoke the service, potentially exposing sensitive functionality or data"
	},
	"service_ingress_all": {
		"id": "RUN-002",
		"name": "Ingress All Traffic",
		"description": "Check for services allowing all ingress traffic",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Allowing all ingress exposes the service to public internet traffic instead of restricting to internal or load balancer only"
	},
	"service_vpc_connector_missing": {
		"id": "RUN-003",
		"name": "VPC Connector Missing",
		"description": "Check for services without VPC connector for egress",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC connector, service cannot access private resources and egress uses public internet with no network controls"
	},
	"service_default_sa": {
		"id": "RUN-004",
		"name": "Default Service Account",
		"description": "Check for services using default compute service account",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Default service accounts have overly broad permissions, violating least privilege and enabling potential privilege escalation"
	},
	"service_cmek_disabled": {
		"id": "RUN-005",
		"name": "CMEK Encryption",
		"description": "Check for services without CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without CMEK, encryption keys are managed by Google, limiting control over key lifecycle and revocation capability"
	},
	"service_binary_auth_disabled": {
		"id": "RUN-006",
		"name": "Binary Authorization",
		"description": "Check for services without Binary Authorization",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without Binary Authorization, unverified or malicious container images could be deployed to production"
	},
	"service_secrets_in_env": {
		"id": "RUN-007",
		"name": "Secrets in Environment",
		"description": "Check for potential secrets in environment variables",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Plaintext secrets in environment variables can be exposed in logs, error messages, or through container inspection"
	},
	"service_audit_logs_disabled": {
		"id": "RUN-008",
		"name": "Audit Logging Disabled",
		"description": "Check if Data Access audit logs are enabled for Cloud Run",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without audit logs, service invocations and configuration changes cannot be tracked for security investigation"
	},
	"service_vpc_sc_missing": {
		"id": "RUN-009",
		"name": "VPC-SC Protection Missing",
		"description": "Check if Cloud Run is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Services not in VPC-SC perimeter can be exploited to exfiltrate data to external projects or unauthorized destinations"
	},
	"service_egress_unrestricted": {
		"id": "RUN-010",
		"name": "Egress Settings Unrestricted",
		"description": "Check for services with VPC connector but unrestricted egress",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Services with ALL_TRAFFIC egress setting can exfiltrate data to any external endpoint even with VPC connector"
	},
	"service_admin_permissions": {
		"id": "RUN-011",
		"name": "Admin Permissions Granted",
		"description": "Check for services with admin IAM permissions granted",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Users or SAs with run.admin can deploy malicious containers or modify service configuration for privilege escalation"
	},
	"service_image_vulnerabilities": {
		"id": "RUN-012",
		"name": "Container Image Vulnerabilities",
		"description": "Check for services using container images with known CVEs",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Container images with known vulnerabilities can be exploited for RCE, container escape, or data theft"
	},
	"service_secret_manager_not_used": {
		"id": "RUN-013",
		"name": "Secret Manager Not Used",
		"description": "Check for services with sensitive env vars not using Secret Manager",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Secrets in env vars instead of Secret Manager are visible in Cloud Console, logs, and revision metadata"
	},
	"service_cloudsql_insecure": {
		"id": "RUN-014",
		"name": "Cloud SQL Connection Insecure",
		"description": "Check for Cloud SQL connections without IAM authentication",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Cloud SQL connections using password auth instead of IAM auth risk credential exposure in env vars or code"
	},
	"service_cross_project_invoker": {
		"id": "RUN-015",
		"name": "Cross-Project Invoker Access",
		"description": "Check if service accounts from other projects can invoke this service",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Cross-project invoker access enables lateral movement if external project is compromised"
	}
}

TEST_DEPENDENCIES = {
	"service_public_access": {"services", "service_iam"},
	"service_ingress_all": {"services"},
	"service_vpc_connector_missing": {"services"},
	"service_default_sa": {"services"},
	"service_cmek_disabled": {"services"},
	"service_binary_auth_disabled": {"services"},
	"service_secrets_in_env": {"services"},
	"service_audit_logs_disabled": {"project_policy"},
	"service_vpc_sc_missing": {"vpc_perimeters"},
	"service_egress_unrestricted": {"services"},
	"service_admin_permissions": {"services", "service_iam"},
	"service_image_vulnerabilities": {"services", "image_vulns"},
	"service_secret_manager_not_used": {"services"},
	"service_cloudsql_insecure": {"services"},
	"service_cross_project_invoker": {"services", "service_iam"},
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
	print("GCP CLOUD RUN SECURITY SCANNER")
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


def getServiceName(service):
	return service.get("metadata", {}).get("name", "")


def getServiceRegion(service):
	return service.get("metadata", {}).get("labels", {}).get("cloud.googleapis.com/location", "")


def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


def collectServices(ctx):
	ctx["services"] = runCmdJsonWithSpinner(
		["gcloud", "run", "services", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="run.services.list",
	)


def collectServiceIam(ctx):
	project = ctx["project"]
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]

	def fetch(service):
		name = getServiceName(service)
		region = getServiceRegion(service)
		if not name or not region:
			return name, {}
		policy = runCmdJson(
			[
				"gcloud", "run", "services", "get-iam-policy", name,
				f"--region={region}",
				f"--project={project}",
				"--format=json",
			],
			expect="dict",
			errors=errors,
			label=f"run.services.get-iam-policy:{name}",
		)
		return name, policy

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, service): service for service in ctx["services"]}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting service IAM", unit="service", leave=False):
			name, policy = future.result()
			if name:
				ctx["service_iam"][name] = policy


def collectProjectPolicy(ctx):
	ctx["project_policy"] = runCmdJsonWithSpinner(
		["gcloud", "projects", "get-iam-policy", ctx["project"], "--format=json"],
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


def collectImageVulns(ctx):
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]
	images = set()
	for service in ctx["services"]:
		containers = service.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
		for container in containers:
			image = container.get("image", "")
			if image and ("docker.pkg.dev" in image or "gcr.io" in image):
				images.add(image)

	def fetch(image):
		vuln = runCmdJson(
			[
				"gcloud", "artifacts", "docker", "images", "describe", image,
				"--show-package-vulnerability",
				"--format=json",
			],
			expect="dict",
			errors=errors,
			label=f"artifacts.docker.images.describe:{image}",
		)
		return image, vuln

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, image): image for image in images}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting image vulnerabilities", unit="image", leave=False):
			image, vuln = future.result()
			ctx["image_vulns"][image] = vuln


# RUN-001

def evaluateServicePublicAccess(ctx):
	findings = []
	for service in ctx["services"]:
		name = getServiceName(service)
		region = getServiceRegion(service)
		policy = ctx["service_iam"].get(name, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member == "allUsers":
					findings.append({
						"resource": name,
						"region": region,
						"project": ctx["project"],
						"role": role,
						"issue": "Service allows unauthenticated access (allUsers)",
					})
	return findings


# RUN-002

def evaluateServiceIngressAll(ctx):
	findings = []
	for service in ctx["services"]:
		name = getServiceName(service)
		ingress = service.get("metadata", {}).get("annotations", {}).get("run.googleapis.com/ingress", "all")
		if ingress == "all":
			findings.append({
				"resource": name,
				"project": ctx["project"],
				"ingress": ingress,
				"issue": "Service allows all ingress traffic (not internal-only)",
			})
	return findings


# RUN-003

def evaluateServiceVpcConnectorMissing(ctx):
	findings = []
	for service in ctx["services"]:
		name = getServiceName(service)
		annotations = service.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
		if not annotations.get("run.googleapis.com/vpc-access-connector", ""):
			findings.append({
				"resource": name,
				"project": ctx["project"],
				"issue": "Service has no VPC connector configured",
			})
	return findings


# RUN-004

def evaluateServiceDefaultSa(ctx):
	findings = []
	for service in ctx["services"]:
		name = getServiceName(service)
		spec = service.get("spec", {}).get("template", {}).get("spec", {})
		serviceAccount = spec.get("serviceAccountName", "")
		if "-compute@developer.gserviceaccount.com" in serviceAccount or not serviceAccount:
			findings.append({
				"resource": name,
				"project": ctx["project"],
				"service_account": serviceAccount or "default",
				"issue": "Service uses default compute service account",
			})
	return findings


# RUN-005

def evaluateServiceCmekDisabled(ctx):
	findings = []
	for service in ctx["services"]:
		name = getServiceName(service)
		annotations = service.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
		if not annotations.get("run.googleapis.com/encryption-key", ""):
			findings.append({
				"resource": name,
				"project": ctx["project"],
				"issue": "Service does not use CMEK encryption",
			})
	return findings


# RUN-006

def evaluateServiceBinaryAuthDisabled(ctx):
	findings = []
	for service in ctx["services"]:
		name = getServiceName(service)
		annotations = service.get("metadata", {}).get("annotations", {})
		if annotations.get("run.googleapis.com/binary-authorization", "") != "default":
			findings.append({
				"resource": name,
				"project": ctx["project"],
				"issue": "Service does not have Binary Authorization enabled",
			})
	return findings


# RUN-007

def evaluateServiceSecretsInEnv(ctx):
	findings = []
	sensitiveKeywords = ["password", "secret", "key", "token", "api_key", "apikey", "credential", "auth"]
	for service in ctx["services"]:
		name = getServiceName(service)
		containers = service.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
		for container in containers:
			for env in container.get("env", []):
				envName = env.get("name", "").lower()
				if env.get("value") and not env.get("valueFrom"):
					for keyword in sensitiveKeywords:
						if keyword in envName:
							findings.append({
								"resource": name,
								"project": ctx["project"],
								"env_var": env.get("name"),
								"issue": f"Potentially sensitive env var '{env.get('name')}' contains plaintext value",
							})
							break
	return findings


# RUN-008

def evaluateServiceAuditLogsDisabled(ctx):
	findings = []
	policy = ctx["project_policy"]
	runLogging = False
	for config in policy.get("auditConfigs", []):
		service = config.get("service", "")
		if service in ["allServices", "run.googleapis.com"]:
			for logConfig in config.get("auditLogConfigs", []):
				if logConfig.get("logType") in ["DATA_READ", "DATA_WRITE"]:
					runLogging = True
					break
	if not runLogging:
		findings.append({
			"resource": ctx["project"],
			"project": ctx["project"],
			"issue": "Data access audit logging not enabled for Cloud Run",
		})
	return findings


# RUN-009

def evaluateServiceVpcScMissing(ctx):
	projectProtected = False
	project = ctx["project"]
	for perimeter in ctx["vpc_perimeters"]:
		resources = perimeter.get("status", {}).get("resources", [])
		restrictedServices = perimeter.get("status", {}).get("restrictedServices", [])
		for resource in resources:
			if project in resource and "run.googleapis.com" in restrictedServices:
				projectProtected = True
				break
		if projectProtected:
			break
	if not projectProtected:
		return [{
			"resource": project,
			"project": project,
			"issue": "Project is not protected by VPC Service Controls for Cloud Run",
		}]
	return []


# RUN-010

def evaluateServiceEgressUnrestricted(ctx):
	findings = []
	for service in ctx["services"]:
		name = getServiceName(service)
		annotations = service.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
		vpcConnector = annotations.get("run.googleapis.com/vpc-access-connector", "")
		egressSettings = annotations.get("run.googleapis.com/vpc-access-egress", "")
		if vpcConnector:
			if egressSettings != "private-ranges-only":
				findings.append({
					"resource": name,
					"project": ctx["project"],
					"egress_settings": egressSettings or "all-traffic",
					"issue": "Service with VPC connector allows egress to public internet",
				})
		else:
			findings.append({
				"resource": name,
				"project": ctx["project"],
				"issue": "Service without VPC connector has unrestricted public egress",
			})
	return findings


# RUN-011

def evaluateServiceAdminPermissions(ctx):
	findings = []
	adminRoles = ["roles/owner", "roles/editor", "roles/run.admin"]
	for service in ctx["services"]:
		name = getServiceName(service)
		region = getServiceRegion(service)
		policy = ctx["service_iam"].get(name, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role in adminRoles:
				for member in binding.get("members", []):
					if not member.startswith("serviceAccount:"):
						findings.append({
							"resource": name,
							"region": region,
							"project": ctx["project"],
							"role": role,
							"member": member,
							"issue": f"Admin role {role} granted to {member}",
						})
	return findings


# RUN-012

def evaluateServiceImageVulnerabilities(ctx):
	findings = []
	for service in ctx["services"]:
		name = getServiceName(service)
		containers = service.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
		for container in containers:
			image = container.get("image", "")
			if not image:
				continue
			vulnInfo = ctx["image_vulns"].get(image, {})
			discovered = vulnInfo.get("discovery_payload", {}).get("discovered", {}).get("discovered", [])
			if isinstance(discovered, dict):
				discovered = [discovered]
			if discovered:
				critCount = len([v for v in discovered if v.get("severity") == "CRITICAL"])
				highCount = len([v for v in discovered if v.get("severity") == "HIGH"])
				if critCount > 0 or highCount > 0:
					findings.append({
						"resource": name,
						"project": ctx["project"],
						"image": image,
						"critical_vulns": critCount,
						"high_vulns": highCount,
						"issue": f"Container image has {critCount} CRITICAL, {highCount} HIGH vulnerabilities",
					})
	return findings


# RUN-013

def evaluateServiceSecretManagerNotUsed(ctx):
	findings = []
	sensitiveKeywords = ["password", "secret", "key", "token", "api_key", "apikey", "credential", "auth", "private", "access_key"]
	for service in ctx["services"]:
		name = getServiceName(service)
		containers = service.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
		for container in containers:
			for env in container.get("env", []):
				envName = env.get("name", "").lower()
				valueFrom = env.get("valueFrom", {})
				secretRef = valueFrom.get("secretKeyRef", {})
				if env.get("value") and not secretRef:
					for keyword in sensitiveKeywords:
						if keyword in envName:
							findings.append({
								"resource": name,
								"project": ctx["project"],
								"env_var": env.get("name"),
								"issue": f"Sensitive env var '{env.get('name')}' should use Secret Manager",
							})
							break
	return findings


# RUN-014

def evaluateServiceCloudsqlInsecure(ctx):
	findings = []
	for service in ctx["services"]:
		name = getServiceName(service)
		annotations = service.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})
		cloudsqlInstances = annotations.get("run.googleapis.com/cloudsql-instances", "")
		if cloudsqlInstances:
			containers = service.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
			for container in containers:
				for env in container.get("env", []):
					envName = env.get("name", "").lower()
					if any(x in envName for x in ["db_password", "database_password", "mysql_password", "postgres_password", "sql_password"]):
						if env.get("value"):
							findings.append({
								"resource": name,
								"project": ctx["project"],
								"cloudsql_instance": cloudsqlInstances,
								"issue": "Cloud SQL connection uses password auth instead of IAM authentication",
							})
							break
	return findings


# RUN-015

def evaluateServiceCrossProjectInvoker(ctx):
	findings = []
	project = ctx["project"]
	for service in ctx["services"]:
		name = getServiceName(service)
		region = getServiceRegion(service)
		policy = ctx["service_iam"].get(name, {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if "invoker" in role.lower():
				for member in binding.get("members", []):
					if member.startswith("serviceAccount:") and ".iam.gserviceaccount.com" in member:
						saEmail = member.replace("serviceAccount:", "")
						saProject = saEmail.split("@")[1].split(".")[0]
						if saProject != project and saProject not in ["cloudservices", "developer"]:
							findings.append({
								"resource": name,
								"region": region,
								"project": project,
								"external_project": saProject,
								"service_account": saEmail,
								"issue": f"Cross-project invoker access from project: {saProject}",
							})
	return findings


TEST_EVALUATORS = {
	"service_public_access": evaluateServicePublicAccess,
	"service_ingress_all": evaluateServiceIngressAll,
	"service_vpc_connector_missing": evaluateServiceVpcConnectorMissing,
	"service_default_sa": evaluateServiceDefaultSa,
	"service_cmek_disabled": evaluateServiceCmekDisabled,
	"service_binary_auth_disabled": evaluateServiceBinaryAuthDisabled,
	"service_secrets_in_env": evaluateServiceSecretsInEnv,
	"service_audit_logs_disabled": evaluateServiceAuditLogsDisabled,
	"service_vpc_sc_missing": evaluateServiceVpcScMissing,
	"service_egress_unrestricted": evaluateServiceEgressUnrestricted,
	"service_admin_permissions": evaluateServiceAdminPermissions,
	"service_image_vulnerabilities": evaluateServiceImageVulnerabilities,
	"service_secret_manager_not_used": evaluateServiceSecretManagerNotUsed,
	"service_cloudsql_insecure": evaluateServiceCloudsqlInsecure,
	"service_cross_project_invoker": evaluateServiceCrossProjectInvoker,
}


def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"workers": args.workers,
		"services": [],
		"service_iam": {},
		"project_policy": {},
		"vpc_perimeters": [],
		"image_vulns": {},
		"errors": [],
		"profile": {},
	}
	deps = getTestDependencies(selectedTests)
	steps = []

	if "services" in deps or "service_iam" in deps or "image_vulns" in deps:
		steps.append("services")
	if "project_policy" in deps:
		steps.append("project_policy")
	if "vpc_perimeters" in deps:
		steps.append("vpc_perimeters")

	for step in tqdm(steps, desc="    Core collection", unit="step", leave=False):
		if step == "services":
			start = time.time()
			collectServices(ctx)
			ctx["profile"]["services_collection_s"] = time.time() - start
			if "service_iam" in deps and ctx["services"]:
				start = time.time()
				collectServiceIam(ctx)
				ctx["profile"]["service_iam_collection_s"] = time.time() - start
			if "image_vulns" in deps and ctx["services"]:
				start = time.time()
				collectImageVulns(ctx)
				ctx["profile"]["image_vuln_collection_s"] = time.time() - start
		elif step == "project_policy":
			start = time.time()
			collectProjectPolicy(ctx)
			ctx["profile"]["project_policy_collection_s"] = time.time() - start
		elif step == "vpc_perimeters":
			start = time.time()
			collectVpcPerimeters(ctx)
			ctx["profile"]["vpc_perimeter_collection_s"] = time.time() - start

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
	return 0


# Main entry point

def main():
	parser = argparse.ArgumentParser(
		description="GCP Cloud Run Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python cloud_run_security.py --project my-project
  python cloud_run_security.py --project my-project --test service_public_access
  python cloud_run_security.py --csv results.csv
  python cloud_run_security.py --list-tests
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
		print(f"PROJECT: {project} | Cloud Run Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['services'])} Cloud Run service(s)")
		if not ctx["services"]:
			print("  No services to scan")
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

	if args.csv:
		saveFindingsToCsv(allResults, args.csv)
	if args.output == "json":
		print("\n" + json.dumps(allResults, indent=2))


if __name__ == "__main__":
	main()
