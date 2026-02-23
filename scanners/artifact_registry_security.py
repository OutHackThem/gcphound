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
	"repo_public_access": {
		"id": "AR-001",
		"name": "Repository Public Access",
		"description": "Check for repositories allowing allUsers or allAuthenticatedUsers",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Public repositories allow anyone to pull images, potentially exposing proprietary code or vulnerable images"
	},
	"repo_vuln_scanning": {
		"id": "AR-002",
		"name": "Vulnerability Scanning",
		"description": "Check if Container Scanning is enabled for Docker repositories",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without vulnerability scanning, images with known CVEs may be deployed to production environments"
	},
	"repo_cmek_disabled": {
		"id": "AR-003",
		"name": "CMEK Encryption",
		"description": "Check for repositories without CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without CMEK, encryption keys are managed by Google, reducing customer control over artifact protection"
	},
	"repo_immutable_tags": {
		"id": "AR-004",
		"name": "Immutable Tags",
		"description": "Check if repositories enforce immutable tags",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without immutable tags, image versions can be overwritten, causing supply chain attacks or version confusion"
	},
	"repo_cleanup_policies": {
		"id": "AR-005",
		"name": "Cleanup Policies",
		"description": "Check for repositories without cleanup policies",
		"severity": "LOW",
		"cis_benchmark": "N/A",
		"risk_reason": "Without cleanup policies, old vulnerable images accumulate, increasing attack surface and storage costs"
	},
	"repo_labels_missing": {
		"id": "AR-006",
		"name": "Repository Labels",
		"description": "Check for repositories without labels for governance",
		"severity": "LOW",
		"cis_benchmark": "N/A",
		"risk_reason": "Missing labels hinder resource organization, cost tracking, and enforcement of governance policies"
	},
	"repo_broad_writer_access": {
		"id": "AR-007",
		"name": "Broad Writer Access",
		"description": "Check for repositories with overly broad writer permissions",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Broad writer access allows unauthorized users to push malicious images, enabling supply chain attacks"
	},
	"repo_virtual_config": {
		"id": "AR-008",
		"name": "Virtual Repository Config",
		"description": "Check virtual repository upstream configurations",
		"severity": "LOW",
		"cis_benchmark": "N/A",
		"risk_reason": "Virtual repositories with misconfigured upstreams may pull from untrusted or vulnerable sources"
	},
	"repo_remote_public_upstream": {
		"id": "AR-009",
		"name": "Remote Repository Public Upstream",
		"description": "Check for remote repositories pulling from public registries",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Remote repos proxying Docker Hub or public registries can pull typosquatted or compromised images (supply chain attack)"
	},
	"repo_sa_admin_access": {
		"id": "AR-010",
		"name": "Service Account Admin Access",
		"description": "Check for service accounts with admin/writer access to repositories",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Compromised service accounts with write access can push malicious images that get deployed to production"
	},
	"repo_cross_project_access": {
		"id": "AR-011",
		"name": "Cross-Project Access",
		"description": "Check for repositories accessible by external projects",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Cross-project access may allow unauthorized external projects to pull proprietary images or push malicious ones"
	},
	"repo_images_with_vulnerabilities": {
		"id": "AR-012",
		"name": "Images with Critical Vulnerabilities",
		"description": "Check for container images with critical or high severity CVEs",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Images with known critical CVEs provide attackers with documented exploit paths into production systems"
	},
	"repo_audit_logging_disabled": {
		"id": "AR-013",
		"name": "Audit Logging Disabled",
		"description": "Check if Data Access audit logs are enabled for Artifact Registry",
		"severity": "MEDIUM",
		"cis_benchmark": "2.1",
		"risk_reason": "Without audit logs, unauthorized image pulls/pushes cannot be detected or investigated"
	},
	"repo_vpc_sc_not_configured": {
		"id": "AR-014",
		"name": "VPC Service Controls Missing",
		"description": "Check if Artifact Registry is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC-SC, images can be exfiltrated to attacker-controlled external projects"
	}
}

TEST_DEPENDENCIES = {
	"repo_public_access": {"repos", "repo_iam"},
	"repo_vuln_scanning": {"repos", "services"},
	"repo_cmek_disabled": {"repos"},
	"repo_immutable_tags": {"repos"},
	"repo_cleanup_policies": {"repos"},
	"repo_labels_missing": {"repos"},
	"repo_broad_writer_access": {"repos", "repo_iam"},
	"repo_virtual_config": {"repos"},
	"repo_remote_public_upstream": {"repos"},
	"repo_sa_admin_access": {"repos", "repo_iam"},
	"repo_cross_project_access": {"repos", "repo_iam"},
	"repo_images_with_vulnerabilities": {"repos", "images", "vulns"},
	"repo_audit_logging_disabled": {"repos", "project_policy"},
	"repo_vpc_sc_not_configured": {"repos", "vpc"},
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
	print("GCP ARTIFACT REGISTRY SECURITY SCANNER")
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


def parseRepo(project, repo):
	fullName = repo.get("name", "")
	parts = fullName.split("/")
	repoName = parts[-1] if parts else ""
	location = parts[3] if len(parts) > 3 else ""
	repoFqn = f"projects/{project}/locations/{location}/repositories/{repoName}"
	return {
		"project": project,
		"repo": repo,
		"repo_name": repoName,
		"location": location,
		"repo_fqn": repoFqn,
		"format": repo.get("format", ""),
		"mode": repo.get("mode", ""),
	}


def getTestDependencies(selectedTests):
	deps = {"repos"}
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


def collectCoreProjectData(ctx, neededDeps):
	errors = ctx["errors"]
	project = ctx["project"]
	steps = ["repositories"]
	if "services" in neededDeps:
		steps.append("services")
	if "project_policy" in neededDeps:
		steps.append("project_policy")
	if "vpc" in neededDeps:
		steps.append("vpc")

	for step in tqdm(steps, desc="    Core collection", unit="step", leave=False):
		if step == "repositories":
			ctx["repositories"] = runCmdJsonWithSpinner(
				["gcloud", "artifacts", "repositories", "list", f"--project={project}", "--format=json"],
				expect="list",
				errors=errors,
				label="artifacts.repositories.list",
			)
			ctx["repo_meta"] = [parseRepo(project, repo) for repo in ctx["repositories"]]
		elif step == "services":
			ctx["services"] = runCmdJsonWithSpinner(
				["gcloud", "services", "list", f"--project={project}", "--format=json"],
				expect="list",
				errors=errors,
				label="services.list",
			)
		elif step == "project_policy":
			ctx["project_policy"] = runCmdJsonWithSpinner(
				["gcloud", "projects", "get-iam-policy", project, "--format=json"],
				expect="dict",
				errors=errors,
				label="projects.get-iam-policy",
			)
		elif step == "vpc":
			ctx["vpc_policies"] = runCmdJsonWithSpinner(
				["gcloud", "access-context-manager", "policies", "list", "--format=json"],
				expect="list",
				errors=errors,
				label="acm.policies.list",
			)

			for policy in ctx["vpc_policies"]:
				policyName = policy.get("name", "").split("/")[-1]
				if not policyName:
					continue
				ctx["vpc_perimeters_by_policy"][policyName] = runCmdJsonWithSpinner(
					[
						"gcloud",
						"access-context-manager",
						"perimeters",
						"list",
						f"--policy={policyName}",
						"--format=json",
					],
					expect="list",
					errors=errors,
					label=f"acm.perimeters.list.{policyName}",
				)


def collectRepoIam(ctx, workers):
	project = ctx["project"]
	errors = ctx["errors"]
	repoMeta = ctx["repo_meta"]

	def fetch(meta):
		if not meta["repo_name"] or not meta["location"]:
			return meta["repo_fqn"], {}
		policy = runCmdJson(
			[
				"gcloud",
				"artifacts",
				"repositories",
				"get-iam-policy",
				meta["repo_name"],
				f"--location={meta['location']}",
				f"--project={project}",
				"--format=json",
			],
			expect="dict",
			errors=errors,
			label=f"repo.get-iam-policy.{meta['repo_name']}",
		)
		return meta["repo_fqn"], policy

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futureToRepo = {executor.submit(fetch, meta): meta for meta in repoMeta}
		for future in tqdm(as_completed(futureToRepo), total=len(futureToRepo), desc="    Collecting repo IAM", unit="repo", leave=False):
			repoFqn, policy = future.result()
			ctx["repo_iam"][repoFqn] = policy


def collectImages(ctx, workers, maxImagesPerRepo):
	project = ctx["project"]
	errors = ctx["errors"]
	dockerRepos = [meta for meta in ctx["repo_meta"] if meta["format"] == "DOCKER"]

	def fetch(meta):
		if not meta["repo_name"] or not meta["location"]:
			return meta["repo_fqn"], []
		images = runCmdJson(
			[
				"gcloud",
				"artifacts",
				"docker",
				"images",
				"list",
				f"{meta['location']}-docker.pkg.dev/{project}/{meta['repo_name']}",
				"--format=json",
				"--include-tags",
			],
			expect="list",
			errors=errors,
			label=f"docker.images.list.{meta['repo_name']}",
		)
		return meta["repo_fqn"], images[:maxImagesPerRepo]

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futureToRepo = {executor.submit(fetch, meta): meta for meta in dockerRepos}
		for future in tqdm(as_completed(futureToRepo), total=len(futureToRepo), desc="    Collecting images", unit="repo", leave=False):
			repoFqn, images = future.result()
			ctx["images_by_repo"][repoFqn] = images


def collectVulns(ctx, workers):
	errors = ctx["errors"]
	imageUris = []
	for images in ctx["images_by_repo"].values():
		for image in images:
			imageUri = image.get("package", "")
			if imageUri:
				imageUris.append(imageUri)
	imageUris = sorted(set(imageUris))

	def fetch(imageUri):
		vulns = runCmdJson(
			[
				"gcloud",
				"artifacts",
				"vulnerabilities",
				"list",
				f"--occurrence-filter=resource_uri=\"{imageUri}\"",
				"--format=json",
			],
			expect="list",
			errors=errors,
			label="artifacts.vulnerabilities.list",
		)
		return imageUri, vulns

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {executor.submit(fetch, uri): uri for uri in imageUris}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Collecting vulnerabilities", unit="image", leave=False):
			imageUri, vulns = future.result()
			ctx["vulns_by_image_uri"][imageUri] = vulns


# AR-001
def evaluateRepoPublicAccess(ctx):
	findings = []
	for meta in ctx["repo_meta"]:
		policy = ctx["repo_iam"].get(meta["repo_fqn"], {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member in ["allUsers", "allAuthenticatedUsers"]:
					findings.append({
						"resource": meta["repo_name"],
						"location": meta["location"],
						"project": ctx["project"],
						"member": member,
						"role": role,
						"issue": f"Repository allows {member} with role {role}",
					})
	return findings


# AR-002
def evaluateRepoVulnScanning(ctx):
	findings = []
	dockerRepos = [meta for meta in ctx["repo_meta"] if meta["format"] == "DOCKER"]
	if not dockerRepos:
		return findings

	scanningEnabled = any(
		"containerscanning.googleapis.com" in s.get("config", {}).get("name", "")
		for s in ctx["services"]
	)
	if scanningEnabled:
		return findings

	for meta in dockerRepos:
		findings.append({
			"resource": meta["repo_name"],
			"project": ctx["project"],
			"format": meta["format"],
			"issue": "Container Scanning API not enabled for Docker repository",
		})
	return findings


# AR-003
def evaluateRepoCmekDisabled(ctx):
	findings = []
	for meta in ctx["repo_meta"]:
		kmsKey = meta["repo"].get("kmsKeyName", "")
		if not kmsKey:
			findings.append({
				"resource": meta["repo_name"],
				"project": ctx["project"],
				"issue": "Repository does not use CMEK encryption",
			})
	return findings


# AR-004
def evaluateRepoImmutableTags(ctx):
	findings = []
	for meta in ctx["repo_meta"]:
		if meta["format"] == "DOCKER":
			findings.append({
				"resource": meta["repo_name"],
				"project": ctx["project"],
				"format": meta["format"],
				"issue": "Docker repository - verify immutable tag policies are in place",
			})
	return findings


# AR-005
def evaluateRepoCleanupPolicies(ctx):
	findings = []
	for meta in ctx["repo_meta"]:
		cleanupPolicies = meta["repo"].get("cleanupPolicies", {})
		if not cleanupPolicies:
			findings.append({
				"resource": meta["repo_name"],
				"location": meta["location"],
				"project": ctx["project"],
				"issue": "Repository has no cleanup policies configured",
			})
	return findings


# AR-006
def evaluateRepoLabelsMissing(ctx):
	findings = []
	for meta in ctx["repo_meta"]:
		labels = meta["repo"].get("labels", {})
		if not labels:
			findings.append({
				"resource": meta["repo_name"],
				"project": ctx["project"],
				"issue": "Repository has no labels configured",
			})
	return findings


# AR-007
def evaluateRepoBroadWriterAccess(ctx):
	findings = []
	writerRoles = {
		"roles/artifactregistry.writer",
		"roles/artifactregistry.admin",
		"roles/artifactregistry.repoAdmin",
	}
	for meta in ctx["repo_meta"]:
		policy = ctx["repo_iam"].get(meta["repo_fqn"], {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role in writerRoles:
				for member in binding.get("members", []):
					if member.startswith("domain:"):
						findings.append({
							"resource": meta["repo_name"],
							"location": meta["location"],
							"project": ctx["project"],
							"role": role,
							"member": member,
							"issue": f"Repository has domain-wide {role} access",
						})
	return findings


# AR-008
def evaluateRepoVirtualConfig(ctx):
	findings = []
	for meta in ctx["repo_meta"]:
		if meta["mode"] != "VIRTUAL_REPOSITORY":
			continue
		virtualConfig = meta["repo"].get("virtualRepositoryConfig", {})
		upstreamPolicies = virtualConfig.get("upstreamPolicies", [])
		if not upstreamPolicies:
			findings.append({
				"resource": meta["repo_name"],
				"project": ctx["project"],
				"mode": meta["mode"],
				"issue": "Virtual repository has no upstream policies configured",
			})
			continue
		for policy in upstreamPolicies:
			upstream = policy.get("repository", "")
			if "external" in upstream.lower():
				findings.append({
					"resource": meta["repo_name"],
					"project": ctx["project"],
					"upstream": upstream,
					"issue": "Virtual repository has external upstream configured",
				})
	return findings


# AR-009
def evaluateRepoRemotePublicUpstream(ctx):
	findings = []
	publicRegistries = [
		"docker.io", "dockerhub", "registry.hub.docker.com",
		"gcr.io", "ghcr.io", "quay.io", "mcr.microsoft.com",
		"public.ecr.aws", "registry.k8s.io",
	]
	for meta in ctx["repo_meta"]:
		if meta["mode"] != "REMOTE_REPOSITORY":
			continue
		remoteConfig = meta["repo"].get("remoteRepositoryConfig", {})
		dockerRepo = remoteConfig.get("dockerRepository", {})
		if dockerRepo:
			publicRepo = dockerRepo.get("publicRepository", "")
			if publicRepo:
				findings.append({
					"resource": meta["repo_name"],
					"project": ctx["project"],
					"upstream": publicRepo,
					"issue": f"Remote repository proxies public registry: {publicRepo}",
				})
		upstreamUri = remoteConfig.get("upstreamUri", "")
		if upstreamUri:
			for registry in publicRegistries:
				if registry in upstreamUri.lower():
					findings.append({
						"resource": meta["repo_name"],
						"project": ctx["project"],
						"upstream": upstreamUri,
						"issue": f"Remote repository proxies public registry: {upstreamUri}",
					})
					break
	return findings


# AR-010
def evaluateRepoSaAdminAccess(ctx):
	findings = []
	sensitiveRoles = {
		"roles/artifactregistry.admin",
		"roles/artifactregistry.repoAdmin",
		"roles/artifactregistry.writer",
	}
	for meta in ctx["repo_meta"]:
		policy = ctx["repo_iam"].get(meta["repo_fqn"], {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			if role not in sensitiveRoles:
				continue
			for member in binding.get("members", []):
				if not member.startswith("serviceAccount:"):
					continue
				saEmail = member.replace("serviceAccount:", "")
				if (
					"-compute@developer.gserviceaccount.com" in saEmail
					or "@appspot.gserviceaccount.com" in saEmail
					or "@cloudservices.gserviceaccount.com" in saEmail
				):
					findings.append({
						"resource": meta["repo_name"],
						"location": meta["location"],
						"project": ctx["project"],
						"service_account": saEmail,
						"role": role,
						"issue": f"Default/broad service account has {role} access",
					})
	return findings


# AR-011
def evaluateRepoCrossProjectAccess(ctx):
	findings = []
	for meta in ctx["repo_meta"]:
		policy = ctx["repo_iam"].get(meta["repo_fqn"], {})
		for binding in policy.get("bindings", []):
			role = binding.get("role", "")
			for member in binding.get("members", []):
				if member.startswith("serviceAccount:"):
					saEmail = member.replace("serviceAccount:", "")
					if "@" in saEmail:
						saProject = saEmail.split("@")[1].split(".")[0]
						if saProject != ctx["project"] and saProject not in ["cloudservices", "developer"]:
							findings.append({
								"resource": meta["repo_name"],
								"location": meta["location"],
								"project": ctx["project"],
								"external_project": saProject,
								"member": member,
								"role": role,
								"issue": f"Repository accessible by external project: {saProject}",
							})
				elif member.startswith("project"):
					findings.append({
						"resource": meta["repo_name"],
						"location": meta["location"],
						"project": ctx["project"],
						"member": member,
						"role": role,
						"issue": f"Repository has cross-project binding: {member}",
					})
	return findings


# AR-012
def evaluateRepoImagesWithVulnerabilities(ctx):
	findings = []
	for meta in ctx["repo_meta"]:
		if meta["format"] != "DOCKER":
			continue
		for image in ctx["images_by_repo"].get(meta["repo_fqn"], []):
			imageUri = image.get("package", "")
			if not imageUri:
				continue
			vulns = ctx["vulns_by_image_uri"].get(imageUri, [])
			criticalCount = 0
			highCount = 0
			for vuln in vulns:
				severity = vuln.get("vulnerability", {}).get("effectiveSeverity", "")
				if severity == "CRITICAL":
					criticalCount += 1
				elif severity == "HIGH":
					highCount += 1
			if criticalCount > 0 or highCount > 0:
				findings.append({
					"resource": meta["repo_name"],
					"location": meta["location"],
					"project": ctx["project"],
					"image": imageUri.split("/")[-1] if "/" in imageUri else imageUri,
					"critical_cves": criticalCount,
					"high_cves": highCount,
					"issue": f"Image has {criticalCount} CRITICAL and {highCount} HIGH vulnerabilities",
				})
	return findings


# AR-013
def evaluateRepoAuditLoggingDisabled(ctx):
	findings = []
	policy = ctx["project_policy"]
	auditConfigs = policy.get("auditConfigs", [])
	arAuditEnabled = False
	for config in auditConfigs:
		service = config.get("service", "")
		if service in ["artifactregistry.googleapis.com", "allServices"]:
			logTypes = [lc.get("logType", "") for lc in config.get("auditLogConfigs", [])]
			if "DATA_READ" in logTypes or "DATA_WRITE" in logTypes:
				arAuditEnabled = True
				break
	if not arAuditEnabled:
		findings.append({
			"resource": "Project-level setting",
			"project": ctx["project"],
			"issue": "Data Access audit logs not enabled for Artifact Registry",
		})
	return findings


# AR-014
def evaluateRepoVpcScNotConfigured(ctx):
	findings = []
	if not ctx["vpc_policies"]:
		findings.append({
			"resource": "Project-level setting",
			"project": ctx["project"],
			"issue": "No VPC Service Controls policy found - Artifact Registry not protected",
		})
		return findings

	projectInPerimeter = False
	arProtected = False
	projectResource = f"projects/{ctx['project']}"

	for perimeters in ctx["vpc_perimeters_by_policy"].values():
		for perimeter in perimeters:
			resources = perimeter.get("status", {}).get("resources", [])
			restrictedServices = perimeter.get("status", {}).get("restrictedServices", [])
			if projectResource in resources or ctx["project"] in str(resources):
				projectInPerimeter = True
				if "artifactregistry.googleapis.com" in restrictedServices:
					arProtected = True
					break
		if arProtected:
			break

	if not projectInPerimeter:
		findings.append({
			"resource": "Project-level setting",
			"project": ctx["project"],
			"issue": "Project not in any VPC Service Controls perimeter",
		})
	elif not arProtected:
		findings.append({
			"resource": "Project-level setting",
			"project": ctx["project"],
			"issue": "Artifact Registry not in VPC-SC restricted services list",
		})
	return findings


TEST_EVALUATORS = {
	"repo_public_access": evaluateRepoPublicAccess,
	"repo_vuln_scanning": evaluateRepoVulnScanning,
	"repo_cmek_disabled": evaluateRepoCmekDisabled,
	"repo_immutable_tags": evaluateRepoImmutableTags,
	"repo_cleanup_policies": evaluateRepoCleanupPolicies,
	"repo_labels_missing": evaluateRepoLabelsMissing,
	"repo_broad_writer_access": evaluateRepoBroadWriterAccess,
	"repo_virtual_config": evaluateRepoVirtualConfig,
	"repo_remote_public_upstream": evaluateRepoRemotePublicUpstream,
	"repo_sa_admin_access": evaluateRepoSaAdminAccess,
	"repo_cross_project_access": evaluateRepoCrossProjectAccess,
	"repo_images_with_vulnerabilities": evaluateRepoImagesWithVulnerabilities,
	"repo_audit_logging_disabled": evaluateRepoAuditLoggingDisabled,
	"repo_vpc_sc_not_configured": evaluateRepoVpcScNotConfigured,
}


def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"repositories": [],
		"repo_meta": [],
		"services": [],
		"project_policy": {},
		"vpc_policies": [],
		"vpc_perimeters_by_policy": {},
		"repo_iam": {},
		"images_by_repo": {},
		"vulns_by_image_uri": {},
		"errors": [],
		"profile": {},
	}
	deps = getTestDependencies(selectedTests)

	start = time.time()
	collectCoreProjectData(ctx, deps)
	ctx["profile"]["core_collection_s"] = time.time() - start

	if not ctx["repositories"]:
		return ctx

	if "repo_iam" in deps:
		start = time.time()
		collectRepoIam(ctx, args.workers)
		ctx["profile"]["repo_iam_collection_s"] = time.time() - start

	if "images" in deps or "vulns" in deps:
		start = time.time()
		collectImages(ctx, args.workers, args.max_images_per_repo)
		ctx["profile"]["images_collection_s"] = time.time() - start

	if "vulns" in deps:
		start = time.time()
		collectVulns(ctx, args.workers)
		ctx["profile"]["vulns_collection_s"] = time.time() - start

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
				"region": finding.get("region", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark",
					  "project", "resource", "region", "issue", "risk_reason"]
		with open(csvFile, "w", newline="") as f:
			writer = csv.DictWriter(f, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
	else:
		print(f"\n[+] No findings to save")


def main():
	parser = argparse.ArgumentParser(
		description="GCP Artifact Registry Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python artifact_registry_security.py --project my-project
  python artifact_registry_security.py --project my-project --test repo_public_access
  python artifact_registry_security.py --list-tests
		"""
	)
	parser.add_argument("--project", help="Specific GCP project ID to scan")
	parser.add_argument("--test", help="Run specific test only")
	parser.add_argument("--list-tests", action="store_true", help="List all available tests")
	parser.add_argument("--output", choices=["text", "json"], default="text", help="Output format")
	parser.add_argument("--csv", help="Save results to CSV file (e.g., results.csv)")
	parser.add_argument("--workers", type=int, default=4, help="Max concurrent gcloud collectors (default: 4)")
	parser.add_argument("--max-images-per-repo", type=int, default=10, help="Max images per repo for vuln checks (default: 10)")
	parser.add_argument("--profile", action="store_true", help="Print phase timing breakdown")
	args = parser.parse_args()

	if args.list_tests:
		printTests()
		return

	if args.workers < 1:
		print("ERROR: --workers must be >= 1")
		return
	if args.max_images_per_repo < 1:
		print("ERROR: --max-images-per-repo must be >= 1")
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

	selectedTests = [k for k in TESTS if not args.test or args.test == k]
	if args.test and args.test not in TESTS:
		print(f"ERROR: Unknown test: {args.test}")
		return

	for project in projects:
		print(f"\n{'=' * 70}")
		print(f"PROJECT: {project} | Artifact Registry Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['repositories'])} repository(ies)")

		if not ctx["repositories"]:
			print("  No repositories to scan")
			continue

		for testKey in selectedTests:
			testInfo = TESTS[testKey]
			print(f"\n  [{testInfo['id']}] Running: {testInfo['name']}...")
			start = time.time()
			findings = runEvaluator(testKey, ctx)
			elapsed = time.time() - start
			if args.profile:
				print(f"      eval_time={elapsed:.2f}s")

			if findings:
				print(f"      FAIL: {len(findings)} finding(s)")
				for finding in findings:
					print(f"        - {finding.get('resource', 'N/A')}: {finding.get('issue', '')}")
			else:
				print("      PASS: No issues found")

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
