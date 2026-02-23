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
	"dataflow_public_ip": {
		"id": "DF-001",
		"name": "Dataflow Public IP",
		"description": "Check for Dataflow jobs with public IP enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Public IPs expose Dataflow workers to the internet, increasing attack surface for data processing workloads"
	},
	"dataflow_default_sa": {
		"id": "DF-002",
		"name": "Dataflow Default Service Account",
		"description": "Check for Dataflow jobs using default service account",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Default service accounts have excessive permissions enabling privilege escalation and lateral movement"
	},
	"dataflow_cmek_disabled": {
		"id": "DF-003",
		"name": "Dataflow CMEK Encryption",
		"description": "Check for Dataflow jobs without CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without CMEK, data processed by Dataflow is encrypted with Google-managed keys, reducing customer control"
	},
	"dataflow_no_vpc": {
		"id": "DF-004",
		"name": "Dataflow VPC Network",
		"description": "Check for Dataflow jobs not using a VPC network",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Dataflow jobs outside a VPC cannot benefit from network security controls and private connectivity"
	},
	"dataflow_vpc_sc_missing": {
		"id": "DF-005",
		"name": "Dataflow VPC Service Controls",
		"description": "Check if project with Dataflow jobs is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC-SC, data exfiltration via authorized credentials is possible from Dataflow processing"
	},
	"dataflow_admin_permissions": {
		"id": "DF-006",
		"name": "Dataflow Overly Permissive IAM",
		"description": "Check for overly permissive Dataflow IAM bindings",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "dataflow.admin or dataflow.developer roles allow job creation that can exfiltrate data"
	},
	"dataflow_streaming_no_drain": {
		"id": "DF-007",
		"name": "Dataflow Streaming Without Drain Protection",
		"description": "Check for streaming jobs without proper drain/update controls",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Streaming jobs without drain protection can lose in-flight data during updates or attacks"
	},
	"dataproc_public_ip": {
		"id": "DP-001",
		"name": "Dataproc Public IP",
		"description": "Check for Dataproc clusters with public IP enabled",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Public IPs expose Dataproc cluster nodes to the internet, enabling direct SSH/Spark attacks"
	},
	"dataproc_default_sa": {
		"id": "DP-002",
		"name": "Dataproc Default Service Account",
		"description": "Check for Dataproc clusters using default service account",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Default service accounts have excessive permissions enabling privilege escalation from compromised nodes"
	},
	"dataproc_cmek_disabled": {
		"id": "DP-003",
		"name": "Dataproc CMEK Encryption",
		"description": "Check for Dataproc clusters without CMEK encryption",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without CMEK, cluster disks are encrypted with Google-managed keys, reducing customer control over data"
	},
	"dataproc_shielded_vm": {
		"id": "DP-004",
		"name": "Dataproc Shielded VM",
		"description": "Check for Dataproc clusters without Shielded VMs",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Non-shielded VMs are vulnerable to boot-level and kernel-level malware and rootkits"
	},
	"dataproc_secure_boot": {
		"id": "DP-005",
		"name": "Dataproc Secure Boot",
		"description": "Check for Dataproc clusters without Secure Boot enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without Secure Boot, cluster VMs cannot verify that boot software is signed and unmodified"
	},
	"dataproc_kerberos": {
		"id": "DP-006",
		"name": "Dataproc Kerberos",
		"description": "Check for Dataproc clusters without Kerberos authentication",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without Kerberos, cluster services lack strong authentication, allowing unauthorized job submission"
	},
	"dataproc_component_gateway": {
		"id": "DP-007",
		"name": "Dataproc Component Gateway Enabled",
		"description": "Check for Dataproc clusters with Component Gateway exposing web UIs",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Component Gateway exposes Spark/Hadoop UIs externally, potentially leaking job details and credentials"
	},
	"dataproc_os_login_disabled": {
		"id": "DP-008",
		"name": "Dataproc OS Login Disabled",
		"description": "Check for Dataproc clusters without OS Login enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without OS Login, SSH access uses project-wide keys enabling unauthorized cluster access"
	},
	"dataproc_staging_bucket_public": {
		"id": "DP-009",
		"name": "Dataproc Staging Bucket Public",
		"description": "Check for Dataproc staging buckets with public access",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Public staging buckets expose job JARs, configs, and potentially credentials to internet"
	},
	"dataproc_personal_auth_enabled": {
		"id": "DP-010",
		"name": "Dataproc Personal Auth Mode",
		"description": "Check for Dataproc clusters with personal authentication mode",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Personal auth mode allows users to act as themselves, enabling lateral movement with stolen credentials"
	},
	"dataproc_vpc_sc_missing": {
		"id": "DP-011",
		"name": "Dataproc VPC Service Controls",
		"description": "Check if project with Dataproc clusters is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC-SC, data exfiltration via authorized credentials is possible from Dataproc clusters"
	}
}

TEST_DEPENDENCIES = {
	"dataflow_public_ip": {"jobs"},
	"dataflow_default_sa": {"jobs"},
	"dataflow_cmek_disabled": {"jobs"},
	"dataflow_no_vpc": {"jobs"},
	"dataflow_vpc_sc_missing": {"vpc_perimeters"},
	"dataflow_admin_permissions": {"project_policy"},
	"dataflow_streaming_no_drain": {"jobs"},
	"dataproc_public_ip": {"clusters"},
	"dataproc_default_sa": {"clusters"},
	"dataproc_cmek_disabled": {"clusters"},
	"dataproc_shielded_vm": {"clusters"},
	"dataproc_secure_boot": {"clusters"},
	"dataproc_kerberos": {"clusters"},
	"dataproc_component_gateway": {"clusters"},
	"dataproc_os_login_disabled": {"clusters"},
	"dataproc_staging_bucket_public": {"clusters", "bucket_iam"},
	"dataproc_personal_auth_enabled": {"clusters"},
	"dataproc_vpc_sc_missing": {"vpc_perimeters"},
}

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
	print("GCP DATAFLOW & DATAPROC SECURITY SCANNER")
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
	projectsOutput, _, _ = runCmdRaw(["gcloud", "projects", "list", "--format=value(projectId)"])
	if not projectsOutput:
		return []
	return projectsOutput.strip().split("\n")


def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


def collectJobs(ctx):
	ctx["jobs"] = runCmdJsonWithSpinner(
		["gcloud", "dataflow", "jobs", "list", f"--project={ctx['project']}", "--format=json", "--status=active"],
		expect="list",
		errors=ctx["errors"],
		label="dataflow.jobs.list",
		profile=ctx["command_timings"],
	)


def collectClusters(ctx):
	ctx["clusters"] = runCmdJsonWithSpinner(
		["gcloud", "dataproc", "clusters", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="dataproc.clusters.list",
		profile=ctx["command_timings"],
	)


def collectProjectPolicy(ctx):
	ctx["project_policy"] = runCmdJsonWithSpinner(
		["gcloud", "projects", "get-iam-policy", ctx["project"], "--format=json"],
		expect="dict",
		errors=ctx["errors"],
		label="projects.get-iam-policy",
		profile=ctx["command_timings"],
	)


def collectVpcPerimeters(ctx):
	ctx["vpc_perimeters"] = runCmdJsonWithSpinner(
		["gcloud", "access-context-manager", "perimeters", "list", "--format=json"],
		expect="list",
		errors=ctx["errors"],
		label="access-context-manager.perimeters.list",
		profile=ctx["command_timings"],
	)


def collectBucketIam(ctx):
	workers = max(1, ctx["workers"])
	errors = ctx["errors"]
	profile = ctx["command_timings"]
	buckets = set()
	for cluster in ctx["clusters"]:
		config = cluster.get("config", {})
		for bucket in [config.get("configBucket", ""), config.get("tempBucket", "")]:
			if bucket:
				buckets.add(bucket)

	def fetch(bucket):
		output, err, elapsed = runCmdRaw(["gsutil", "iam", "get", f"gs://{bucket}"])
		profile.append({"label": f"gsutil.iam.get:{bucket}", "seconds": elapsed, "ok": err is None})
		if err and errors is not None:
			errors.append(f"gsutil.iam.get:{bucket}: {err}")
		return bucket, output or ""

	with ThreadPoolExecutor(max_workers=workers) as executor:
		futures = {executor.submit(fetch, bucket): bucket for bucket in buckets}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Bucket IAM", unit="bucket", leave=False):
			bucket, policyText = future.result()
			ctx["bucket_iam_text"][bucket] = policyText


# Evaluators

def evaluateDataflowPublicIp(ctx):
	findings = []
	for job in ctx["jobs"]:
		jobName = job.get("name", "")
		jobId = job.get("id", "")
		for pool in job.get("environment", {}).get("workerPools", []):
			ipConfig = pool.get("ipConfiguration", "")
			if ipConfig != "WORKER_IP_PRIVATE":
				findings.append({
					"resource": jobName,
					"job_id": jobId,
					"project": ctx["project"],
					"ip_config": ipConfig or "PUBLIC (default)",
					"issue": "Dataflow job uses public IP addresses",
				})
	return findings


def evaluateDataflowDefaultSa(ctx):
	findings = []
	for job in ctx["jobs"]:
		jobName = job.get("name", "")
		jobId = job.get("id", "")
		serviceAccount = job.get("environment", {}).get("serviceAccountEmail", "")
		if "-compute@developer.gserviceaccount.com" in serviceAccount or not serviceAccount:
			findings.append({
				"resource": jobName,
				"job_id": jobId,
				"project": ctx["project"],
				"service_account": serviceAccount or "default",
				"issue": "Dataflow job uses default compute service account",
			})
	return findings


def evaluateDataflowCmekDisabled(ctx):
	findings = []
	for job in ctx["jobs"]:
		jobName = job.get("name", "")
		jobId = job.get("id", "")
		kmsKey = job.get("environment", {}).get("serviceKmsKeyName", "")
		if not kmsKey:
			findings.append({
				"resource": jobName,
				"job_id": jobId,
				"project": ctx["project"],
				"issue": "Dataflow job does not use CMEK encryption",
			})
	return findings


def evaluateDataflowNoVpc(ctx):
	findings = []
	for job in ctx["jobs"]:
		jobName = job.get("name", "")
		jobId = job.get("id", "")
		for pool in job.get("environment", {}).get("workerPools", []):
			network = pool.get("network", "")
			subnetwork = pool.get("subnetwork", "")
			if not network and not subnetwork:
				findings.append({
					"resource": jobName,
					"job_id": jobId,
					"project": ctx["project"],
					"issue": "Dataflow job does not specify VPC network",
				})
	return findings


def _isProjectInPerimeter(project, perimeters):
	for perimeter in perimeters:
		for resource in perimeter.get("status", {}).get("resources", []):
			if f"projects/{project}" in resource:
				return True
	return False


def evaluateDataflowVpcScMissing(ctx):
	if not _isProjectInPerimeter(ctx["project"], ctx["vpc_perimeters"]):
		return [{
			"resource": ctx["project"],
			"project": ctx["project"],
			"issue": "Project with Dataflow jobs is not protected by VPC Service Controls",
		}]
	return []


def evaluateDataflowAdminPermissions(ctx):
	findings = []
	riskyRoles = ["roles/dataflow.admin", "roles/dataflow.developer", "roles/editor", "roles/owner"]
	for binding in ctx["project_policy"].get("bindings", []):
		role = binding.get("role", "")
		if role in riskyRoles:
			for member in binding.get("members", []):
				if "allUsers" in member or "allAuthenticatedUsers" in member:
					findings.append({
						"resource": ctx["project"],
						"project": ctx["project"],
						"role": role,
						"member": member,
						"issue": f"Public Dataflow access via {role} to {member}",
					})
				elif "user:" in member and role in ["roles/dataflow.admin", "roles/dataflow.developer"]:
					findings.append({
						"resource": ctx["project"],
						"project": ctx["project"],
						"role": role,
						"member": member,
						"issue": f"User has {role} - can create jobs to exfiltrate data",
					})
	return findings


def evaluateDataflowStreamingNoDrain(ctx):
	findings = []
	for job in ctx["jobs"]:
		if job.get("type", "") == "JOB_TYPE_STREAMING":
			findings.append({
				"resource": job.get("name", ""),
				"job_id": job.get("id", ""),
				"project": ctx["project"],
				"job_type": job.get("type", ""),
				"issue": "Streaming job - verify drain/update procedures protect in-flight data",
			})
	return findings


def evaluateDataprocPublicIp(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		internalOnly = cluster.get("config", {}).get("gceClusterConfig", {}).get("internalIpOnly", False)
		if not internalOnly:
			findings.append({
				"resource": cluster.get("clusterName", ""),
				"project": ctx["project"],
				"issue": "Dataproc cluster has public IP enabled",
			})
	return findings


def evaluateDataprocDefaultSa(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		serviceAccount = cluster.get("config", {}).get("gceClusterConfig", {}).get("serviceAccount", "")
		if "-compute@developer.gserviceaccount.com" in serviceAccount or not serviceAccount:
			findings.append({
				"resource": cluster.get("clusterName", ""),
				"project": ctx["project"],
				"service_account": serviceAccount or "default",
				"issue": "Dataproc cluster uses default compute service account",
			})
	return findings


def evaluateDataprocCmekDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		kmsKey = cluster.get("config", {}).get("encryptionConfig", {}).get("gcePdKmsKeyName", "")
		if not kmsKey:
			findings.append({
				"resource": cluster.get("clusterName", ""),
				"project": ctx["project"],
				"issue": "Dataproc cluster does not use CMEK encryption",
			})
	return findings


def evaluateDataprocShieldedVm(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		shielded = cluster.get("config", {}).get("gceClusterConfig", {}).get("shieldedInstanceConfig", {})
		vtpmEnabled = shielded.get("enableVtpm", False)
		integrityMonitoring = shielded.get("enableIntegrityMonitoring", False)
		if not vtpmEnabled or not integrityMonitoring:
			findings.append({
				"resource": cluster.get("clusterName", ""),
				"project": ctx["project"],
				"vtpm": vtpmEnabled,
				"integrity_monitoring": integrityMonitoring,
				"issue": "Dataproc cluster does not have full Shielded VM enabled",
			})
	return findings


def evaluateDataprocSecureBoot(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		secureBoot = cluster.get("config", {}).get("gceClusterConfig", {}).get("shieldedInstanceConfig", {}).get("enableSecureBoot", False)
		if not secureBoot:
			findings.append({
				"resource": cluster.get("clusterName", ""),
				"project": ctx["project"],
				"issue": "Dataproc cluster does not have Secure Boot enabled",
			})
	return findings


def evaluateDataprocKerberos(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		kerberosEnabled = cluster.get("config", {}).get("securityConfig", {}).get("kerberosConfig", {}).get("enableKerberos", False)
		if not kerberosEnabled:
			findings.append({
				"resource": cluster.get("clusterName", ""),
				"project": ctx["project"],
				"issue": "Dataproc cluster does not have Kerberos authentication enabled",
			})
	return findings


def evaluateDataprocComponentGateway(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		gatewayEnabled = cluster.get("config", {}).get("endpointConfig", {}).get("enableHttpPortAccess", False)
		if gatewayEnabled:
			findings.append({
				"resource": cluster.get("clusterName", ""),
				"project": ctx["project"],
				"issue": "Dataproc Component Gateway enabled - Spark/Hadoop UIs exposed",
			})
	return findings


def evaluateDataprocOsLoginDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		osLogin = cluster.get("config", {}).get("gceClusterConfig", {}).get("metadata", {}).get("enable-oslogin", "false").lower()
		if osLogin != "true":
			findings.append({
				"resource": cluster.get("clusterName", ""),
				"project": ctx["project"],
				"issue": "Dataproc cluster does not have OS Login enabled",
			})
	return findings


def evaluateDataprocStagingBucketPublic(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		clusterName = cluster.get("clusterName", "")
		config = cluster.get("config", {})
		for bucket in [config.get("configBucket", ""), config.get("tempBucket", "")]:
			if bucket:
				policyText = ctx["bucket_iam_text"].get(bucket, "")
				if "allUsers" in policyText or "allAuthenticatedUsers" in policyText:
					findings.append({
						"resource": clusterName,
						"project": ctx["project"],
						"bucket": bucket,
						"issue": f"Dataproc staging bucket {bucket} has public access",
					})
	return findings


def evaluateDataprocPersonalAuthEnabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		mapping = cluster.get("config", {}).get("securityConfig", {}).get("identityConfig", {}).get("userServiceAccountMapping", {})
		if mapping:
			findings.append({
				"resource": cluster.get("clusterName", ""),
				"project": ctx["project"],
				"issue": "Dataproc cluster has personal authentication mode enabled",
			})
	return findings


def evaluateDataprocVpcScMissing(ctx):
	if not _isProjectInPerimeter(ctx["project"], ctx["vpc_perimeters"]):
		return [{
			"resource": ctx["project"],
			"project": ctx["project"],
			"issue": "Project with Dataproc clusters is not protected by VPC Service Controls",
		}]
	return []


TEST_EVALUATORS = {
	"dataflow_public_ip": evaluateDataflowPublicIp,
	"dataflow_default_sa": evaluateDataflowDefaultSa,
	"dataflow_cmek_disabled": evaluateDataflowCmekDisabled,
	"dataflow_no_vpc": evaluateDataflowNoVpc,
	"dataflow_vpc_sc_missing": evaluateDataflowVpcScMissing,
	"dataflow_admin_permissions": evaluateDataflowAdminPermissions,
	"dataflow_streaming_no_drain": evaluateDataflowStreamingNoDrain,
	"dataproc_public_ip": evaluateDataprocPublicIp,
	"dataproc_default_sa": evaluateDataprocDefaultSa,
	"dataproc_cmek_disabled": evaluateDataprocCmekDisabled,
	"dataproc_shielded_vm": evaluateDataprocShieldedVm,
	"dataproc_secure_boot": evaluateDataprocSecureBoot,
	"dataproc_kerberos": evaluateDataprocKerberos,
	"dataproc_component_gateway": evaluateDataprocComponentGateway,
	"dataproc_os_login_disabled": evaluateDataprocOsLoginDisabled,
	"dataproc_staging_bucket_public": evaluateDataprocStagingBucketPublic,
	"dataproc_personal_auth_enabled": evaluateDataprocPersonalAuthEnabled,
	"dataproc_vpc_sc_missing": evaluateDataprocVpcScMissing,
}


def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"workers": args.workers,
		"jobs": [],
		"clusters": [],
		"project_policy": {},
		"vpc_perimeters": [],
		"bucket_iam_text": {},
		"errors": [],
		"profile": {},
		"command_timings": [],
	}
	deps = getTestDependencies(selectedTests)
	phases = []
	if "jobs" in deps:
		phases.append("jobs")
	if "clusters" in deps or "bucket_iam" in deps:
		phases.append("clusters")
	if "project_policy" in deps:
		phases.append("project_policy")
	if "vpc_perimeters" in deps:
		phases.append("vpc_perimeters")

	for phase in tqdm(phases, desc="    Core collection", unit="step", leave=False):
		if phase == "jobs":
			start = time.time()
			collectJobs(ctx)
			ctx["profile"]["jobs_collection_s"] = time.time() - start
		elif phase == "clusters":
			start = time.time()
			collectClusters(ctx)
			ctx["profile"]["clusters_collection_s"] = time.time() - start
			if "bucket_iam" in deps and ctx["clusters"]:
				start = time.time()
				collectBucketIam(ctx)
				ctx["profile"]["bucket_iam_collection_s"] = time.time() - start
		elif phase == "project_policy":
			start = time.time()
			collectProjectPolicy(ctx)
			ctx["profile"]["project_policy_collection_s"] = time.time() - start
		elif phase == "vpc_perimeters":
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
				"region": finding.get("region", finding.get("zone", "")),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldNames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", "project", "resource", "region", "issue", "risk_reason"]
		with open(csvFile, "w", newline="") as fileObj:
			writer = csv.DictWriter(fileObj, fieldnames=fieldNames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
		return len(csvRows)
	print("\n[+] No findings to save")
	return 0


def main():
	parser = argparse.ArgumentParser(
		description="GCP Dataflow & Dataproc Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python dataflow_dataproc_security.py --project my-project
  python dataflow_dataproc_security.py --project my-project --test dataproc_cmek_disabled
  python dataflow_dataproc_security.py --list-tests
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
		print(f"PROJECT: {project} | Dataflow/Dataproc Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['jobs'])} active Dataflow job(s)")
		print(f"  Found {len(ctx['clusters'])} Dataproc cluster(s)")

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
