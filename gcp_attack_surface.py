#!/usr/bin/env python3

import argparse
import json
import subprocess
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime

try:
	from tqdm import tqdm
except ImportError:
	def tqdm(iterable, **kwargs):
		return iterable
	tqdm.write = print


# ─── Colors ──────────────────────────────────────────────────────────────

RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
BLUE    = "\033[94m"
MAGENTA = "\033[95m"
CYAN    = "\033[96m"
WHITE   = "\033[97m"
BOLD    = "\033[1m"
DIM     = "\033[2m"
RESET   = "\033[0m"


# ─── Asset type labels ──────────────────────────────────────────────────

ASSET_TYPE_LABELS = {
	"compute.googleapis.com/Instance":               "VM Instance",
	"compute.googleapis.com/Disk":                   "Persistent Disk",
	"compute.googleapis.com/Image":                  "Compute Image",
	"compute.googleapis.com/Snapshot":                "Disk Snapshot",
	"compute.googleapis.com/InstanceTemplate":       "Instance Template",
	"compute.googleapis.com/InstanceGroup":          "Instance Group",
	"compute.googleapis.com/InstanceGroupManager":   "Managed Instance Group",
	"compute.googleapis.com/Network":                "VPC Network",
	"compute.googleapis.com/Subnetwork":             "Subnet",
	"compute.googleapis.com/Firewall":               "Firewall Rule",
	"compute.googleapis.com/Route":                  "Network Route",
	"compute.googleapis.com/Router":                 "Cloud Router",
	"compute.googleapis.com/Address":                "IP Address",
	"compute.googleapis.com/GlobalAddress":          "Global IP Address",
	"compute.googleapis.com/ForwardingRule":         "Forwarding Rule",
	"compute.googleapis.com/GlobalForwardingRule":   "Global Forwarding Rule",
	"compute.googleapis.com/TargetHttpProxy":        "HTTP Proxy",
	"compute.googleapis.com/TargetHttpsProxy":       "HTTPS Proxy",
	"compute.googleapis.com/TargetSslProxy":         "SSL Proxy",
	"compute.googleapis.com/TargetTcpProxy":         "TCP Proxy",
	"compute.googleapis.com/UrlMap":                 "URL Map (Load Balancer)",
	"compute.googleapis.com/BackendService":         "Backend Service",
	"compute.googleapis.com/BackendBucket":          "Backend Bucket",
	"compute.googleapis.com/HealthCheck":            "Health Check",
	"compute.googleapis.com/SslCertificate":         "SSL Certificate",
	"compute.googleapis.com/SslPolicy":              "SSL Policy",
	"compute.googleapis.com/SecurityPolicy":         "Cloud Armor Policy",
	"compute.googleapis.com/VpnTunnel":              "VPN Tunnel",
	"compute.googleapis.com/VpnGateway":             "VPN Gateway",
	"compute.googleapis.com/Interconnect":           "Interconnect",
	"compute.googleapis.com/InterconnectAttachment": "Interconnect Attachment",
	"container.googleapis.com/Cluster":              "GKE Cluster",
	"container.googleapis.com/NodePool":             "GKE Node Pool",
	"cloudfunctions.googleapis.com/CloudFunction":   "Cloud Function",
	"run.googleapis.com/Service":                    "Cloud Run Service",
	"run.googleapis.com/Job":                        "Cloud Run Job",
	"appengine.googleapis.com/Application":          "App Engine App",
	"appengine.googleapis.com/Service":              "App Engine Service",
	"appengine.googleapis.com/Version":              "App Engine Version",
	"storage.googleapis.com/Bucket":                 "Cloud Storage Bucket",
	"sqladmin.googleapis.com/Instance":              "Cloud SQL Instance",
	"bigtableadmin.googleapis.com/Instance":         "Bigtable Instance",
	"bigtableadmin.googleapis.com/Cluster":          "Bigtable Cluster",
	"spanner.googleapis.com/Instance":               "Spanner Instance",
	"spanner.googleapis.com/Database":               "Spanner Database",
	"redis.googleapis.com/Instance":                 "Memorystore Redis",
	"firestore.googleapis.com/Database":             "Firestore Database",
	"bigquery.googleapis.com/Dataset":               "BigQuery Dataset",
	"bigquery.googleapis.com/Table":                 "BigQuery Table",
	"dataflow.googleapis.com/Job":                   "Dataflow Job",
	"dataproc.googleapis.com/Cluster":               "Dataproc Cluster",
	"composer.googleapis.com/Environment":           "Cloud Composer Env",
	"dataform.googleapis.com/Repository":            "Dataform Repository",
	"pubsub.googleapis.com/Topic":                   "Pub/Sub Topic",
	"pubsub.googleapis.com/Subscription":            "Pub/Sub Subscription",
	"iam.googleapis.com/ServiceAccount":             "Service Account",
	"iam.googleapis.com/ServiceAccountKey":          "SA Key",
	"iam.googleapis.com/Role":                       "Custom IAM Role",
	"cloudkms.googleapis.com/KeyRing":               "KMS Key Ring",
	"cloudkms.googleapis.com/CryptoKey":             "KMS Crypto Key",
	"secretmanager.googleapis.com/Secret":           "Secret",
	"secretmanager.googleapis.com/SecretVersion":    "Secret Version",
	"dns.googleapis.com/ManagedZone":                "DNS Managed Zone",
	"dns.googleapis.com/Policy":                     "DNS Policy",
	"certificatemanager.googleapis.com/Certificate": "Managed Certificate",
	"artifactregistry.googleapis.com/Repository":    "Artifact Registry Repo",
	"containerregistry.googleapis.com/Image":        "Container Image",
	"logging.googleapis.com/LogBucket":              "Log Bucket",
	"logging.googleapis.com/LogSink":                "Log Sink",
	"monitoring.googleapis.com/AlertPolicy":         "Alert Policy",
	"serviceusage.googleapis.com/Service":           "Enabled API",
	"cloudresourcemanager.googleapis.com/Project":   "Project",
}


# ─── Display order ──────────────────────────────────────────────────────

SERVICE_DISPLAY = [
	("Enabled APIs",           ["serviceusage.googleapis.com/Service"]),
	("VM Instances",           ["compute.googleapis.com/Instance"]),
	("Disks & Snapshots",      ["compute.googleapis.com/Disk", "compute.googleapis.com/Snapshot", "compute.googleapis.com/Image"]),
	("Instance Templates",     ["compute.googleapis.com/InstanceTemplate", "compute.googleapis.com/InstanceGroup", "compute.googleapis.com/InstanceGroupManager"]),
	("GKE Clusters",           ["container.googleapis.com/Cluster"]),
	("GKE Node Pools",         ["container.googleapis.com/NodePool"]),
	("Cloud Functions",        ["cloudfunctions.googleapis.com/CloudFunction"]),
	("Cloud Run Services",     ["run.googleapis.com/Service", "run.googleapis.com/Job"]),
	("App Engine",             ["appengine.googleapis.com/Application", "appengine.googleapis.com/Service", "appengine.googleapis.com/Version"]),
	("Cloud SQL Databases",    ["sqladmin.googleapis.com/Instance"]),
	("Cloud Storage Buckets",  ["storage.googleapis.com/Bucket"]),
	("BigQuery",               ["bigquery.googleapis.com/Dataset", "bigquery.googleapis.com/Table"]),
	("Pub/Sub Topics",         ["pubsub.googleapis.com/Topic"]),
	("Pub/Sub Subscriptions",  ["pubsub.googleapis.com/Subscription"]),
	("Secret Manager",         ["secretmanager.googleapis.com/Secret", "secretmanager.googleapis.com/SecretVersion"]),
	("KMS Keys",               ["cloudkms.googleapis.com/KeyRing", "cloudkms.googleapis.com/CryptoKey"]),
	("VPC Networks",           ["compute.googleapis.com/Network", "compute.googleapis.com/Subnetwork"]),
	("Firewall Rules",         ["compute.googleapis.com/Firewall"]),
	("Routes & Routers",       ["compute.googleapis.com/Route", "compute.googleapis.com/Router"]),
	("IP Addresses",           ["compute.googleapis.com/Address", "compute.googleapis.com/GlobalAddress"]),
	("Load Balancers",         [
		"compute.googleapis.com/UrlMap", "compute.googleapis.com/BackendService",
		"compute.googleapis.com/BackendBucket", "compute.googleapis.com/ForwardingRule",
		"compute.googleapis.com/GlobalForwardingRule", "compute.googleapis.com/TargetHttpProxy",
		"compute.googleapis.com/TargetHttpsProxy", "compute.googleapis.com/TargetSslProxy",
		"compute.googleapis.com/TargetTcpProxy", "compute.googleapis.com/HealthCheck",
		"compute.googleapis.com/SslCertificate", "compute.googleapis.com/SslPolicy",
		"compute.googleapis.com/SecurityPolicy",
	]),
	("Cloud DNS",              ["dns.googleapis.com/ManagedZone", "dns.googleapis.com/Policy"]),
	("VPN & Interconnect",     [
		"compute.googleapis.com/VpnTunnel", "compute.googleapis.com/VpnGateway",
		"compute.googleapis.com/Interconnect", "compute.googleapis.com/InterconnectAttachment",
	]),
	("Artifact Registry",      ["artifactregistry.googleapis.com/Repository", "containerregistry.googleapis.com/Image"]),
	("Service Accounts",       ["iam.googleapis.com/ServiceAccount", "iam.googleapis.com/ServiceAccountKey"]),
	("IAM Roles",              ["iam.googleapis.com/Role"]),
	("Dataflow Jobs",          ["dataflow.googleapis.com/Job"]),
	("Dataproc Clusters",      ["dataproc.googleapis.com/Cluster"]),
	("Composer Environments",  ["composer.googleapis.com/Environment"]),
	("Spanner",                ["spanner.googleapis.com/Instance", "spanner.googleapis.com/Database"]),
	("Bigtable",               ["bigtableadmin.googleapis.com/Instance", "bigtableadmin.googleapis.com/Cluster"]),
	("Memorystore (Redis)",    ["redis.googleapis.com/Instance"]),
	("Firestore",              ["firestore.googleapis.com/Database"]),
	("Logging & Monitoring",   ["logging.googleapis.com/LogBucket", "logging.googleapis.com/LogSink", "monitoring.googleapis.com/AlertPolicy"]),
	("Certificates",           ["certificatemanager.googleapis.com/Certificate"]),
]


# ─── Privilege escalation roles ─────────────────────────────────────────

PRIV_ESC_ROLES = {
	"roles/owner":                              "Full owner — complete project control",
	"roles/editor":                             "Project editor — near-full access",
	"roles/iam.serviceAccountAdmin":            "Can create/delete SAs and keys",
	"roles/iam.serviceAccountKeyAdmin":         "Can create keys for any SA",
	"roles/iam.serviceAccountTokenCreator":     "Can impersonate any SA",
	"roles/iam.serviceAccountUser":             "Can attach SAs to resources",
	"roles/iam.securityAdmin":                  "Can manage all IAM policies",
	"roles/resourcemanager.projectIamAdmin":    "Can grant any role to anyone",
	"roles/resourcemanager.organizationAdmin":  "Org-level admin",
	"roles/cloudfunctions.admin":               "Can deploy functions as any SA",
	"roles/compute.admin":                      "Can create VMs as any SA",
	"roles/container.admin":                    "Can deploy workloads as any SA",
	"roles/run.admin":                          "Can deploy services as any SA",
	"roles/dataflow.admin":                     "Can launch jobs as any SA",
	"roles/composer.admin":                     "Can manage Composer environments",
}

BROAD_ACCESS_ROLES = {
	"roles/storage.admin":                "Read/write/delete ALL buckets",
	"roles/storage.objectAdmin":          "Read/write ALL bucket objects",
	"roles/bigquery.admin":               "Full BigQuery access",
	"roles/bigquery.dataEditor":          "Edit ALL BigQuery datasets",
	"roles/secretmanager.admin":          "Read/write ALL secrets",
	"roles/secretmanager.secretAccessor": "Read ALL secret values",
	"roles/cloudkms.admin":               "Manage ALL KMS keys",
	"roles/cloudkms.cryptoKeyDecrypter":  "Decrypt with ALL KMS keys",
	"roles/pubsub.admin":                 "Full Pub/Sub access",
	"roles/cloudsql.admin":               "Full Cloud SQL access",
	"roles/logging.admin":                "Full logging access",
	"roles/compute.networkAdmin":         "Manage all networking",
}

RESOURCE_TYPE_MAP = {
	"VM Instance":      "VM Instances",
	"GKE Cluster":      "GKE Clusters",
	"Cloud Function":   "Cloud Functions",
	"Cloud Run":        "Cloud Run Services",
	"Cloud SQL":        "Cloud SQL Databases",
	"Dataflow Job":     "Dataflow Jobs",
	"Dataproc Cluster": "Dataproc Clusters",
}

CATEGORIES = [
	("Compute",          ["VM Instances", "Disks & Snapshots", "Instance Templates"]),
	("Kubernetes",       ["GKE Clusters", "GKE Node Pools"]),
	("Serverless",       ["Cloud Functions", "Cloud Run Services", "App Engine"]),
	("Databases",        ["Cloud SQL Databases", "Spanner", "Bigtable", "Memorystore (Redis)", "Firestore"]),
	("Data & Analytics", ["BigQuery", "Dataflow Jobs", "Dataproc Clusters", "Composer Environments"]),
	("Storage",          ["Cloud Storage Buckets"]),
	("Security & IAM",   ["Service Accounts", "IAM Roles", "Secret Manager", "KMS Keys"]),
	("Networking",       [
		"VPC Networks", "Firewall Rules", "Routes & Routers", "IP Addresses",
		"Load Balancers", "Cloud DNS", "VPN & Interconnect",
	]),
	("Messaging",        ["Pub/Sub Topics", "Pub/Sub Subscriptions"]),
	("CI/CD",            ["Artifact Registry"]),
	("Monitoring",       ["Logging & Monitoring", "Certificates"]),
	("Platform",         ["Enabled APIs"]),
]


# ─── Command layer ───────────────────────────────────────────────────────

# Execute command and return stdout/error
def runCmdRaw(cmdArgs, timeout=120):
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


# Execute command and parse JSON response
def runCmdJson(cmdArgs, expect="list", timeout=120, errors=None, label=""):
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


# Execute command and parse JSON with live spinner/elapsed feedback
def runCmdJsonWithSpinner(cmdArgs, expect="list", timeout=120, errors=None, label="", showProgress=False):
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
		thread.join()
		if showProgress:
			elapsed = time.time() - start
			print(f"      {label} done in {elapsed:.1f}s")

	return result["data"]


# ─── Helpers ─────────────────────────────────────────────────────────────

# Get friendly label for asset type
def getLabel(assetType):
	return ASSET_TYPE_LABELS.get(assetType, assetType.split("/")[-1])


# Extract readable name from asset dict
def getResourceName(asset):
	displayName = asset.get("displayName", "")
	if displayName:
		return displayName
	name = asset.get("name", "")
	parts = name.split("/")
	return parts[-1] if parts else "unknown"


# Build empty per-project context
def buildEmptyContext(project, assetsByType):
	return {
		"project": project,
		"assets_by_type": assetsByType,
		"present_asset_types": set(assetsByType.keys()),
		"errors": [],
		"profile": {},
		"firewalls": [],
		"instances": [],
		"sql_instances": [],
		"clusters": [],
		"run_services": [],
		"functions": [],
		"buckets": [],
		"bucket_iam": {},
		"addresses": [],
		"dns_zones": [],
		"forwarding_rules": [],
		"service_accounts": [],
		"sa_user_keys": {},
		"project_iam": {},
		"dataflow_jobs": [],
		"dataproc_clusters": [],
	}


# ─── Resource discovery via Cloud Asset Inventory ────────────────────────

# Fetch all resources in project via Cloud Asset Inventory
def discoverAllResources(project, errors=None, showProgress=False):
	allAssets = runCmdJsonWithSpinner(
		["gcloud", "asset", "search-all-resources", f"--scope=projects/{project}", "--format=json"],
		expect="list",
		errors=errors,
		label="asset.search-all-resources",
		showProgress=showProgress,
	)
	assetsByType = defaultdict(list)
	for asset in allAssets:
		assetType = asset.get("assetType", "unknown")
		assetsByType[assetType].append(asset)
	return assetsByType


# ─── Collectors ──────────────────────────────────────────────────────────

def collectFirewalls(ctx, showProgress=False):
	ctx["firewalls"] = runCmdJsonWithSpinner(
		["gcloud", "compute", "firewall-rules", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="compute.firewall-rules.list", showProgress=showProgress
	)


def collectInstances(ctx, showProgress=False):
	ctx["instances"] = runCmdJsonWithSpinner(
		["gcloud", "compute", "instances", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="compute.instances.list", showProgress=showProgress
	)


def collectSqlInstances(ctx, showProgress=False):
	ctx["sql_instances"] = runCmdJsonWithSpinner(
		["gcloud", "sql", "instances", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="sql.instances.list", showProgress=showProgress
	)


def collectClusters(ctx, showProgress=False):
	ctx["clusters"] = runCmdJsonWithSpinner(
		["gcloud", "container", "clusters", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="container.clusters.list", showProgress=showProgress
	)


def collectRunServices(ctx, showProgress=False):
	ctx["run_services"] = runCmdJsonWithSpinner(
		["gcloud", "run", "services", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="run.services.list", showProgress=showProgress
	)


def collectFunctions(ctx, showProgress=False):
	ctx["functions"] = runCmdJsonWithSpinner(
		["gcloud", "functions", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="functions.list", showProgress=showProgress
	)


def collectBuckets(ctx, showProgress=False):
	ctx["buckets"] = runCmdJsonWithSpinner(
		["gcloud", "storage", "buckets", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="storage.buckets.list", showProgress=showProgress
	)


def collectBucketIam(ctx, showProgress=False):
	bucketIam = {}
	for bucket in ctx["buckets"]:
		name = bucket.get("name", bucket.get("metadata", {}).get("name", ""))
		if not name:
			continue
		policy = runCmdJsonWithSpinner(
			["gcloud", "storage", "buckets", "get-iam-policy", f"gs://{name}", "--format=json"],
			expect="dict", errors=ctx["errors"], label=f"storage.buckets.get-iam-policy:{name}",
			showProgress=showProgress
		)
		bucketIam[name] = policy
	ctx["bucket_iam"] = bucketIam


def collectAddresses(ctx, showProgress=False):
	ctx["addresses"] = runCmdJsonWithSpinner(
		["gcloud", "compute", "addresses", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="compute.addresses.list", showProgress=showProgress
	)


def collectDnsZones(ctx, showProgress=False):
	ctx["dns_zones"] = runCmdJsonWithSpinner(
		["gcloud", "dns", "managed-zones", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="dns.managed-zones.list", showProgress=showProgress
	)


def collectForwardingRules(ctx, showProgress=False):
	ctx["forwarding_rules"] = runCmdJsonWithSpinner(
		["gcloud", "compute", "forwarding-rules", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="compute.forwarding-rules.list", showProgress=showProgress
	)


def collectServiceAccounts(ctx, showProgress=False):
	ctx["service_accounts"] = runCmdJsonWithSpinner(
		["gcloud", "iam", "service-accounts", "list", f"--project={ctx['project']}", "--format=json"],
		expect="list", errors=ctx["errors"], label="iam.service-accounts.list", showProgress=showProgress
	)


def collectServiceAccountUserKeys(ctx, showProgress=False):
	saUserKeys = {}
	for sa in ctx["service_accounts"]:
		if sa.get("disabled", False):
			continue
		email = sa.get("email", "")
		if not email:
			continue
		keys = runCmdJsonWithSpinner(
			[
				"gcloud", "iam", "service-accounts", "keys", "list",
				f"--iam-account={email}", "--managed-by=user", "--format=json"
			],
			expect="list", errors=ctx["errors"], label=f"iam.service-accounts.keys.list:{email}",
			showProgress=showProgress
		)
		if keys:
			saUserKeys[email] = len(keys)
	ctx["sa_user_keys"] = saUserKeys


def collectProjectIam(ctx, showProgress=False):
	ctx["project_iam"] = runCmdJsonWithSpinner(
		["gcloud", "projects", "get-iam-policy", ctx["project"], "--format=json"],
		expect="dict", errors=ctx["errors"], label="projects.get-iam-policy", showProgress=showProgress
	)


def collectDataflowJobs(ctx, showProgress=False):
	ctx["dataflow_jobs"] = runCmdJsonWithSpinner(
		["gcloud", "dataflow", "jobs", "list", f"--project={ctx['project']}", "--status=active", "--format=json"],
		expect="list", errors=ctx["errors"], label="dataflow.jobs.list", showProgress=showProgress
	)


def collectDataprocClusters(ctx, showProgress=False):
	ctx["dataproc_clusters"] = runCmdJsonWithSpinner(
		["gcloud", "dataproc", "clusters", "list", f"--project={ctx['project']}", "--region=-", "--format=json"],
		expect="list", errors=ctx["errors"], label="dataproc.clusters.list", showProgress=showProgress
	)


def buildProjectContext(project, assetsByType, includeAttackPaths=False, showProgress=False):
	ctx = buildEmptyContext(project, assetsByType)
	present = ctx["present_asset_types"]

	datasets = set()

	# Exposure dependencies
	if "compute.googleapis.com/Firewall" in present:
		datasets.add("firewalls")
	if "compute.googleapis.com/Instance" in present:
		datasets.add("instances")
	if "sqladmin.googleapis.com/Instance" in present:
		datasets.add("sql_instances")
	if "container.googleapis.com/Cluster" in present:
		datasets.add("clusters")
	if "run.googleapis.com/Service" in present:
		datasets.add("run_services")
	if "cloudfunctions.googleapis.com/CloudFunction" in present:
		datasets.add("functions")
	if "storage.googleapis.com/Bucket" in present:
		datasets.update({"buckets", "bucket_iam"})
	if "compute.googleapis.com/Address" in present or "compute.googleapis.com/GlobalAddress" in present:
		datasets.add("addresses")
	if "dns.googleapis.com/ManagedZone" in present:
		datasets.add("dns_zones")
	if "compute.googleapis.com/ForwardingRule" in present or "compute.googleapis.com/GlobalForwardingRule" in present:
		datasets.add("forwarding_rules")
	if "iam.googleapis.com/ServiceAccountKey" in present:
		datasets.update({"service_accounts", "sa_user_keys"})

	# Attack-path dependencies
	if includeAttackPaths:
		mappingTypes = False
		if "compute.googleapis.com/Instance" in present:
			datasets.add("instances")
			mappingTypes = True
		if "container.googleapis.com/Cluster" in present:
			datasets.add("clusters")
			mappingTypes = True
		if "cloudfunctions.googleapis.com/CloudFunction" in present:
			datasets.add("functions")
			mappingTypes = True
		if "run.googleapis.com/Service" in present:
			datasets.add("run_services")
			mappingTypes = True
		if "sqladmin.googleapis.com/Instance" in present:
			datasets.add("sql_instances")
			mappingTypes = True
		if "dataflow.googleapis.com/Job" in present:
			datasets.add("dataflow_jobs")
			mappingTypes = True
		if "dataproc.googleapis.com/Cluster" in present:
			datasets.add("dataproc_clusters")
			mappingTypes = True
		if mappingTypes:
			datasets.add("project_iam")

	collectorOrder = [
		("firewalls", collectFirewalls),
		("instances", collectInstances),
		("sql_instances", collectSqlInstances),
		("clusters", collectClusters),
		("run_services", collectRunServices),
		("functions", collectFunctions),
		("buckets", collectBuckets),
		("addresses", collectAddresses),
		("dns_zones", collectDnsZones),
		("forwarding_rules", collectForwardingRules),
		("service_accounts", collectServiceAccounts),
		("project_iam", collectProjectIam),
		("dataflow_jobs", collectDataflowJobs),
		("dataproc_clusters", collectDataprocClusters),
		("bucket_iam", collectBucketIam),
		("sa_user_keys", collectServiceAccountUserKeys),
	]

	activeCollectors = []
	for dataset, collector in collectorOrder:
		if dataset not in datasets:
			continue
		if dataset == "bucket_iam" and not ctx["buckets"]:
			continue
		if dataset == "sa_user_keys" and not ctx["service_accounts"]:
			continue
		activeCollectors.append((dataset, collector))

	for dataset, collector in tqdm(activeCollectors, desc="    Core collection", unit="step", leave=False):
		start = time.time()
		collector(ctx, showProgress=showProgress)
		ctx["profile"][f"{dataset}_collection_s"] = time.time() - start

	return ctx


# ─── Exposure evaluators (pure) ─────────────────────────────────────────

def evalFirewallExposure(ctx):
	findings = []
	for rule in ctx["firewalls"]:
		name = rule.get("name", "unknown")
		direction = rule.get("direction", "INGRESS")
		disabled = rule.get("disabled", False)
		if direction != "INGRESS" or disabled:
			continue
		sourceRanges = rule.get("sourceRanges", [])
		if "0.0.0.0/0" not in sourceRanges:
			continue
		allowed = rule.get("allowed", [])
		ports = []
		for entry in allowed:
			proto = entry.get("IPProtocol", "")
			portList = entry.get("ports", ["all"])
			ports.append(f"{proto}:{','.join(portList)}")
		findings.append({
			"resource": f"Firewall: {name}",
			"detail": f"Allows 0.0.0.0/0 → {', '.join(ports)}",
			"risk": "CRITICAL" if "all" in str(ports) else "HIGH",
		})
	return findings


def evalVmExternalIps(ctx):
	findings = []
	for vm in ctx["instances"]:
		name = vm.get("name", "unknown")
		zone = vm.get("zone", "").split("/")[-1]
		for iface in vm.get("networkInterfaces", []):
			for access in iface.get("accessConfigs", []):
				extIp = access.get("natIP")
				if extIp:
					findings.append({
						"resource": f"VM: {name} ({zone})",
						"detail": f"External IP {extIp}",
						"risk": "HIGH",
					})
	return findings


def evalSqlPublicIp(ctx):
	findings = []
	for db in ctx["sql_instances"]:
		name = db.get("name", "unknown")
		settings = db.get("settings", {}).get("ipConfiguration", {})
		if not settings.get("ipv4Enabled", False):
			continue
		for addr in db.get("ipAddresses", []):
			if addr.get("type") != "PRIMARY":
				continue
			ip = addr.get("ipAddress", "")
			networks = settings.get("authorizedNetworks", [])
			openToAll = any(n.get("value") == "0.0.0.0/0" for n in networks)
			findings.append({
				"resource": f"Cloud SQL: {name}",
				"detail": f"Public IP {ip}" + (" OPEN TO 0.0.0.0/0" if openToAll else ""),
				"risk": "CRITICAL" if openToAll else "HIGH",
			})
	return findings


def evalGkePublicEndpoint(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "unknown")
		privateConfig = cluster.get("privateClusterConfig", {})
		if privateConfig.get("enablePrivateNodes", False):
			continue
		endpoint = cluster.get("endpoint", "")
		findings.append({
			"resource": f"GKE: {name}",
			"detail": f"Public endpoint {endpoint}",
			"risk": "HIGH",
		})
	return findings


def evalCloudRunPublicIngress(ctx):
	findings = []
	for svc in ctx["run_services"]:
		metadata = svc.get("metadata", {})
		name = metadata.get("name", "unknown")
		annotations = metadata.get("annotations", {})
		ingress = annotations.get("run.googleapis.com/ingress", "all")
		url = svc.get("status", {}).get("url", "")
		if ingress == "all" and url:
			findings.append({
				"resource": f"Cloud Run: {name}",
				"detail": f"Public ingress → {url}",
				"risk": "MEDIUM",
			})
	return findings


def evalCloudFunctionsAllowAll(ctx):
	findings = []
	for func in ctx["functions"]:
		name = func.get("name", "").split("/")[-1]
		ingress = func.get("ingressSettings", "ALLOW_ALL")
		trigger = func.get("httpsTrigger", {})
		if ingress == "ALLOW_ALL" and trigger:
			url = trigger.get("url", "")
			findings.append({
				"resource": f"Cloud Function: {name}",
				"detail": f"ALLOW_ALL ingress → {url}",
				"risk": "MEDIUM",
			})
	return findings


def evalBucketPublicIam(ctx):
	findings = []
	for bucketName, policy in ctx["bucket_iam"].items():
		for binding in policy.get("bindings", []):
			members = binding.get("members", [])
			if "allUsers" in members or "allAuthenticatedUsers" in members:
				findings.append({
					"resource": f"Bucket: {bucketName}",
					"detail": f"Publicly accessible ({binding.get('role', '')})",
					"risk": "CRITICAL",
				})
				break
	return findings


def evalExternalIps(ctx):
	findings = []
	for addr in ctx["addresses"]:
		if addr.get("addressType") != "EXTERNAL":
			continue
		name = addr.get("name", "unknown")
		ip = addr.get("address", "")
		users = addr.get("users", [])
		userLabel = users[0].split("/")[-1] if users else "unattached"
		findings.append({
			"resource": f"External IP: {name}",
			"detail": f"{ip} → {userLabel}",
			"risk": "LOW",
		})
	return findings


def evalPublicDnsZones(ctx):
	findings = []
	for zone in ctx["dns_zones"]:
		if zone.get("visibility", "public") != "public":
			continue
		name = zone.get("name", "unknown")
		dnsName = zone.get("dnsName", "")
		findings.append({
			"resource": f"DNS Zone: {name}",
			"detail": f"Public zone for {dnsName}",
			"risk": "LOW",
		})
	return findings


def evalExternalForwardingRules(ctx):
	findings = []
	for rule in ctx["forwarding_rules"]:
		scheme = rule.get("loadBalancingScheme", "")
		if "EXTERNAL" not in scheme:
			continue
		name = rule.get("name", "unknown")
		ip = rule.get("IPAddress", "")
		portRange = rule.get("portRange", "")
		findings.append({
			"resource": f"Load Balancer: {name}",
			"detail": f"{ip}:{portRange} (internet-facing)",
			"risk": "MEDIUM",
		})
	return findings


def evalSaUserManagedKeys(ctx):
	findings = []
	for email, count in ctx["sa_user_keys"].items():
		findings.append({
			"resource": f"SA: {email}",
			"detail": f"{count} user-managed key(s)",
			"risk": "MEDIUM",
		})
	return findings


def checkExposure(ctx):
	exposurePoints = []
	evaluators = [
		("firewalls", evalFirewallExposure),
		("instances", evalVmExternalIps),
		("sql_instances", evalSqlPublicIp),
		("clusters", evalGkePublicEndpoint),
		("run_services", evalCloudRunPublicIngress),
		("functions", evalCloudFunctionsAllowAll),
		("bucket_iam", evalBucketPublicIam),
		("addresses", evalExternalIps),
		("dns_zones", evalPublicDnsZones),
		("forwarding_rules", evalExternalForwardingRules),
		("sa_user_keys", evalSaUserManagedKeys),
	]
	for dataset, evaluator in evaluators:
		if not ctx.get(dataset):
			continue
		exposurePoints.extend(evaluator(ctx))
	return exposurePoints


# ─── Attack path analysis ───────────────────────────────────────────────

# Build SA role map from cached project IAM policy
def getProjectIamPolicy(ctx):
	saRoles = defaultdict(list)
	for binding in ctx.get("project_iam", {}).get("bindings", []):
		role = binding.get("role", "")
		for member in binding.get("members", []):
			if member.startswith("serviceAccount:"):
				email = member.split(":", 1)[1]
				saRoles[email].append(role)
	return dict(saRoles)


# Map compute/serverless resources to service accounts (from cached datasets)
def getResourceSaMapping(ctx):
	mappings = []
	project = ctx["project"]

	for vm in ctx.get("instances", []):
		name = vm.get("name", "unknown")
		zone = vm.get("zone", "").split("/")[-1]
		saList = vm.get("serviceAccounts", [])
		saEmail = saList[0].get("email", "") if saList else ""
		exposure = ""
		for iface in vm.get("networkInterfaces", []):
			for access in iface.get("accessConfigs", []):
				extIp = access.get("natIP")
				if extIp:
					exposure = f"external IP {extIp}"
		mappings.append({
			"resourceType": "VM Instance",
			"resourceName": f"{name} ({zone})",
			"saEmail": saEmail,
			"exposure": exposure,
		})

	for cluster in ctx.get("clusters", []):
		name = cluster.get("name", "unknown")
		location = cluster.get("location", "")
		nodeConfig = cluster.get("nodeConfig", {})
		saEmail = nodeConfig.get("serviceAccount", "")
		if saEmail == "default":
			saEmail = f"{project.replace(':', '-')}@developer.gserviceaccount.com"
		exposure = ""
		privateConfig = cluster.get("privateClusterConfig", {})
		if not privateConfig.get("enablePrivateNodes", False):
			endpoint = cluster.get("endpoint", "")
			exposure = f"public endpoint {endpoint}"
		mappings.append({
			"resourceType": "GKE Cluster",
			"resourceName": f"{name} ({location})",
			"saEmail": saEmail,
			"exposure": exposure,
		})

	for func in ctx.get("functions", []):
		name = func.get("name", "").split("/")[-1]
		saEmail = func.get("serviceAccountEmail", "")
		if not saEmail:
			saEmail = func.get("serviceConfig", {}).get("serviceAccountEmail", "")
		exposure = ""
		ingress = func.get("ingressSettings", "ALLOW_ALL")
		trigger = func.get("httpsTrigger", {})
		if ingress == "ALLOW_ALL" and trigger:
			url = trigger.get("url", "")
			exposure = f"ALLOW_ALL → {url}"
		mappings.append({
			"resourceType": "Cloud Function",
			"resourceName": name,
			"saEmail": saEmail,
			"exposure": exposure,
		})

	for svc in ctx.get("run_services", []):
		metadata = svc.get("metadata", {})
		name = metadata.get("name", "unknown")
		spec = svc.get("spec", {}).get("template", {}).get("spec", {})
		saEmail = spec.get("serviceAccountName", "")
		exposure = ""
		annotations = metadata.get("annotations", {})
		ingress = annotations.get("run.googleapis.com/ingress", "all")
		url = svc.get("status", {}).get("url", "")
		if ingress == "all" and url:
			exposure = f"public → {url}"
		mappings.append({
			"resourceType": "Cloud Run",
			"resourceName": name,
			"saEmail": saEmail,
			"exposure": exposure,
		})

	for db in ctx.get("sql_instances", []):
		name = db.get("name", "unknown")
		saEmail = db.get("serviceAccountEmailAddress", "")
		exposure = ""
		settings = db.get("settings", {}).get("ipConfiguration", {})
		if settings.get("ipv4Enabled", False):
			for addr in db.get("ipAddresses", []):
				if addr.get("type") == "PRIMARY":
					exposure = f"public IP {addr.get('ipAddress', '')}"
		mappings.append({
			"resourceType": "Cloud SQL",
			"resourceName": name,
			"saEmail": saEmail,
			"exposure": exposure,
		})

	for job in ctx.get("dataflow_jobs", []):
		name = job.get("name", "unknown")
		saEmail = job.get("serviceAccountEmail", "") or job.get("environment", {}).get("serviceAccountEmail", "")
		mappings.append({
			"resourceType": "Dataflow Job",
			"resourceName": name,
			"saEmail": saEmail,
			"exposure": "",
		})

	for cluster in ctx.get("dataproc_clusters", []):
		name = cluster.get("clusterName", "unknown")
		gceConfig = cluster.get("config", {}).get("gceClusterConfig", {})
		saEmail = gceConfig.get("serviceAccountEmail", "") or gceConfig.get("serviceAccount", "")
		mappings.append({
			"resourceType": "Dataproc Cluster",
			"resourceName": name,
			"saEmail": saEmail,
			"exposure": "",
		})

	return mappings


# Build attack path analysis: resource → SA → IAM roles → blast radius
def analyzeAttackPaths(ctx, exposurePoints):
	saRoles = getProjectIamPolicy(ctx)
	resourceSaMap = getResourceSaMapping(ctx)

	attackPaths = []
	for mapping in resourceSaMap:
		saEmail = mapping["saEmail"]
		roles   = saRoles.get(saEmail, [])

		dangerousRoles = []
		broadRoles     = []
		otherRoles     = []
		for role in roles:
			if role in PRIV_ESC_ROLES:
				dangerousRoles.append({"role": role, "detail": PRIV_ESC_ROLES[role]})
			elif role in BROAD_ACCESS_ROLES:
				broadRoles.append({"role": role, "detail": BROAD_ACCESS_ROLES[role]})
			else:
				otherRoles.append(role)

		attackPaths.append({
			"resourceType":   mapping["resourceType"],
			"resourceName":   mapping["resourceName"],
			"exposure":       mapping["exposure"],
			"saEmail":        saEmail,
			"dangerousRoles": dangerousRoles,
			"broadRoles":     broadRoles,
			"otherRoles":     otherRoles,
			"totalRoles":     len(roles),
		})

	saResources = defaultdict(list)
	for mapping in resourceSaMap:
		if mapping["saEmail"]:
			saResources[mapping["saEmail"]].append({
				"type":     mapping["resourceType"],
				"name":     mapping["resourceName"],
				"exposure": mapping["exposure"],
			})

	sharedSa = {}
	for email, resources in saResources.items():
		if len(resources) > 1:
			roles   = saRoles.get(email, [])
			privEsc = [r for r in roles if r in PRIV_ESC_ROLES]
			sharedSa[email] = {
				"resources":     resources,
				"roles":         roles,
				"privEscRoles":  privEsc,
				"resourceCount": len(resources),
			}

	return attackPaths, sharedSa, saRoles


# ─── Output ──────────────────────────────────────────────────────────────

# Print the tool banner
def printBanner(project, attackPaths=False):
	subtitle = "Cloud Asset Inventory + Exposure Analysis"
	if attackPaths:
		subtitle += " + Attack Paths"
	print(f"""
{CYAN}{BOLD}  ╔══════════════════════════════════════════════════════════════╗
  ║          GCP ATTACK SURFACE MAPPER                         ║
  ║          {subtitle:<51}║
  ╚══════════════════════════════════════════════════════════════╝{RESET}

  {BOLD}Project:{RESET}   {CYAN}{project}{RESET}
  {BOLD}Time:{RESET}      {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
  {BOLD}Method:{RESET}    Cloud Asset Inventory (single API call)
""")


# Build SA lookup per service for the resource inventory
def buildSaByService(attackPaths):
	saByService = defaultdict(list)
	if not attackPaths:
		return saByService
	for path in attackPaths:
		if not path["saEmail"]:
			continue
		displaySvc = RESOURCE_TYPE_MAP.get(path["resourceType"])
		if displaySvc:
			saByService[displaySvc].append(path)
	return saByService


# Print SA arrows for a given service name
def printSaArrows(svcName, saByService):
	if svcName not in saByService:
		return

	saAgg = {}
	for p in saByService[svcName]:
		email = p["saEmail"]
		if email not in saAgg:
			saAgg[email] = {
				"count":     0,
				"dangerous": [],
				"broad":     [],
				"exposed":   False,
			}
		saAgg[email]["count"] += 1
		if p["exposure"]:
			saAgg[email]["exposed"] = True
		for r in p["dangerousRoles"]:
			if r["role"] not in [x["role"] for x in saAgg[email]["dangerous"]]:
				saAgg[email]["dangerous"].append(r)
		for r in p["broadRoles"]:
			if r["role"] not in [x["role"] for x in saAgg[email]["broad"]]:
				saAgg[email]["broad"].append(r)

	for email, info in saAgg.items():
		hasDanger  = bool(info["dangerous"])
		hasBroad   = bool(info["broad"])
		hasExposed = info["exposed"]

		if not hasDanger and not hasBroad:
			continue

		shortSa = email if len(email) <= 40 else email[:37] + "..."

		tags = []
		if hasDanger:
			roleNames = [r["role"].split("/")[-1] for r in info["dangerous"]]
			tags.append(f"{RED}PRIV-ESC: {', '.join(roleNames)}{RESET}")
		if hasBroad:
			roleNames = [r["role"].split("/")[-1] for r in info["broad"]]
			tags.append(f"{YELLOW}{', '.join(roleNames)}{RESET}")

		exposedTag = f" {RED}← EXPOSED{RESET}" if hasExposed else ""
		tagStr     = "  ".join(tags)

		print(f"\t\t{DIM}──→{RESET} {CYAN}{shortSa}{RESET}  {tagStr}{exposedTag}")


# Print resource inventory and exposure summary
def printResults(assetsByType, exposurePoints, project, attackPaths=None):
	saByService    = buildSaByService(attackPaths)
	svcCounts      = {}
	totalResources = 0
	activeCount    = 0
	inactiveNames  = []

	for displayName, assetTypes in SERVICE_DISPLAY:
		count = sum(len(assetsByType.get(at, [])) for at in assetTypes)
		svcCounts[displayName] = count
		totalResources += count
		if count > 0:
			activeCount += 1
		else:
			inactiveNames.append(displayName)

	print(f"\n\t{BOLD}{'═'*62}{RESET}")
	print(f"\t{BOLD}  RESOURCE INVENTORY{RESET}                    {CYAN}{totalResources} total resources{RESET}")
	print(f"\t{BOLD}{'─'*62}{RESET}\n")

	for catName, serviceNames in CATEGORIES:
		active = [(s, svcCounts.get(s, 0)) for s in serviceNames if svcCounts.get(s, 0) > 0]
		if not active:
			continue
		print(f"\t{BOLD}{catName}{RESET}")
		for svcName, count in active:
			print(f"\t\t{svcName:<30} {CYAN}{count:>4}{RESET}")
			printSaArrows(svcName, saByService)
		print()

	print(f"\t{DIM}Active: {activeCount} / {len(SERVICE_DISPLAY)}  |  "
		  f"Inactive: {len(inactiveNames)}{RESET}")
	if inactiveNames:
		print(f"\t{DIM}{', '.join(inactiveNames)}{RESET}")

	# ── External Exposure ─────────────────────────────────────────────

	highExp   = [e for e in exposurePoints if e["risk"] in ("CRITICAL", "HIGH")]
	mediumExp = [e for e in exposurePoints if e["risk"] == "MEDIUM"]
	lowExp    = [e for e in exposurePoints if e["risk"] == "LOW"]
	totalExp  = len(exposurePoints)

	print(f"\n\t{BOLD}{'═'*62}{RESET}")
	print(f"\t{BOLD}  EXTERNAL EXPOSURE{RESET}                     ", end="")
	if totalExp == 0:
		print(f"{GREEN}No exposure detected{RESET}")
	else:
		print(f"{RED}{totalExp} entry points{RESET}")
	print(f"\t{BOLD}{'─'*62}{RESET}\n")

	if highExp:
		print(f"\t{RED}{BOLD}HIGH / CRITICAL ({len(highExp)}){RESET}")
		for i, ep in enumerate(highExp, 1):
			print(f"\t\t{RED}{i:>3}. {ep['resource']:<38} {ep['detail']}{RESET}")
		print()

	if mediumExp:
		print(f"\t{YELLOW}{BOLD}MEDIUM ({len(mediumExp)}){RESET}")
		for i, ep in enumerate(mediumExp, 1):
			print(f"\t\t{YELLOW}{i:>3}. {ep['resource']:<38} {ep['detail']}{RESET}")
		print()

	if lowExp:
		print(f"\t{BLUE}{BOLD}LOW ({len(lowExp)}){RESET}")
		for i, ep in enumerate(lowExp, 1):
			print(f"\t\t{BLUE}{i:>3}. {ep['resource']:<38} {ep['detail']}{RESET}")
		print()

	# ── Risk Rating ───────────────────────────────────────────────────

	if totalExp == 0:
		risk       = f"{GREEN}{BOLD}LOW{RESET}"
		riskDetail = "No external exposure detected"
	elif any(e["risk"] == "CRITICAL" for e in exposurePoints):
		risk       = f"{RED}{BOLD}CRITICAL{RESET}"
		riskDetail = f"{totalExp} exposure points including CRITICAL — immediate action required"
	elif len(highExp) > 0:
		risk       = f"{RED}{BOLD}HIGH{RESET}"
		riskDetail = f"{totalExp} exposure points ({len(highExp)} high) — remediation needed"
	elif totalExp <= 5:
		risk       = f"{YELLOW}{BOLD}MEDIUM{RESET}"
		riskDetail = f"{totalExp} exposure point(s) — review recommended"
	else:
		risk       = f"{YELLOW}{BOLD}MEDIUM{RESET}"
		riskDetail = f"{totalExp} exposure points — review recommended"

	print(f"\t{BOLD}Exposure Risk:{RESET}  {risk}")
	print(f"\t{DIM}{riskDetail}{RESET}")
	print()


# ─── Blast radius helpers ───────────────────────────────────────────────

# Compute counts of data stores for blast radius display
def getDataStoreCounts(assetsByType):
	bqTypes     = ["bigquery.googleapis.com/Dataset", "bigquery.googleapis.com/Table"]
	gcsTypes    = ["storage.googleapis.com/Bucket"]
	secretTypes = ["secretmanager.googleapis.com/Secret", "secretmanager.googleapis.com/SecretVersion"]
	kmsTypes    = ["cloudkms.googleapis.com/KeyRing", "cloudkms.googleapis.com/CryptoKey"]
	pubsubTypes = ["pubsub.googleapis.com/Topic"]
	sqlTypes    = ["sqladmin.googleapis.com/Instance"]
	vmTypes     = ["compute.googleapis.com/Instance"]
	gkeTypes    = ["container.googleapis.com/Cluster"]
	arTypes     = ["artifactregistry.googleapis.com/Repository"]

	stores = {}
	stores["BigQuery"]          = sum(len(assetsByType.get(t, [])) for t in bqTypes)
	stores["Cloud Storage"]     = sum(len(assetsByType.get(t, [])) for t in gcsTypes)
	stores["Secret Manager"]    = sum(len(assetsByType.get(t, [])) for t in secretTypes)
	stores["KMS"]               = sum(len(assetsByType.get(t, [])) for t in kmsTypes)
	stores["Pub/Sub"]           = sum(len(assetsByType.get(t, [])) for t in pubsubTypes)
	stores["Cloud SQL"]         = sum(len(assetsByType.get(t, [])) for t in sqlTypes)
	stores["VM Instances"]      = sum(len(assetsByType.get(t, [])) for t in vmTypes)
	stores["GKE Clusters"]      = sum(len(assetsByType.get(t, [])) for t in gkeTypes)
	stores["Artifact Registry"] = sum(len(assetsByType.get(t, [])) for t in arTypes)
	return stores


# Map IAM roles to concrete impact descriptions
def roleToImpact(roles, dataStores):
	impacts = []
	roleSet = set(roles)

	hasEditor = roleSet & {"roles/owner", "roles/editor"}

	# Privilege escalation impacts
	if roleSet & {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator"}:
		impacts.append(f"{RED}Impersonate any service account → full lateral movement{RESET}")
	if roleSet & {"roles/resourcemanager.projectIamAdmin", "roles/iam.securityAdmin"}:
		impacts.append(f"{RED}Grant any IAM role → complete project takeover{RESET}")
	if roleSet & {"roles/iam.serviceAccountKeyAdmin", "roles/iam.serviceAccountAdmin"}:
		impacts.append(f"{RED}Create SA keys → persistent backdoor access{RESET}")

	# Data access impacts
	if hasEditor or roleSet & {"roles/bigquery.admin", "roles/bigquery.dataEditor"}:
		count = dataStores.get("BigQuery", 0)
		if count:
			impacts.append(f"{YELLOW}Read/write ALL BigQuery data ({count} tables/views){RESET}")
	if hasEditor or roleSet & {"roles/storage.admin", "roles/storage.objectAdmin"}:
		count = dataStores.get("Cloud Storage", 0)
		if count:
			impacts.append(f"{YELLOW}Read/write ALL Cloud Storage ({count} buckets){RESET}")
	if hasEditor or roleSet & {"roles/secretmanager.admin", "roles/secretmanager.secretAccessor"}:
		count = dataStores.get("Secret Manager", 0)
		if count:
			impacts.append(f"{YELLOW}Read ALL secrets ({count} secrets){RESET}")
	if hasEditor or roleSet & {"roles/cloudkms.admin", "roles/cloudkms.cryptoKeyDecrypter"}:
		count = dataStores.get("KMS", 0)
		if count:
			impacts.append(f"{YELLOW}Decrypt with ALL KMS keys ({count} keys){RESET}")
	if hasEditor or roleSet & {"roles/pubsub.admin"}:
		count = dataStores.get("Pub/Sub", 0)
		if count:
			impacts.append(f"{YELLOW}Read/write ALL Pub/Sub ({count} topics){RESET}")
	if hasEditor or roleSet & {"roles/cloudsql.admin"}:
		count = dataStores.get("Cloud SQL", 0)
		if count:
			impacts.append(f"{YELLOW}Full Cloud SQL access ({count} instances){RESET}")

	# Lateral movement
	if hasEditor or roleSet & {"roles/compute.admin"}:
		count = dataStores.get("VM Instances", 0)
		if count:
			impacts.append(f"{MAGENTA}Lateral move to {count} VM instances{RESET}")
	if hasEditor or roleSet & {"roles/container.admin"}:
		count = dataStores.get("GKE Clusters", 0)
		if count:
			impacts.append(f"{MAGENTA}Lateral move to GKE ({count} clusters){RESET}")
	if hasEditor or roleSet & {"roles/run.admin", "roles/cloudfunctions.admin"}:
		impacts.append(f"{MAGENTA}Deploy malicious workloads (Cloud Run / Functions){RESET}")

	return impacts


# ─── Attack path output ─────────────────────────────────────────────────

# Build SA-centric view from attack paths
def buildSaView(pathsWithSa):
	saView = {}
	for path in pathsWithSa:
		email = path["saEmail"]
		if email not in saView:
			saView[email] = {
				"resources":      [],
				"dangerousRoles": [],
				"broadRoles":     [],
				"allRoles":       set(),
				"exposedEntry":   [],
			}
		saView[email]["resources"].append(path)
		saView[email]["allRoles"].update(
			[r["role"] for r in path["dangerousRoles"]] +
			[r["role"] for r in path["broadRoles"]] +
			path["otherRoles"]
		)
		for r in path["dangerousRoles"]:
			if r not in saView[email]["dangerousRoles"]:
				saView[email]["dangerousRoles"].append(r)
		for r in path["broadRoles"]:
			if r not in saView[email]["broadRoles"]:
				saView[email]["broadRoles"].append(r)
		if path["exposure"]:
			saView[email]["exposedEntry"].append(path)
	return saView


# Print a single SA blast radius entry
def printSaBlastRadius(email, info, dataStores):
	hasDanger  = bool(info["dangerousRoles"])
	hasExposed = bool(info["exposedEntry"])
	hasBroad   = bool(info["broadRoles"])
	resCount   = len(info["resources"])

	if hasExposed and hasDanger:
		riskLabel = f"{RED}{BOLD}CRITICAL{RESET}"
	elif hasDanger:
		riskLabel = f"{RED}HIGH{RESET}"
	elif hasExposed and hasBroad:
		riskLabel = f"{YELLOW}MEDIUM{RESET}"
	elif hasBroad:
		riskLabel = f"{YELLOW}MEDIUM{RESET}"
	else:
		riskLabel = f"{GREEN}LOW{RESET}"

	typeCounts = defaultdict(int)
	for p in info["resources"]:
		typeCounts[p["resourceType"]] += 1
	typeSummary = ", ".join(
		f"{c}× {t}" for t, c in sorted(typeCounts.items(), key=lambda x: x[1], reverse=True)
	)

	print(f"\t{riskLabel} — {CYAN}{BOLD}{email}{RESET}")
	print(f"\t{BOLD}├─ Resources:{RESET}  {resCount} ({typeSummary})")

	if info["dangerousRoles"]:
		print(f"\t{BOLD}├─ Privilege Escalation:{RESET}")
		for roleInfo in info["dangerousRoles"]:
			print(f"\t│    {RED}{roleInfo['role']:<42} {roleInfo['detail']}{RESET}")

	if info["broadRoles"]:
		print(f"\t{BOLD}├─ Broad Access:{RESET}")
		for roleInfo in info["broadRoles"]:
			print(f"\t│    {YELLOW}{roleInfo['role']:<42} {roleInfo['detail']}{RESET}")

	allRoleNames = list(info["allRoles"])
	impacts      = roleToImpact(allRoleNames, dataStores)
	if impacts:
		print(f"\t{BOLD}├─ If Compromised, Attacker Can:{RESET}")
		for impact in impacts:
			print(f"\t│    - {impact}")

	if info["exposedEntry"]:
		print(f"\t{BOLD}└─ Entry Points (internet-facing):{RESET}")
		for ep in info["exposedEntry"]:
			print(f"\t\t{RED}→ {ep['resourceType']}: {ep['resourceName']} ({ep['exposure']}){RESET}")
	else:
		print(f"\t{BOLD}└─ Entry Points:{RESET} {DIM}internal only (no direct internet exposure){RESET}")

	print()


# Build deduplicated attack chains from exposed paths
def buildAttackChains(attackPaths):
	chains = []
	for path in attackPaths:
		if not path["exposure"] or not path["saEmail"]:
			continue
		hasDanger = bool(path["dangerousRoles"])
		hasBroad  = bool(path["broadRoles"])
		if hasDanger:
			severity = "CRITICAL"
		elif hasBroad:
			severity = "MEDIUM"
		else:
			severity = "LOW"
		chains.append((severity, path))

	severityOrder = {"CRITICAL": 0, "MEDIUM": 1, "LOW": 2}
	chains.sort(key=lambda x: severityOrder.get(x[0], 3))

	seenChains   = set()
	uniqueChains = []
	for severity, path in chains:
		chainKey = f"{path['saEmail']}_{severity}"
		if chainKey not in seenChains:
			seenChains.add(chainKey)
			uniqueChains.append((severity, path))

	return uniqueChains


# Print a single attack chain
def printAttackChain(idx, severity, path, attackPaths, dataStores):
	if severity == "CRITICAL":
		sevColor = RED + BOLD
	elif severity == "MEDIUM":
		sevColor = YELLOW
	else:
		sevColor = BLUE

	saEntries = [p for p in attackPaths if p["saEmail"] == path["saEmail"] and p["exposure"]]

	print(f"\t{sevColor}#{idx} {severity}{RESET} {'─' * (55 - len(severity))}")
	print(f"\tInternet")
	for entry in saEntries:
		print(f"\t\t{RED}→{RESET} {entry['resourceType']}: {entry['resourceName']}")
		print(f"\t\t\t{DIM}{entry['exposure']}{RESET}")
	print(f"\t\t{BOLD}↓{RESET}")
	print(f"\tSA: {CYAN}{path['saEmail']}{RESET}")

	roleNames = [r["role"] for r in path["dangerousRoles"]] + [r["role"] for r in path["broadRoles"]]
	if roleNames:
		print(f"\t\t{BOLD}↓{RESET}  {', '.join(roleNames)}")

	print(f"\t\t{BOLD}↓{RESET}")
	print(f"\t{BOLD}Impact:{RESET}")
	allRoles = [r["role"] for r in path["dangerousRoles"]] + [r["role"] for r in path["broadRoles"]] + path["otherRoles"]
	impacts  = roleToImpact(allRoles, dataStores)
	if impacts:
		for impact in impacts:
			print(f"\t\t• {impact}")
	else:
		print(f"\t\t{DIM}• Limited access (custom/restricted roles){RESET}")
	print()


# Print blast radius analysis and attack chains
def printAttackPaths(attackPaths, sharedSa, saRoles, project, assetsByType=None):
	dataStores     = getDataStoreCounts(assetsByType) if assetsByType else {}
	pathsWithSa    = [p for p in attackPaths if p["saEmail"]]
	exposedPaths   = [p for p in attackPaths if p["exposure"] and p["saEmail"]]
	totalMapped    = len(pathsWithSa)
	exposedCount   = len(exposedPaths)
	privEscCount   = sum(1 for p in attackPaths if p["dangerousRoles"])
	criticalChains = sum(1 for p in attackPaths if p["exposure"] and p["dangerousRoles"])

	print(f"\n\t{BOLD}{'═'*62}{RESET}")
	print(f"\t{BOLD}  BLAST RADIUS ANALYSIS{RESET}              What gets compromised")
	print(f"\t{BOLD}{'═'*62}{RESET}\n")

	if not sharedSa and not pathsWithSa:
		print(f"\t{DIM}No resource → SA mappings found.{RESET}\n")
		return

	saView = buildSaView(pathsWithSa)

	def saSortKey(item):
		email, info = item
		hasExposed = len(info["exposedEntry"])
		hasDanger  = len(info["dangerousRoles"])
		resCount   = len(info["resources"])
		return (hasExposed > 0 and hasDanger > 0, hasDanger, hasExposed, resCount)

	sortedSas = sorted(saView.items(), key=saSortKey, reverse=True)

	for email, info in sortedSas:
		printSaBlastRadius(email, info, dataStores)

	# ── Attack Chains ─────────────────────────────────────────────────

	uniqueChains = buildAttackChains(attackPaths)

	if uniqueChains:
		print(f"\t{BOLD}{'═'*62}{RESET}")
		print(f"\t{BOLD}  ATTACK CHAINS{RESET}                      Exposed → SA → Impact")
		print(f"\t{BOLD}{'═'*62}{RESET}\n")

		for idx, (severity, path) in enumerate(uniqueChains, 1):
			printAttackChain(idx, severity, path, attackPaths, dataStores)

	# ── Summary ───────────────────────────────────────────────────────

	print(f"\t{BOLD}{'═'*62}{RESET}")
	print(f"\t{BOLD}  SUMMARY{RESET}")
	print(f"\t{BOLD}{'─'*62}{RESET}\n")

	print(f"\t{BOLD}Resources Mapped:{RESET}        {totalMapped}")
	print(f"\t{BOLD}Externally Exposed:{RESET}      ", end="")
	print(f"{RED}{exposedCount}{RESET}" if exposedCount else f"{GREEN}0{RESET}")
	print(f"\t{BOLD}Priv-Esc Capable:{RESET}        ", end="")
	print(f"{RED}{privEscCount}{RESET}" if privEscCount else f"{GREEN}0{RESET}")
	print(f"\t{BOLD}Critical Chains:{RESET}         ", end="")
	if criticalChains:
		print(f"{RED}{BOLD}{criticalChains} — exposed + priv-esc = full compromise{RESET}")
	else:
		print(f"{GREEN}0{RESET}")
	print(f"\t{BOLD}Shared SAs:{RESET}              {len(sharedSa)}")
	print(f"\t{BOLD}Unique SAs Analyzed:{RESET}     {len(saView)}")

	if criticalChains:
		risk       = f"{RED}{BOLD}CRITICAL{RESET}"
		riskDetail = "Exposed resources with privilege escalation — immediate action required"
	elif privEscCount:
		risk       = f"{RED}{BOLD}HIGH{RESET}"
		riskDetail = "Internal resources with priv-esc roles — reduce permissions"
	elif exposedCount:
		risk       = f"{YELLOW}{BOLD}MEDIUM{RESET}"
		riskDetail = "Exposed resources with limited roles — review access"
	else:
		risk       = f"{GREEN}{BOLD}LOW{RESET}"
		riskDetail = "No exposed attack paths detected"

	print(f"\n\t{BOLD}Overall Risk:{RESET}  {risk}")
	print(f"\t{DIM}{riskDetail}{RESET}")
	print()


# ─── JSON report ─────────────────────────────────────────────────────────

# Build a JSON report dict
def buildJsonReport(assetsByType, exposurePoints, project, attackPaths=None, sharedSa=None, saRoles=None):
	services       = {}
	totalResources = 0
	for displayName, assetTypes in SERVICE_DISPLAY:
		count     = 0
		resources = []
		for assetType in assetTypes:
			assets = assetsByType.get(assetType, [])
			count += len(assets)
			resources.extend([getResourceName(a) for a in assets])
		services[displayName] = {"count": count, "resources": resources}
		totalResources += count

	report = {
		"project":   project,
		"scan_time": datetime.now().isoformat(),
		"method":    "cloud_asset_inventory",
		"summary": {
			"total_resources":    totalResources,
			"active_services":   sum(1 for s in services.values() if s["count"] > 0),
			"inactive_services": sum(1 for s in services.values() if s["count"] == 0),
			"exposure_points":   len(exposurePoints),
			"critical_exposures": sum(1 for e in exposurePoints if e["risk"] == "CRITICAL"),
			"high_exposures":    sum(1 for e in exposurePoints if e["risk"] == "HIGH"),
		},
		"services": services,
		"exposure": exposurePoints,
	}

	if attackPaths is not None:
		report["attack_paths"]            = attackPaths
		report["shared_service_accounts"] = sharedSa or {}
		report["summary"]["resources_mapped"] = len([p for p in attackPaths if p["saEmail"]])
		report["summary"]["exposed_with_priv_esc"] = sum(
			1 for p in attackPaths if p["exposure"] and p["dangerousRoles"]
		)

	return report


# ─── Main ────────────────────────────────────────────────────────────────

# Entry point
def main():
	parser = argparse.ArgumentParser(
		description="GCP Attack Surface Mapper — Cloud Asset Inventory + Exposure Analysis",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Requires: cloudasset.googleapis.com API enabled on the target project.

Examples:
  python3 gcp_attack_surface.py --project my-project
  python3 gcp_attack_surface.py --project my-project --attack-paths
  python3 gcp_attack_surface.py --project my-project --attack-paths --output json
		""",
	)
	parser.add_argument("--project", required=True, help="GCP project ID to map")
	parser.add_argument("--output", choices=["text", "json"], default="text", help="Output format (default: text)")
	parser.add_argument("--attack-paths", action="store_true", dest="attack_paths",
						help="Map resources → service accounts → IAM permissions for attack path analysis")
	args = parser.parse_args()

	project = args.project
	steps   = 3 if args.attack_paths else 2

	if args.output == "text":
		printBanner(project, attackPaths=args.attack_paths)

	# ── Step 1: Discover all resources via Cloud Asset Inventory ──────

	if args.output == "text":
		print(f"\t{BLUE}[1/{steps}]{RESET} Fetching resource inventory via Cloud Asset API...", flush=True)

	bootstrapErrors = []
	assetsByType = discoverAllResources(
		project,
		errors=bootstrapErrors,
		showProgress=(args.output == "text"),
	)

	if not assetsByType:
		if args.output == "text":
			print(f"\n\t{RED}{BOLD}ERROR:{RESET} No resources returned.")
			print(f"\t{DIM}Ensure cloudasset.googleapis.com API is enabled:{RESET}")
			print(f"\t{DIM}  gcloud services enable cloudasset.googleapis.com --project={project}{RESET}\n")
		else:
			print(json.dumps({"error": "No resources returned. Enable cloudasset.googleapis.com API."}, indent=2))
		sys.exit(1)

	totalResources = sum(len(v) for v in assetsByType.values())
	ctx = buildProjectContext(
		project,
		assetsByType,
		includeAttackPaths=args.attack_paths,
		showProgress=(args.output == "text"),
	)
	ctx["errors"] = bootstrapErrors + ctx["errors"]

	if args.output == "text":
		print(f"\t{GREEN}[+]{RESET} Found {BOLD}{totalResources}{RESET} resources across {BOLD}{len(assetsByType)}{RESET} types\n")

	# ── Step 2: Check exposure for discovered resource types ─────────

	if args.output == "text":
		print(f"\t{BLUE}[2/{steps}]{RESET} Checking external exposure for active resource types...", flush=True)

	exposurePoints = checkExposure(ctx)

	if args.output == "text":
		exposureCount = len(exposurePoints)
		if exposureCount == 0:
			print(f"\t{GREEN}[+]{RESET} No exposure points found\n")
		else:
			print(f"\t{YELLOW}!{RESET} Found {BOLD}{exposureCount}{RESET} exposure point(s)\n")

	# ── Step 3 (optional): Attack path analysis ──────────────────────

	apResults = None
	sharedSa  = None
	saRoles   = None

	if args.attack_paths:
		if args.output == "text":
			print(f"\t{BLUE}[3/{steps}]{RESET} Mapping resources → service accounts → IAM permissions...", flush=True)

		apResults, sharedSa, saRoles = analyzeAttackPaths(ctx, exposurePoints)

		if args.output == "text":
			mapped = sum(1 for p in apResults if p["saEmail"])
			print(f"\t{GREEN}[+]{RESET} Mapped {BOLD}{mapped}{RESET} resources to service accounts\n")

	# ── Output results ───────────────────────────────────────────────

	if args.output == "json":
		report = buildJsonReport(assetsByType, exposurePoints, project, apResults, sharedSa, saRoles)
		print(json.dumps(report, indent=2))
	else:
		printResults(assetsByType, exposurePoints, project, apResults)
		if args.attack_paths and apResults is not None:
			printAttackPaths(apResults, sharedSa, saRoles, project, assetsByType)

	if args.output == "text" and ctx["errors"]:
		print(f"\n\t{YELLOW}Warning:{RESET} {len(ctx['errors'])} collector command error(s) encountered.")


if __name__ == "__main__":
	main()
