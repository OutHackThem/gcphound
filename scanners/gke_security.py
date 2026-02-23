#!/usr/bin/env python3

import argparse
import csv
import json
import subprocess
import sys
import threading
import time
from datetime import datetime

# Optional progress bar - falls back to no-op if tqdm not installed
try:
	from tqdm import tqdm
except ImportError:
	def tqdm(iterable, **kwargs):
		return iterable
	tqdm.write = print

TESTS = {
	"cluster_private_endpoint_disabled": {
		"id": "GKE-001",
		"name": "Private Cluster Endpoint",
		"description": "Check for clusters without private endpoint enabled",
		"severity": "HIGH",
		"cis_benchmark": "6.6.2",
		"risk_reason": "Public cluster endpoints expose the Kubernetes API server to the internet, enabling potential unauthorized access and API attacks"
	},
	"cluster_legacy_abac_enabled": {
		"id": "GKE-002",
		"name": "Legacy ABAC Enabled",
		"description": "Check for clusters with legacy ABAC authorization enabled",
		"severity": "HIGH",
		"cis_benchmark": "6.8.4",
		"risk_reason": "Legacy ABAC bypasses RBAC and provides less granular access control, allowing potential privilege escalation"
	},
	"cluster_network_policy_disabled": {
		"id": "GKE-003",
		"name": "Network Policy Disabled",
		"description": "Check for clusters without network policy enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "6.6.7",
		"risk_reason": "Without network policies, all pods can communicate freely, enabling lateral movement in case of pod compromise"
	},
	"cluster_master_authorized_networks_disabled": {
		"id": "GKE-004",
		"name": "Master Authorized Networks",
		"description": "Check for clusters without master authorized networks",
		"severity": "HIGH",
		"cis_benchmark": "6.6.3",
		"risk_reason": "Without authorized networks, the master endpoint accepts connections from any IP, increasing attack surface"
	},
	"cluster_pod_security_policy_disabled": {
		"id": "GKE-005",
		"name": "Pod Security Policy",
		"description": "Check for clusters without pod security admission",
		"severity": "HIGH",
		"cis_benchmark": "6.10.3",
		"risk_reason": "Without pod security policies, containers can run with privileged access or escalated capabilities"
	},
	"cluster_workload_identity_disabled": {
		"id": "GKE-006",
		"name": "Workload Identity",
		"description": "Check for clusters without Workload Identity enabled",
		"severity": "HIGH",
		"cis_benchmark": "6.2.2",
		"risk_reason": "Without Workload Identity, pods may use node-level service accounts, enabling privilege escalation across workloads"
	},
	"cluster_shielded_nodes_disabled": {
		"id": "GKE-007",
		"name": "Shielded GKE Nodes",
		"description": "Check for clusters without shielded nodes enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "6.5.5",
		"risk_reason": "Non-shielded nodes are vulnerable to rootkit and bootkit attacks that persist across reboots"
	},
	"cluster_binary_authorization_disabled": {
		"id": "GKE-008",
		"name": "Binary Authorization",
		"description": "Check for clusters without Binary Authorization enabled",
		"severity": "HIGH",
		"cis_benchmark": "6.10.4",
		"risk_reason": "Without Binary Authorization, unverified or malicious container images can be deployed to the cluster"
	},
	"cluster_logging_disabled": {
		"id": "GKE-009",
		"name": "Cluster Logging",
		"description": "Check for clusters without Cloud Logging enabled",
		"severity": "HIGH",
		"cis_benchmark": "6.7.1",
		"risk_reason": "Without logging, security incidents cannot be detected, investigated, or forensically analyzed"
	},
	"cluster_secrets_encryption_disabled": {
		"id": "GKE-010",
		"name": "Secrets Encryption",
		"description": "Check for clusters without application-layer secrets encryption",
		"severity": "HIGH",
		"cis_benchmark": "6.3.1",
		"risk_reason": "Without application-layer encryption, Kubernetes secrets are stored unencrypted in etcd, risking exposure if storage is compromised"
	},
	"nodepool_default_sa": {
		"id": "GKE-011",
		"name": "Node Pool Default Service Account",
		"description": "Check for node pools using default compute service account",
		"severity": "HIGH",
		"cis_benchmark": "6.2.1",
		"risk_reason": "Default compute SA has Editor role, enabling privilege escalation from compromised pods to project-wide access"
	},
	"cluster_metadata_concealment_disabled": {
		"id": "GKE-012",
		"name": "Metadata Concealment Disabled",
		"description": "Check for clusters without metadata concealment or GKE metadata server",
		"severity": "HIGH",
		"cis_benchmark": "6.4.1",
		"risk_reason": "Without metadata concealment, SSRF attacks can access node service account tokens from metadata endpoint"
	},
	"cluster_vpc_sc_missing": {
		"id": "GKE-013",
		"name": "VPC Service Controls Missing",
		"description": "Check if project with GKE clusters is protected by VPC Service Controls",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without VPC-SC, data exfiltration via authorized credentials is possible from GKE workloads"
	},
	"cluster_admin_iam_bindings": {
		"id": "GKE-014",
		"name": "Overly Permissive GKE IAM",
		"description": "Check for overly permissive GKE IAM bindings at project level",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "container.admin or container.clusterAdmin roles grant full cluster control enabling workload compromise"
	},
	"cluster_private_nodes_disabled": {
		"id": "GKE-015",
		"name": "Private Nodes Disabled",
		"description": "Check for clusters where nodes have external IP addresses",
		"severity": "HIGH",
		"cis_benchmark": "6.6.1",
		"risk_reason": "Nodes with external IPs are directly reachable from internet, enabling SSH attacks on node OS"
	},
	"cluster_cos_node_image": {
		"id": "GKE-016",
		"name": "Non-COS Node Image",
		"description": "Check for clusters not using Container-Optimized OS node image",
		"severity": "MEDIUM",
		"cis_benchmark": "6.5.1",
		"risk_reason": "Non-COS images have larger attack surface and may lack security hardening present in Container-Optimized OS"
	},
	"cluster_confidential_nodes_disabled": {
		"id": "GKE-017",
		"name": "Confidential GKE Nodes",
		"description": "Check for clusters without Confidential GKE Nodes for sensitive workloads",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without Confidential Nodes, memory is unencrypted and vulnerable to cold boot and hypervisor attacks"
	},
	"cluster_client_certificate_enabled": {
		"id": "GKE-018",
		"name": "Client Certificate Authentication",
		"description": "Check for clusters with client certificate authentication enabled",
		"severity": "MEDIUM",
		"cis_benchmark": "6.8.1",
		"risk_reason": "Client certificates cannot be revoked and provide permanent cluster access if compromised"
	},
	"cluster_internode_encryption_disabled": {
		"id": "GKE-019",
		"name": "Inter-Node Encryption Disabled",
		"description": "Check for clusters without inter-node transparent encryption enabled",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without inter-node encryption, pod-to-pod traffic across nodes is transmitted in plaintext, allowing network-level attackers to intercept sensitive data, credentials, and API tokens flowing between microservices"
	},
	"cluster_vpc_native_disabled": {
		"id": "GKE-020",
		"name": "VPC-Native Routing Disabled",
		"description": "Check for clusters not using VPC-native (alias IP) networking",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Non-VPC-native clusters use routes-based networking which limits network policy enforcement, prevents direct pod-to-GCP-service communication, and cannot leverage VPC features like Private Google Access or firewall rules at pod IP level"
	},
	"cluster_workload_vulnerability_scanning_disabled": {
		"id": "GKE-021",
		"name": "Workload Vulnerability Scanning Disabled",
		"description": "Check for clusters without workload vulnerability scanning enabled",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Without workload vulnerability scanning, containers with known CVEs run undetected, allowing attackers to exploit publicly disclosed vulnerabilities in OS packages, libraries, and application dependencies"
	}
}

TEST_DEPENDENCIES = {
	"cluster_private_endpoint_disabled": {"clusters"},
	"cluster_legacy_abac_enabled": {"clusters"},
	"cluster_network_policy_disabled": {"clusters"},
	"cluster_master_authorized_networks_disabled": {"clusters"},
	"cluster_pod_security_policy_disabled": {"clusters"},
	"cluster_workload_identity_disabled": {"clusters"},
	"cluster_shielded_nodes_disabled": {"clusters"},
	"cluster_binary_authorization_disabled": {"clusters"},
	"cluster_logging_disabled": {"clusters"},
	"cluster_secrets_encryption_disabled": {"clusters"},
	"nodepool_default_sa": {"clusters"},
	"cluster_metadata_concealment_disabled": {"clusters"},
	"cluster_vpc_sc_missing": {"vpc_perimeters"},
	"cluster_admin_iam_bindings": {"project_policy"},
	"cluster_private_nodes_disabled": {"clusters"},
	"cluster_cos_node_image": {"clusters"},
	"cluster_confidential_nodes_disabled": {"clusters"},
	"cluster_client_certificate_enabled": {"clusters"},
	"cluster_internode_encryption_disabled": {"clusters"},
	"cluster_vpc_native_disabled": {"clusters"},
	"cluster_workload_vulnerability_scanning_disabled": {"clusters"},
}


# Execute shell command and return output/error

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


# Execute command and parse JSON response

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
	print("GCP KUBERNETES ENGINE (GKE) SECURITY SCANNER")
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


# Resolve needed dependency set from selected tests

def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


# Collect all required GKE datasets once per project

def collectCoreGkeData(ctx, neededDeps, workers):
	project = ctx["project"]
	errors = ctx["errors"]
	steps = []

	if "clusters" in neededDeps:
		steps.append(("clusters", ["gcloud", "container", "clusters", "list", f"--project={project}", "--format=json"], "container.clusters.list", "list"))
	if "project_policy" in neededDeps:
		steps.append(("project_policy", ["gcloud", "projects", "get-iam-policy", project, "--format=json"], "projects.get-iam-policy", "dict"))
	if "vpc_perimeters" in neededDeps:
		steps.append(("vpc_perimeters", ["gcloud", "access-context-manager", "perimeters", "list", "--format=json"], "access-context-manager.perimeters.list", "list"))

	if not steps:
		return

	for key, cmdArgs, label, expect in tqdm(steps, desc="    Core collection", unit="step", leave=False):
		ctx[key] = runCmdJsonWithSpinner(
			cmdArgs,
			expect=expect,
			errors=errors,
			label=label,
		)


# Check for clusters without private endpoint enabled

def evaluateClusterPrivateEndpointDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		privateConfig = cluster.get("privateClusterConfig", {})
		if not privateConfig.get("enablePrivateEndpoint", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Private endpoint is not enabled (control plane has public IP)",
			})
	return findings


# Check for clusters with legacy ABAC authorization enabled

def evaluateClusterLegacyAbacEnabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		legacyAbac = cluster.get("legacyAbac", {})
		if legacyAbac.get("enabled", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Legacy ABAC authorization is enabled",
			})
	return findings


# Check for clusters without network policy enabled

def evaluateClusterNetworkPolicyDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		networkPolicy = cluster.get("networkPolicy", {})
		addons = cluster.get("addonsConfig", {})
		networkPolicyAddon = addons.get("networkPolicyConfig", {})
		if not networkPolicy.get("enabled", False) and not networkPolicyAddon.get("disabled", True) == False:
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Network policy is not enabled",
			})
	return findings


# Check for clusters without master authorized networks

def evaluateClusterMasterAuthorizedNetworksDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		masterAuthNetworks = cluster.get("masterAuthorizedNetworksConfig", {})
		if not masterAuthNetworks.get("enabled", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Master authorized networks is not enabled",
			})
	return findings


# Check for clusters without pod security admission

def evaluateClusterPodSecurityPolicyDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		podSecurity = cluster.get("podSecurityPolicyConfig", {})
		if not podSecurity.get("enabled", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Pod Security Policy/Admission is not configured",
			})
	return findings


# Check for clusters without Workload Identity enabled

def evaluateClusterWorkloadIdentityDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		workloadIdentity = cluster.get("workloadIdentityConfig", {})
		if not workloadIdentity.get("workloadPool"):
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Workload Identity is not enabled",
			})
	return findings


# Check for clusters without shielded nodes enabled

def evaluateClusterShieldedNodesDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		shieldedNodes = cluster.get("shieldedNodes", {})
		if not shieldedNodes.get("enabled", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Shielded GKE Nodes is not enabled",
			})
	return findings


# Check for clusters without Binary Authorization enabled

def evaluateClusterBinaryAuthorizationDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		binaryAuth = cluster.get("binaryAuthorization", {})
		if not binaryAuth.get("enabled", False) and not binaryAuth.get("evaluationMode"):
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Binary Authorization is not enabled",
			})
	return findings


# Check for clusters without Cloud Logging enabled

def evaluateClusterLoggingDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		loggingService = cluster.get("loggingService", "")
		if loggingService == "none" or not loggingService:
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Cloud Logging is not enabled",
			})
	return findings


# Check for clusters without application-layer secrets encryption

def evaluateClusterSecretsEncryptionDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		databaseEncryption = cluster.get("databaseEncryption", {})
		if databaseEncryption.get("state") != "ENCRYPTED":
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Application-layer secrets encryption is not enabled",
			})
	return findings


# Check for node pools using default compute service account

def evaluateNodepoolDefaultSa(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		clusterName = cluster.get("name", "")
		location = cluster.get("location", "")
		for pool in cluster.get("nodePools", []):
			poolName = pool.get("name", "")
			nodeConfig = pool.get("config", {})
			serviceAccount = nodeConfig.get("serviceAccount", "default")
			if serviceAccount == "default" or "-compute@developer.gserviceaccount.com" in serviceAccount:
				findings.append({
					"resource": f"{clusterName}/{poolName}",
					"location": location,
					"project": ctx["project"],
					"service_account": serviceAccount,
					"issue": "Node pool uses default compute service account",
				})
	return findings


# Check for clusters without metadata concealment or GKE metadata server

def evaluateClusterMetadataConcealmentDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		for pool in cluster.get("nodePools", []):
			poolName = pool.get("name", "")
			nodeConfig = pool.get("config", {})
			workloadMetadata = nodeConfig.get("workloadMetadataConfig", {})
			mode = workloadMetadata.get("mode", "")
			if mode != "GKE_METADATA":
				findings.append({
					"resource": f"{name}/{poolName}",
					"location": location,
					"project": ctx["project"],
					"metadata_mode": mode or "UNSPECIFIED",
					"issue": "Metadata concealment/GKE metadata server not enabled",
				})
	return findings


# Check if project with GKE clusters is protected by VPC Service Controls

def evaluateClusterVpcScMissing(ctx):
	project = ctx["project"]
	projectInPerimeter = False
	for perimeter in ctx["vpc_perimeters"]:
		resources = perimeter.get("status", {}).get("resources", [])
		for resource in resources:
			if f"projects/{project}" in resource:
				projectInPerimeter = True
				break
		if projectInPerimeter:
			break

	if projectInPerimeter:
		return []
	return [{
		"resource": project,
		"project": project,
		"issue": "Project with GKE clusters is not protected by VPC Service Controls",
	}]


# Check for overly permissive GKE IAM bindings at project level

def evaluateClusterAdminIamBindings(ctx):
	findings = []
	policy = ctx["project_policy"]
	bindings = policy.get("bindings", []) if isinstance(policy, dict) else []
	riskyRoles = [
		"roles/container.admin",
		"roles/container.clusterAdmin",
		"roles/owner",
		"roles/editor",
	]
	for binding in bindings:
		role = binding.get("role", "")
		if role in riskyRoles:
			for member in binding.get("members", []):
				if "allUsers" in member or "allAuthenticatedUsers" in member:
					findings.append({
						"resource": ctx["project"],
						"project": ctx["project"],
						"role": role,
						"member": member,
						"issue": f"Public GKE access via {role} to {member}",
					})
	return findings


# Check for clusters where nodes have external IP addresses

def evaluateClusterPrivateNodesDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		privateConfig = cluster.get("privateClusterConfig", {})
		if not privateConfig.get("enablePrivateNodes", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Private nodes not enabled (nodes have external IPs)",
			})
	return findings


# Check for clusters not using Container-Optimized OS node image

def evaluateClusterCosNodeImage(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		clusterName = cluster.get("name", "")
		location = cluster.get("location", "")
		for pool in cluster.get("nodePools", []):
			poolName = pool.get("name", "")
			nodeConfig = pool.get("config", {})
			imageType = nodeConfig.get("imageType", "")
			if imageType and "COS" not in imageType:
				findings.append({
					"resource": f"{clusterName}/{poolName}",
					"location": location,
					"project": ctx["project"],
					"image_type": imageType,
					"issue": f"Node pool uses {imageType} instead of Container-Optimized OS",
				})
	return findings


# Check for clusters without Confidential GKE Nodes

def evaluateClusterConfidentialNodesDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		confidentialNodes = cluster.get("confidentialNodes", {})
		if not confidentialNodes.get("enabled", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Confidential GKE Nodes not enabled",
			})
	return findings


# Check for clusters with client certificate authentication enabled

def evaluateClusterClientCertificateEnabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		masterAuth = cluster.get("masterAuth", {})
		clientCert = masterAuth.get("clientCertificate", "")
		clientKey = masterAuth.get("clientKey", "")
		if clientCert or clientKey:
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "Client certificate authentication is enabled (non-revocable)",
			})
	return findings


# Check for clusters without inter-node transparent encryption enabled

def evaluateClusterInternodeEncryptionDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		networkConfig = cluster.get("networkConfig", {})
		datapathProvider = networkConfig.get("datapathProvider", "")
		inTransitEncryption = networkConfig.get("enableInTransitEncryption", False)
		if datapathProvider != "ADVANCED_DATAPATH" and not inTransitEncryption:
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"datapath_provider": datapathProvider or "LEGACY_DATAPATH",
				"issue": "Inter-node transparent encryption not enabled (pod traffic unencrypted between nodes)",
			})
	return findings


# Check for clusters not using VPC-native (alias IP) networking

def evaluateClusterVpcNativeDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		ipAllocationPolicy = cluster.get("ipAllocationPolicy", {})
		useIpAliases = ipAllocationPolicy.get("useIpAliases", False)
		if not useIpAliases:
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"issue": "VPC-native networking disabled (routes-based networking limits network isolation)",
			})
	return findings


# Check for clusters without workload vulnerability scanning enabled

def evaluateClusterWorkloadVulnerabilityScanningDisabled(ctx):
	findings = []
	for cluster in ctx["clusters"]:
		name = cluster.get("name", "")
		location = cluster.get("location", "")
		securityPostureConfig = cluster.get("securityPostureConfig", {})
		vulnerabilityMode = securityPostureConfig.get("vulnerabilityMode", "")
		if vulnerabilityMode not in ["VULNERABILITY_BASIC", "VULNERABILITY_ENTERPRISE"]:
			findings.append({
				"resource": name,
				"location": location,
				"project": ctx["project"],
				"vulnerability_mode": vulnerabilityMode or "DISABLED",
				"issue": "Workload vulnerability scanning not enabled (CVEs in running containers undetected)",
			})
	return findings


TEST_EVALUATORS = {
	"cluster_private_endpoint_disabled": evaluateClusterPrivateEndpointDisabled,
	"cluster_legacy_abac_enabled": evaluateClusterLegacyAbacEnabled,
	"cluster_network_policy_disabled": evaluateClusterNetworkPolicyDisabled,
	"cluster_master_authorized_networks_disabled": evaluateClusterMasterAuthorizedNetworksDisabled,
	"cluster_pod_security_policy_disabled": evaluateClusterPodSecurityPolicyDisabled,
	"cluster_workload_identity_disabled": evaluateClusterWorkloadIdentityDisabled,
	"cluster_shielded_nodes_disabled": evaluateClusterShieldedNodesDisabled,
	"cluster_binary_authorization_disabled": evaluateClusterBinaryAuthorizationDisabled,
	"cluster_logging_disabled": evaluateClusterLoggingDisabled,
	"cluster_secrets_encryption_disabled": evaluateClusterSecretsEncryptionDisabled,
	"nodepool_default_sa": evaluateNodepoolDefaultSa,
	"cluster_metadata_concealment_disabled": evaluateClusterMetadataConcealmentDisabled,
	"cluster_vpc_sc_missing": evaluateClusterVpcScMissing,
	"cluster_admin_iam_bindings": evaluateClusterAdminIamBindings,
	"cluster_private_nodes_disabled": evaluateClusterPrivateNodesDisabled,
	"cluster_cos_node_image": evaluateClusterCosNodeImage,
	"cluster_confidential_nodes_disabled": evaluateClusterConfidentialNodesDisabled,
	"cluster_client_certificate_enabled": evaluateClusterClientCertificateEnabled,
	"cluster_internode_encryption_disabled": evaluateClusterInternodeEncryptionDisabled,
	"cluster_vpc_native_disabled": evaluateClusterVpcNativeDisabled,
	"cluster_workload_vulnerability_scanning_disabled": evaluateClusterWorkloadVulnerabilityScanningDisabled,
}


# Build one shared project context for selected tests

def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"clusters": [],
		"project_policy": {},
		"vpc_perimeters": [],
		"errors": [],
		"profile": {},
	}
	deps = getTestDependencies(selectedTests)
	start = time.time()
	collectCoreGkeData(ctx, deps, args.workers)
	ctx["profile"]["core_collection_s"] = time.time() - start
	return ctx


# Run evaluator function for given test key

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
				"zone": finding.get("zone", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", "project", "resource", "zone", "issue", "risk_reason"]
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
		description="GCP GKE Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python gke_security.py --project my-project
  python gke_security.py --project my-project --test cluster_workload_identity_disabled
  python gke_security.py --list-tests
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
		print(f"PROJECT: {project} | GKE Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['clusters'])} GKE cluster(s)")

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
