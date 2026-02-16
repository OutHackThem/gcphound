#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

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

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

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
	projectsOutput = runCmd("gcloud projects list --format='value(projectId)'")
	if not projectsOutput:
		return []
	return projectsOutput.strip().split("\n")


# Check for clusters without private endpoint enabled
def testClusterPrivateEndpointDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		privateConfig = cluster.get("privateClusterConfig", {})
		if not privateConfig.get("enablePrivateEndpoint", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Private endpoint is not enabled (control plane has public IP)"
			})
	return findings

# Check for clusters with legacy ABAC authorization enabled
def testClusterLegacyAbacEnabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		legacyAbac = cluster.get("legacyAbac", {})
		if legacyAbac.get("enabled", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Legacy ABAC authorization is enabled"
			})
	return findings

# Check for clusters without network policy enabled
def testClusterNetworkPolicyDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		networkPolicy      = cluster.get("networkPolicy", {})
		addons             = cluster.get("addonsConfig", {})
		networkPolicyAddon = addons.get("networkPolicyConfig", {})
		
		if not networkPolicy.get("enabled", False) and not networkPolicyAddon.get("disabled", True) == False:
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Network policy is not enabled"
			})
	return findings

# Check for clusters without master authorized networks
def testClusterMasterAuthorizedNetworksDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		masterAuthNetworks = cluster.get("masterAuthorizedNetworksConfig", {})
		if not masterAuthNetworks.get("enabled", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Master authorized networks is not enabled"
			})
	return findings

# Check for clusters without pod security admission
def testClusterPodSecurityPolicyDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		podSecurity = cluster.get("podSecurityPolicyConfig", {})
		if not podSecurity.get("enabled", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Pod Security Policy/Admission is not configured"
			})
	return findings

# Check for clusters without Workload Identity enabled
def testClusterWorkloadIdentityDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		workloadIdentity = cluster.get("workloadIdentityConfig", {})
		if not workloadIdentity.get("workloadPool"):
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Workload Identity is not enabled"
			})
	return findings

# Check for clusters without shielded nodes enabled
def testClusterShieldedNodesDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		shieldedNodes = cluster.get("shieldedNodes", {})
		if not shieldedNodes.get("enabled", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Shielded GKE Nodes is not enabled"
			})
	return findings

# Check for clusters without Binary Authorization enabled
def testClusterBinaryAuthorizationDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		binaryAuth = cluster.get("binaryAuthorization", {})
		if not binaryAuth.get("enabled", False) and not binaryAuth.get("evaluationMode"):
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Binary Authorization is not enabled"
			})
	return findings

# Check for clusters without Cloud Logging enabled
def testClusterLoggingDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		loggingService = cluster.get("loggingService", "")
		if loggingService == "none" or not loggingService:
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Cloud Logging is not enabled"
			})
	return findings

# Check for clusters without application-layer secrets encryption
def testClusterSecretsEncryptionDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		databaseEncryption = cluster.get("databaseEncryption", {})
		if databaseEncryption.get("state") != "ENCRYPTED":
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Application-layer secrets encryption is not enabled"
			})
	return findings

# Check for node pools using default compute service account
def testNodepoolDefaultSa(project, clusters):
	findings = []
	for cluster in clusters:
		clusterName = cluster.get("name", "")
		location    = cluster.get("location", "")
		
		nodePools = cluster.get("nodePools", [])
		for pool in nodePools:
			poolName       = pool.get("name", "")
			nodeConfig     = pool.get("config", {})
			serviceAccount = nodeConfig.get("serviceAccount", "default")
			
			if serviceAccount == "default" or "-compute@developer.gserviceaccount.com" in serviceAccount:
				findings.append({
					"resource": f"{clusterName}/{poolName}",
					"location": location,
					"project": project,
					"service_account": serviceAccount,
					"issue": "Node pool uses default compute service account"
				})
	return findings

# Check for clusters without metadata concealment or GKE metadata server
def testClusterMetadataConcealmentDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		nodePools = cluster.get("nodePools", [])
		for pool in nodePools:
			poolName         = pool.get("name", "")
			nodeConfig       = pool.get("config", {})
			workloadMetadata = nodeConfig.get("workloadMetadataConfig", {})
			mode             = workloadMetadata.get("mode", "")
			
			# GKE_METADATA is the secure option (uses GKE metadata server)
			if mode != "GKE_METADATA":
				findings.append({
					"resource": f"{name}/{poolName}",
					"location": location,
					"project": project,
					"metadata_mode": mode or "UNSPECIFIED",
					"issue": "Metadata concealment/GKE metadata server not enabled"
				})
	return findings

# Check if project with GKE clusters is protected by VPC Service Controls
def testClusterVpcScMissing(project):
	findings = []
	
	perimetersJson = runCmd(
		f"gcloud access-context-manager perimeters list --format=json 2>/dev/null"
	)
	
	projectInPerimeter = False
	if perimetersJson:
		try:
			perimeters = json.loads(perimetersJson)
			for perimeter in perimeters:
				resources = perimeter.get("status", {}).get("resources", [])
				for resource in resources:
					if f"projects/{project}" in resource:
						projectInPerimeter = True
						break
		except json.JSONDecodeError:
			pass
	
	if not projectInPerimeter:
		findings.append({
			"resource": project,
			"project": project,
			"issue": "Project with GKE clusters is not protected by VPC Service Controls"
		})
	
	return findings

# Check for overly permissive GKE IAM bindings at project level
def testClusterAdminIamBindings(project):
	findings = []
	
	iamJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	if iamJson:
		try:
			policy   = json.loads(iamJson)
			bindings = policy.get("bindings", [])
			
			riskyRoles = [
				"roles/container.admin",
				"roles/container.clusterAdmin",
				"roles/owner",
				"roles/editor"
			]
			
			for binding in bindings:
				role = binding.get("role", "")
				if role in riskyRoles:
					members = binding.get("members", [])
					for member in members:
						if "allUsers" in member or "allAuthenticatedUsers" in member:
							findings.append({
								"resource": project,
								"project": project,
								"role": role,
								"member": member,
								"issue": f"Public GKE access via {role} to {member}"
							})
		except json.JSONDecodeError:
			pass
	
	return findings

# Check for clusters where nodes have external IP addresses
def testClusterPrivateNodesDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		privateConfig = cluster.get("privateClusterConfig", {})
		if not privateConfig.get("enablePrivateNodes", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Private nodes not enabled (nodes have external IPs)"
			})
	return findings

# Check for clusters not using Container-Optimized OS node image
def testClusterCosNodeImage(project, clusters):
	findings = []
	for cluster in clusters:
		clusterName = cluster.get("name", "")
		location    = cluster.get("location", "")
		
		nodePools = cluster.get("nodePools", [])
		for pool in nodePools:
			poolName   = pool.get("name", "")
			nodeConfig = pool.get("config", {})
			imageType  = nodeConfig.get("imageType", "")
			
			# COS_CONTAINERD is the recommended secure option
			if imageType and "COS" not in imageType:
				findings.append({
					"resource": f"{clusterName}/{poolName}",
					"location": location,
					"project": project,
					"image_type": imageType,
					"issue": f"Node pool uses {imageType} instead of Container-Optimized OS"
				})
	return findings

# Check for clusters without Confidential GKE Nodes
def testClusterConfidentialNodesDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		confidentialNodes = cluster.get("confidentialNodes", {})
		if not confidentialNodes.get("enabled", False):
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Confidential GKE Nodes not enabled"
			})
	return findings

# Check for clusters with client certificate authentication enabled
def testClusterClientCertificateEnabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		masterAuth = cluster.get("masterAuth", {})
		clientCert = masterAuth.get("clientCertificate", "")
		clientKey  = masterAuth.get("clientKey", "")
		
		if clientCert or clientKey:
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "Client certificate authentication is enabled (non-revocable)"
			})
	return findings

# Check for clusters without inter-node transparent encryption enabled
def testClusterInternodeEncryptionDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		# Check network config for in-transit encryption
		networkConfig    = cluster.get("networkConfig", {})
		datapathProvider = networkConfig.get("datapathProvider", "")
		
		# Also check for enableInTransitEncryption (explicit setting)
		inTransitEncryption = networkConfig.get("enableInTransitEncryption", False)
		
		# Dataplane V2 (ADVANCED_DATAPATH) includes WireGuard-based encryption
		if datapathProvider != "ADVANCED_DATAPATH" and not inTransitEncryption:
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"datapath_provider": datapathProvider or "LEGACY_DATAPATH",
				"issue": "Inter-node transparent encryption not enabled (pod traffic unencrypted between nodes)"
			})
	return findings

# Check for clusters not using VPC-native (alias IP) networking
def testClusterVpcNativeDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		# Check for VPC-native / alias IP configuration
		ipAllocationPolicy     = cluster.get("ipAllocationPolicy", {})
		useIpAliases           = ipAllocationPolicy.get("useIpAliases", False)
		clusterSecondaryRange  = ipAllocationPolicy.get("clusterSecondaryRangeName", "")
		servicesSecondaryRange = ipAllocationPolicy.get("servicesSecondaryRangeName", "")
		
		if not useIpAliases:
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"issue": "VPC-native networking disabled (routes-based networking limits network isolation)"
			})
	return findings

# Check for clusters without workload vulnerability scanning enabled
def testClusterWorkloadVulnerabilityScanningDisabled(project, clusters):
	findings = []
	for cluster in clusters:
		name     = cluster.get("name", "")
		location = cluster.get("location", "")
		
		# Check Security Posture config for workload vulnerability scanning
		securityPostureConfig = cluster.get("securityPostureConfig", {})
		vulnerabilityMode     = securityPostureConfig.get("vulnerabilityMode", "")
		
		# VULNERABILITY_DISABLED or VULNERABILITY_MODE_UNSPECIFIED means not enabled
		# VULNERABILITY_BASIC or VULNERABILITY_ENTERPRISE means enabled
		if vulnerabilityMode not in ["VULNERABILITY_BASIC", "VULNERABILITY_ENTERPRISE"]:
			findings.append({
				"resource": name,
				"location": location,
				"project": project,
				"vulnerability_mode": vulnerabilityMode or "DISABLED",
				"issue": "Workload vulnerability scanning not enabled (CVEs in running containers undetected)"
			})
	return findings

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
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
		              "project", "resource", "zone", "issue", "risk_reason"]
		with open(csvFile, 'w', newline='') as f:
			writer = csv.DictWriter(f, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
	else:
		print(f"\n[+] No findings to save")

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
	args = parser.parse_args()

	if args.list_tests:
		printTests()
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
		"findings": {}
	}

	for project in projects:
		print(f"\n{'='*70}")
		print(f"PROJECT: {project}")
		print(f"{'='*70}")

		# Fetch clusters
		clustersJson = runCmd(f"gcloud container clusters list --project={project} --format=json 2>/dev/null")
		clusters     = json.loads(clustersJson) if clustersJson else []
		print(f"  Found {len(clusters)} GKE cluster(s)")

		if not clusters:
			print("  No clusters to scan")
			# Still run project-level tests
			projectTests = {
				"cluster_vpc_sc_missing": (testClusterVpcScMissing, [project]),
				"cluster_admin_iam_bindings": (testClusterAdminIamBindings, [project]),
			}
			for testKey, (testFunc, testArgs) in projectTests.items():
				if args.test and args.test != testKey:
					continue
				testInfo = TESTS[testKey]
				print(f"\n  [{testInfo['id']}] Running: {testInfo['name']}...")
				findings = testFunc(*testArgs)
				if findings:
					print(f"      FAIL: {len(findings)} finding(s)")
					for f in findings:
						print(f"        - {f.get('resource', 'N/A')}: {f.get('issue', '')}")
				else:
					print(f"      PASS: No issues found")
				if testKey not in allResults["findings"]:
					allResults["findings"][testKey] = []
				allResults["findings"][testKey].extend(findings)
			continue

		# Run tests
		testFunctions = {
			"cluster_private_endpoint_disabled": (testClusterPrivateEndpointDisabled, [project, clusters]),
			"cluster_legacy_abac_enabled": (testClusterLegacyAbacEnabled, [project, clusters]),
			"cluster_network_policy_disabled": (testClusterNetworkPolicyDisabled, [project, clusters]),
			"cluster_master_authorized_networks_disabled": (testClusterMasterAuthorizedNetworksDisabled, [project, clusters]),
			"cluster_pod_security_policy_disabled": (testClusterPodSecurityPolicyDisabled, [project, clusters]),
			"cluster_workload_identity_disabled": (testClusterWorkloadIdentityDisabled, [project, clusters]),
			"cluster_shielded_nodes_disabled": (testClusterShieldedNodesDisabled, [project, clusters]),
			"cluster_binary_authorization_disabled": (testClusterBinaryAuthorizationDisabled, [project, clusters]),
			"cluster_logging_disabled": (testClusterLoggingDisabled, [project, clusters]),
			"cluster_secrets_encryption_disabled": (testClusterSecretsEncryptionDisabled, [project, clusters]),
			"nodepool_default_sa": (testNodepoolDefaultSa, [project, clusters]),
			"cluster_metadata_concealment_disabled": (testClusterMetadataConcealmentDisabled, [project, clusters]),
			"cluster_vpc_sc_missing": (testClusterVpcScMissing, [project]),
			"cluster_admin_iam_bindings": (testClusterAdminIamBindings, [project]),
			"cluster_private_nodes_disabled": (testClusterPrivateNodesDisabled, [project, clusters]),
			"cluster_cos_node_image": (testClusterCosNodeImage, [project, clusters]),
			"cluster_confidential_nodes_disabled": (testClusterConfidentialNodesDisabled, [project, clusters]),
			"cluster_client_certificate_enabled": (testClusterClientCertificateEnabled, [project, clusters]),
			"cluster_internode_encryption_disabled": (testClusterInternodeEncryptionDisabled, [project, clusters]),
			"cluster_vpc_native_disabled": (testClusterVpcNativeDisabled, [project, clusters]),
			"cluster_workload_vulnerability_scanning_disabled": (testClusterWorkloadVulnerabilityScanningDisabled, [project, clusters]),
		}

		for testKey, (testFunc, testArgs) in testFunctions.items():
			if args.test and args.test != testKey:
				continue
				
			testInfo = TESTS[testKey]
			print(f"\n  [{testInfo['id']}] Running: {testInfo['name']}...")
			
			findings = testFunc(*testArgs)
			
			if findings:
				print(f"      FAIL: {len(findings)} finding(s)")
				for f in findings:
					print(f"        - {f.get('resource', 'N/A')}: {f.get('issue', '')}")
			else:
				print(f"      PASS: No issues found")
			
			if testKey not in allResults["findings"]:
				allResults["findings"][testKey] = []
			allResults["findings"][testKey].extend(findings)

	# Final Summary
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
