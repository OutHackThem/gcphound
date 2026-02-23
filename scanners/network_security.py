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
	"firewall_allow_all": {
		"id": "NET-001",
		"name": "Firewall Allow All Traffic",
		"description": "Check for firewall rules allowing all traffic from 0.0.0.0/0",
		"severity": "CRITICAL",
		"cis_benchmark": "3.6",
		"risk_reason": "Firewall rules allowing all protocols from 0.0.0.0/0 expose every port to the internet - immediate full compromise possible"
	},
	"firewall_ssh_open": {
		"id": "NET-002",
		"name": "SSH Open to Internet",
		"description": "Check for firewall rules allowing SSH (22) from 0.0.0.0/0",
		"severity": "HIGH",
		"cis_benchmark": "3.7",
		"risk_reason": "Internet-exposed SSH enables brute force attacks, credential stuffing, and exploitation of SSH vulnerabilities"
	},
	"firewall_rdp_open": {
		"id": "NET-003",
		"name": "RDP Open to Internet",
		"description": "Check for firewall rules allowing RDP (3389) from 0.0.0.0/0",
		"severity": "CRITICAL",
		"cis_benchmark": "3.8",
		"risk_reason": "Internet-exposed RDP is the #1 ransomware entry vector - BlueKeep and other RCE vulnerabilities are actively exploited"
	},
	"firewall_database_open": {
		"id": "NET-004",
		"name": "Database Ports Open to Internet",
		"description": "Check for firewall rules allowing database ports (MySQL, PostgreSQL, MongoDB, Redis) from 0.0.0.0/0",
		"severity": "CRITICAL",
		"cis_benchmark": "N/A",
		"risk_reason": "Internet-exposed databases allow direct data theft, ransomware (MongoDB ransom attacks), and cryptomining (Redis)"
	},
	"firewall_admin_ports_open": {
		"id": "NET-005",
		"name": "Admin/Management Ports Open",
		"description": "Check for firewall rules allowing admin ports (Kubernetes API, Docker, Elasticsearch, Memcached) from 0.0.0.0/0",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "Exposed admin ports allow cluster takeover (K8s API), container escape (Docker), or cache poisoning (Memcached amplification)"
	},
	"ssl_policy_weak_tls": {
		"id": "NET-006",
		"name": "Weak TLS Configuration",
		"description": "Check for SSL policies or proxies with weak TLS versions (1.0/1.1)",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "TLS 1.0/1.1 are vulnerable to POODLE, BEAST, and other attacks allowing traffic decryption and MITM"
	},
	"load_balancer_http_enabled": {
		"id": "NET-007",
		"name": "HTTP Enabled on HTTPS Load Balancer",
		"description": "Check for load balancers accepting unencrypted HTTP traffic",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "HTTP traffic can be intercepted for credential theft, session hijacking, and sensitive data exposure"
	},
	"backend_service_no_iap": {
		"id": "NET-008",
		"name": "Backend Service Without IAP",
		"description": "Check for internet-facing backend services without Identity-Aware Proxy protection",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Backend services without IAP rely only on application-level auth which can be bypassed via vulnerabilities"
	},
	"backend_no_cloud_armor": {
		"id": "NET-009",
		"name": "Backend Without Cloud Armor",
		"description": "Check for internet-facing backends without Cloud Armor WAF protection",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Without WAF protection, backends are vulnerable to SQLi, XSS, and other OWASP Top 10 attacks"
	},
	"vpc_peering_external": {
		"id": "NET-010",
		"name": "VPC Peering to External Projects",
		"description": "Check for VPC peering connections to projects outside the organization",
		"severity": "HIGH",
		"cis_benchmark": "N/A",
		"risk_reason": "VPC peering to external projects creates lateral movement paths if the external project is compromised"
	},
	"firewall_egress_unrestricted": {
		"id": "NET-011",
		"name": "Unrestricted Egress to Internet",
		"description": "Check for firewall rules allowing all egress to 0.0.0.0/0",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "Unrestricted egress allows data exfiltration, C2 communication, and cryptomining traffic to external destinations"
	},
	"firewall_high_priority_allow": {
		"id": "NET-012",
		"name": "High Priority Allow Rules",
		"description": "Check for high priority (0-100) allow rules that may override security policies",
		"severity": "MEDIUM",
		"cis_benchmark": "N/A",
		"risk_reason": "High priority allow rules override deny rules and may create unintended access paths around security controls"
	}
}

TEST_DEPENDENCIES = {
	"firewall_allow_all": {"firewalls"},
	"firewall_ssh_open": {"firewalls"},
	"firewall_rdp_open": {"firewalls"},
	"firewall_database_open": {"firewalls"},
	"firewall_admin_ports_open": {"firewalls"},
	"ssl_policy_weak_tls": {"ssl_policies", "https_proxies"},
	"load_balancer_http_enabled": {"http_proxies"},
	"backend_service_no_iap": {"backend_services"},
	"backend_no_cloud_armor": {"backend_services"},
	"vpc_peering_external": {"networks", "ancestors"},
	"firewall_egress_unrestricted": {"firewalls"},
	"firewall_high_priority_allow": {"firewalls"},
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
	print("GCP NETWORK SECURITY SCANNER")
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


# Resolve needed data dependencies from selected tests

def getTestDependencies(selectedTests):
	deps = set()
	for testKey in selectedTests:
		deps.update(TEST_DEPENDENCIES.get(testKey, set()))
	return deps


# Collect project-level network datasets once per project

def collectCoreNetworkData(ctx, neededDeps, workers):
	project = ctx["project"]
	errors = ctx["errors"]
	steps = []

	if "firewalls" in neededDeps:
		steps.append(("firewalls", ["gcloud", "compute", "firewall-rules", "list", f"--project={project}", "--format=json"], "compute.firewall-rules.list", "list"))
	if "ssl_policies" in neededDeps:
		steps.append(("ssl_policies", ["gcloud", "compute", "ssl-policies", "list", f"--project={project}", "--format=json"], "compute.ssl-policies.list", "list"))
	if "https_proxies" in neededDeps:
		steps.append(("https_proxies", ["gcloud", "compute", "target-https-proxies", "list", f"--project={project}", "--format=json"], "compute.target-https-proxies.list", "list"))
	if "http_proxies" in neededDeps:
		steps.append(("http_proxies", ["gcloud", "compute", "target-http-proxies", "list", f"--project={project}", "--format=json"], "compute.target-http-proxies.list", "list"))
	if "backend_services" in neededDeps:
		steps.append(("backend_services", ["gcloud", "compute", "backend-services", "list", f"--project={project}", "--format=json"], "compute.backend-services.list", "list"))
	if "networks" in neededDeps:
		steps.append(("networks", ["gcloud", "compute", "networks", "list", f"--project={project}", "--format=json"], "compute.networks.list", "list"))
	if "ancestors" in neededDeps:
		steps.append(("ancestors", ["gcloud", "projects", "get-ancestors", project, "--format=json"], "projects.get-ancestors", "list"))

	if not steps:
		return

	if workers <= 1:
		for key, cmdArgs, label, expect in tqdm(steps, desc="    Core collection", unit="step", leave=False):
			ctx[key] = runCmdJsonWithSpinner(
				cmdArgs,
				expect=expect,
				errors=errors,
				label=label,
			)
		return

	def fetch(key, cmdArgs, label, expect):
		return key, runCmdJson(cmdArgs, expect=expect, errors=errors, label=label)

	with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
		futures = {
			executor.submit(fetch, key, cmdArgs, label, expect): key
			for key, cmdArgs, label, expect in steps
		}
		for future in tqdm(as_completed(futures), total=len(futures), desc="    Core collection", unit="step", leave=False):
			key, data = future.result()
			ctx[key] = data


# Check if a specific port is allowed in firewall rules

def checkPortInRules(allowedRules, targetPort):
	for rule in allowedRules:
		ipProtocol = rule.get("IPProtocol", "")
		ports = rule.get("ports", [])

		if ipProtocol == "all":
			return True
		if ipProtocol in ["tcp", "udp"]:
			if not ports:
				return True
			for port in ports:
				if "-" in str(port):
					start, end = port.split("-")
					if int(start) <= targetPort <= int(end):
						return True
				elif str(targetPort) == str(port):
					return True
	return False


# NET-001: Check for firewall rules allowing all traffic from 0.0.0.0/0

def evaluateFirewallAllowAll(ctx):
	findings = []
	for fw in ctx["firewalls"]:
		name         = fw.get("name", "")
		fwId         = fw.get("id", "")
		direction    = fw.get("direction", "")
		sourceRanges = fw.get("sourceRanges", [])
		allowed      = fw.get("allowed", [])
		network      = fw.get("network", "").split("/")[-1]
		disabled     = fw.get("disabled", False)

		if disabled:
			continue

		if "0.0.0.0/0" in sourceRanges and direction == "INGRESS":
			for rule in allowed:
				if rule.get("IPProtocol") == "all":
					findings.append({
						"resource": name,
						"resourceId": fwId,
						"network": network,
						"project": ctx["project"],
						"sourceRanges": ", ".join(sourceRanges),
						"issue": f"CRITICAL: Firewall {name} allows ALL traffic from internet (0.0.0.0/0)"
					})
	return findings


# NET-002: Check for firewall rules allowing SSH (22) from 0.0.0.0/0

def evaluateFirewallSshOpen(ctx):
	findings = []
	for fw in ctx["firewalls"]:
		name         = fw.get("name", "")
		fwId         = fw.get("id", "")
		direction    = fw.get("direction", "")
		sourceRanges = fw.get("sourceRanges", [])
		allowed      = fw.get("allowed", [])
		network      = fw.get("network", "").split("/")[-1]
		targetTags   = fw.get("targetTags", [])
		disabled     = fw.get("disabled", False)

		if disabled:
			continue

		if "0.0.0.0/0" in sourceRanges and direction == "INGRESS" and checkPortInRules(allowed, 22):
			findings.append({
				"resource": name,
				"resourceId": fwId,
				"network": network,
				"targetTags": ", ".join(targetTags) if targetTags else "all instances",
				"project": ctx["project"],
				"issue": f"SSH (port 22) exposed to internet on {network} - targets: {targetTags or 'all'}"
			})
	return findings


# NET-003: Check for firewall rules allowing RDP (3389) from 0.0.0.0/0

def evaluateFirewallRdpOpen(ctx):
	findings = []
	for fw in ctx["firewalls"]:
		name         = fw.get("name", "")
		fwId         = fw.get("id", "")
		direction    = fw.get("direction", "")
		sourceRanges = fw.get("sourceRanges", [])
		allowed      = fw.get("allowed", [])
		network      = fw.get("network", "").split("/")[-1]
		targetTags   = fw.get("targetTags", [])
		disabled     = fw.get("disabled", False)

		if disabled:
			continue

		if "0.0.0.0/0" in sourceRanges and direction == "INGRESS" and checkPortInRules(allowed, 3389):
			findings.append({
				"resource": name,
				"resourceId": fwId,
				"network": network,
				"targetTags": ", ".join(targetTags) if targetTags else "all instances",
				"project": ctx["project"],
				"issue": "CRITICAL: RDP (port 3389) exposed to internet - ransomware entry point"
			})
	return findings


# NET-004: Check for database ports open to internet

def evaluateFirewallDatabaseOpen(ctx):
	findings = []
	databasePorts = {
		3306: "MySQL",
		5432: "PostgreSQL",
		27017: "MongoDB",
		27018: "MongoDB",
		6379: "Redis",
		6380: "Redis",
		1433: "MSSQL",
		1521: "Oracle",
		5984: "CouchDB",
		9042: "Cassandra"
	}

	for fw in ctx["firewalls"]:
		name         = fw.get("name", "")
		fwId         = fw.get("id", "")
		direction    = fw.get("direction", "")
		sourceRanges = fw.get("sourceRanges", [])
		allowed      = fw.get("allowed", [])
		network      = fw.get("network", "").split("/")[-1]
		disabled     = fw.get("disabled", False)

		if disabled:
			continue

		if "0.0.0.0/0" in sourceRanges and direction == "INGRESS":
			exposedDbs = []
			for port, dbName in databasePorts.items():
				if checkPortInRules(allowed, port):
					exposedDbs.append(f"{dbName}:{port}")

			if exposedDbs:
				findings.append({
					"resource": name,
					"resourceId": fwId,
					"network": network,
					"exposed_ports": ", ".join(exposedDbs),
					"project": ctx["project"],
					"issue": f"Database ports exposed to internet: {', '.join(exposedDbs)}"
				})
	return findings


# NET-005: Check for admin/management ports open to internet

def evaluateFirewallAdminPortsOpen(ctx):
	findings = []
	adminPorts = {
		6443: "Kubernetes API",
		10250: "Kubelet API",
		2375: "Docker (unencrypted)",
		2376: "Docker (TLS)",
		9200: "Elasticsearch HTTP",
		9300: "Elasticsearch Transport",
		11211: "Memcached",
		8080: "Common Admin",
		8443: "Alt HTTPS Admin",
		5601: "Kibana",
		9090: "Prometheus",
		3000: "Grafana",
		15672: "RabbitMQ Management"
	}

	for fw in ctx["firewalls"]:
		name         = fw.get("name", "")
		fwId         = fw.get("id", "")
		direction    = fw.get("direction", "")
		sourceRanges = fw.get("sourceRanges", [])
		allowed      = fw.get("allowed", [])
		network      = fw.get("network", "").split("/")[-1]
		disabled     = fw.get("disabled", False)

		if disabled:
			continue

		if "0.0.0.0/0" in sourceRanges and direction == "INGRESS":
			exposedAdmin = []
			for port, service in adminPorts.items():
				if checkPortInRules(allowed, port):
					exposedAdmin.append(f"{service}:{port}")

			if exposedAdmin:
				findings.append({
					"resource": name,
					"resourceId": fwId,
					"network": network,
					"exposed_ports": ", ".join(exposedAdmin),
					"project": ctx["project"],
					"issue": f"Admin ports exposed to internet: {', '.join(exposedAdmin)}"
				})
	return findings


# NET-006: Check for weak TLS configurations

def evaluateSslPolicyWeakTls(ctx):
	findings = []
	weakTlsVersions = ["TLS_1_0", "TLS_1_1"]

	for policy in ctx["ssl_policies"]:
		name     = policy.get("name", "")
		policyId = policy.get("id", "")
		minTls   = policy.get("minTlsVersion", "")
		profile  = policy.get("profile", "")

		if minTls in weakTlsVersions:
			findings.append({
				"resource": name,
				"resourceId": policyId,
				"min_tls": minTls,
				"project": ctx["project"],
				"issue": f"SSL policy allows weak TLS {minTls} - vulnerable to POODLE/BEAST"
			})
		if profile == "COMPATIBLE":
			findings.append({
				"resource": name,
				"resourceId": policyId,
				"profile": profile,
				"project": ctx["project"],
				"issue": "SSL policy uses COMPATIBLE profile - allows weak ciphers"
			})

	for proxy in ctx["https_proxies"]:
		name      = proxy.get("name", "")
		proxyId   = proxy.get("id", "")
		sslPolicy = proxy.get("sslPolicy", "")

		if not sslPolicy:
			findings.append({
				"resource": name,
				"resourceId": proxyId,
				"project": ctx["project"],
				"issue": "HTTPS proxy has no SSL policy - defaults to TLS 1.0 allowed"
			})

	return findings


# NET-007: Check for load balancers accepting HTTP traffic

def evaluateLoadBalancerHttpEnabled(ctx):
	findings = []
	for proxy in ctx["http_proxies"]:
		name    = proxy.get("name", "")
		proxyId = proxy.get("id", "")
		urlMap  = proxy.get("urlMap", "").split("/")[-1]

		findings.append({
			"resource": name,
			"resourceId": proxyId,
			"url_map": urlMap,
			"project": ctx["project"],
			"issue": f"HTTP proxy {name} accepts unencrypted traffic - credentials can be intercepted"
		})
	return findings


# NET-008: Check for internet-facing backends without IAP

def evaluateBackendServiceNoIap(ctx):
	findings = []
	for backend in ctx["backend_services"]:
		name                = backend.get("name", "")
		backendId           = backend.get("id", "")
		iap                 = backend.get("iap", {})
		loadBalancingScheme = backend.get("loadBalancingScheme", "")

		if loadBalancingScheme not in ["EXTERNAL", "EXTERNAL_MANAGED"]:
			continue

		if not iap.get("enabled", False):
			findings.append({
				"resource": name,
				"resourceId": backendId,
				"scheme": loadBalancingScheme,
				"project": ctx["project"],
				"issue": f"External backend {name} has no IAP protection - relies only on app-level auth"
			})
	return findings


# NET-009: Check for internet-facing backends without Cloud Armor

def evaluateBackendNoCloudArmor(ctx):
	findings = []
	for backend in ctx["backend_services"]:
		name                = backend.get("name", "")
		backendId           = backend.get("id", "")
		securityPolicy      = backend.get("securityPolicy", "")
		loadBalancingScheme = backend.get("loadBalancingScheme", "")

		if loadBalancingScheme not in ["EXTERNAL", "EXTERNAL_MANAGED"]:
			continue

		if not securityPolicy:
			findings.append({
				"resource": name,
				"resourceId": backendId,
				"scheme": loadBalancingScheme,
				"project": ctx["project"],
				"issue": f"External backend {name} has no Cloud Armor WAF - vulnerable to SQLi/XSS"
			})
	return findings


# NET-010: Check for VPC peering to external projects

def evaluateVpcPeeringExternal(ctx):
	findings = []
	project = ctx["project"]

	for network in ctx["networks"]:
		networkName = network.get("name", "")
		peerings = network.get("peerings", [])

		for peering in peerings:
			peeringName = peering.get("name", "")
			peerNetwork = peering.get("network", "")
			state = peering.get("state", "")

			if state != "ACTIVE":
				continue

			if "/projects/" in peerNetwork:
				peerProject = peerNetwork.split("/projects/")[1].split("/")[0]
				if peerProject != project:
					findings.append({
						"resource": f"{networkName}/{peeringName}",
						"network": networkName,
						"peer_project": peerProject,
						"peer_network": peerNetwork.split("/")[-1],
						"project": project,
						"issue": f"VPC {networkName} peered to external project {peerProject} - lateral movement risk"
					})

	return findings


# NET-011: Check for unrestricted egress rules

def evaluateFirewallEgressUnrestricted(ctx):
	findings = []
	for fw in ctx["firewalls"]:
		name       = fw.get("name", "")
		fwId       = fw.get("id", "")
		direction  = fw.get("direction", "")
		destRanges = fw.get("destinationRanges", [])
		allowed    = fw.get("allowed", [])
		network    = fw.get("network", "").split("/")[-1]
		priority   = fw.get("priority", 1000)
		disabled   = fw.get("disabled", False)

		if disabled:
			continue

		if direction == "EGRESS" and "0.0.0.0/0" in destRanges:
			for rule in allowed:
				if rule.get("IPProtocol") == "all" and priority > 500:
					findings.append({
						"resource": name,
						"resourceId": fwId,
						"network": network,
						"priority": priority,
						"project": ctx["project"],
						"issue": f"Unrestricted egress to internet on {network} - data exfiltration possible"
					})
	return findings


# NET-012: Check for high priority allow rules that may override security

def evaluateFirewallHighPriorityAllow(ctx):
	findings = []
	for fw in ctx["firewalls"]:
		name         = fw.get("name", "")
		fwId         = fw.get("id", "")
		direction    = fw.get("direction", "")
		action       = "ALLOW" if fw.get("allowed") else "DENY"
		priority     = fw.get("priority", 1000)
		network      = fw.get("network", "").split("/")[-1]
		sourceRanges = fw.get("sourceRanges", [])
		disabled     = fw.get("disabled", False)

		if disabled:
			continue

		if priority <= 100 and action == "ALLOW" and direction == "INGRESS":
			if "0.0.0.0/0" in sourceRanges or not sourceRanges:
				findings.append({
					"resource": name,
					"resourceId": fwId,
					"network": network,
					"priority": priority,
					"sourceRanges": ", ".join(sourceRanges) if sourceRanges else "all",
					"project": ctx["project"],
					"issue": f"High priority ({priority}) allow rule may override security deny rules"
				})

	return findings


TEST_EVALUATORS = {
	"firewall_allow_all": evaluateFirewallAllowAll,
	"firewall_ssh_open": evaluateFirewallSshOpen,
	"firewall_rdp_open": evaluateFirewallRdpOpen,
	"firewall_database_open": evaluateFirewallDatabaseOpen,
	"firewall_admin_ports_open": evaluateFirewallAdminPortsOpen,
	"ssl_policy_weak_tls": evaluateSslPolicyWeakTls,
	"load_balancer_http_enabled": evaluateLoadBalancerHttpEnabled,
	"backend_service_no_iap": evaluateBackendServiceNoIap,
	"backend_no_cloud_armor": evaluateBackendNoCloudArmor,
	"vpc_peering_external": evaluateVpcPeeringExternal,
	"firewall_egress_unrestricted": evaluateFirewallEgressUnrestricted,
	"firewall_high_priority_allow": evaluateFirewallHighPriorityAllow,
}


# Build project context once and collect only required datasets

def buildProjectContext(project, selectedTests, args):
	ctx = {
		"project": project,
		"firewalls": [],
		"ssl_policies": [],
		"https_proxies": [],
		"http_proxies": [],
		"backend_services": [],
		"networks": [],
		"ancestors": [],
		"errors": [],
		"profile": {},
	}
	deps = getTestDependencies(selectedTests)
	start = time.time()
	collectCoreNetworkData(ctx, deps, args.workers)
	ctx["profile"]["core_collection_s"] = time.time() - start
	return ctx


# Run evaluator for a selected test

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
				"resourceId": finding.get("resourceId", ""),
				"network": finding.get("network", ""),
				"exposed_ports": finding.get("exposed_ports", ""),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", "project", "resource", "resourceId", "network", "exposed_ports", "issue", "risk_reason"]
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
		description="GCP Network Security Scanner",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  python network_security.py --project my-project
  python network_security.py --project my-project --test firewall_ssh_open
  python network_security.py --list-tests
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
		print(f"PROJECT: {project} | Network Security")
		print(f"{'=' * 70}")

		ctx = buildProjectContext(project, selectedTests, args)
		print(f"  Found {len(ctx['firewalls'])} firewall rule(s)")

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
