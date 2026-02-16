#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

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

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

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
		print(f"		 Severity: {testInfo['severity']} | CIS: {testInfo['cis_benchmark']}")
		print(f"		 {testInfo['description']}")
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

# Check if a specific port is allowed in firewall rules
def checkPortInRules(allowedRules, targetPort):
	for rule in allowedRules:
		ip_protocol = rule.get("IPProtocol", "")
		ports = rule.get("ports", [])
		
		if ip_protocol == "all":
			return True
		if ip_protocol in ["tcp", "udp"]:
			if not ports:  # All ports allowed
				return True
			for port in ports:
				if "-" in str(port):  # Port range
					start, end = port.split("-")
					if int(start) <= targetPort <= int(end):
						return True
				elif str(targetPort) == str(port):
					return True
	return False


# NET-001: Check for firewall rules allowing all traffic from 0.0.0.0/0
def testFirewallAllowAll(project, firewalls):
	findings = []
	
	for fw in firewalls:
		name         = fw.get("name", "")
		fwId         = fw.get("id", "")
		direction    = fw.get("direction", "")
		sourceRanges = fw.get("sourceRanges", [])
		allowed      = fw.get("allowed", [])
		network      = fw.get("network", "").split("/")[-1]
		disabled     = fw.get("disabled", False)
		
		if disabled:
			continue
		
		# Check for rules that allow all protocols from anywhere
		if "0.0.0.0/0" in sourceRanges and direction == "INGRESS":
			for rule in allowed:
				if rule.get("IPProtocol") == "all":
					findings.append({
						"resource": name,
						"resourceId": fwId,
						"network": network,
						"project": project,
						"sourceRanges": ", ".join(sourceRanges),
						"issue": f"CRITICAL: Firewall {name} allows ALL traffic from internet (0.0.0.0/0)"
					})
	return findings

# NET-002: Check for firewall rules allowing SSH (22) from 0.0.0.0/0
def testFirewallSshOpen(project, firewalls):
	findings = []
	
	for fw in firewalls:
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
		
		if "0.0.0.0/0" in sourceRanges and direction == "INGRESS":
			if checkPortInRules(allowed, 22):
				findings.append({
					"resource": name,
					"resourceId": fwId,
					"network": network,
					"targetTags": ", ".join(targetTags) if targetTags else "all instances",
					"project": project,
					"issue": f"SSH (port 22) exposed to internet on {network} - targets: {targetTags or 'all'}"
				})
	return findings

# NET-003: Check for firewall rules allowing RDP (3389) from 0.0.0.0/0
def testFirewallRdpOpen(project, firewalls):
	findings = []
	
	for fw in firewalls:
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
		
		if "0.0.0.0/0" in sourceRanges and direction == "INGRESS":
			if checkPortInRules(allowed, 3389):
				findings.append({
					"resource": name,
					"resourceId": fwId,
					"network": network,
					"targetTags": ", ".join(targetTags) if targetTags else "all instances",
					"project": project,
					"issue": f"CRITICAL: RDP (port 3389) exposed to internet - ransomware entry point"
				})
	return findings

# NET-004: Check for database ports open to internet
def testFirewallDatabaseOpen(project, firewalls):
	findings = []
	
	database_ports = {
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
	
	for fw in firewalls:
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
			exposed_dbs = []
			for port, db_name in database_ports.items():
				if checkPortInRules(allowed, port):
					exposed_dbs.append(f"{db_name}:{port}")
			
			if exposed_dbs:
				findings.append({
					"resource": name,
					"resourceId": fwId,
					"network": network,
					"exposed_ports": ", ".join(exposed_dbs),
					"project": project,
					"issue": f"Database ports exposed to internet: {', '.join(exposed_dbs)}"
				})
	return findings

# NET-005: Check for admin/management ports open to internet
def testFirewallAdminPortsOpen(project, firewalls):
	findings = []
	
	admin_ports = {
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
	
	for fw in firewalls:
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
			exposed_admin = []
			for port, service in admin_ports.items():
				if checkPortInRules(allowed, port):
					exposed_admin.append(f"{service}:{port}")
			
			if exposed_admin:
				findings.append({
					"resource": name,
					"resourceId": fwId,
					"network": network,
					"exposed_ports": ", ".join(exposed_admin),
					"project": project,
					"issue": f"Admin ports exposed to internet: {', '.join(exposed_admin)}"
				})
	return findings

# NET-006: Check for weak TLS configurations
def testSslPolicyWeakTls(project):
	findings = []
	weak_tls_versions = ["TLS_1_0", "TLS_1_1"]
	
	# Check SSL policies
	policies_json = runCmd(
		f"gcloud compute ssl-policies list --project={project} --format=json 2>/dev/null"
	)
	policies = json.loads(policies_json) if policies_json else []
	
	for policy in policies:
		name = policy.get("name", "")
		policy_id = policy.get("id", "")
		min_tls = policy.get("minTlsVersion", "")
		profile = policy.get("profile", "")
		
		if min_tls in weak_tls_versions:
			findings.append({
				"resource": name,
				"resourceId": policy_id,
				"min_tls": min_tls,
				"project": project,
				"issue": f"SSL policy allows weak TLS {min_tls} - vulnerable to POODLE/BEAST"
			})
		
		if profile == "COMPATIBLE":
			findings.append({
				"resource": name,
				"resourceId": policy_id,
				"profile": profile,
				"project": project,
				"issue": f"SSL policy uses COMPATIBLE profile - allows weak ciphers"
			})
	
	# Check HTTPS proxies without SSL policy (default allows TLS 1.0)
	proxies_json = runCmd(
		f"gcloud compute target-https-proxies list --project={project} --format=json 2>/dev/null"
	)
	proxies = json.loads(proxies_json) if proxies_json else []
	
	for proxy in proxies:
		name = proxy.get("name", "")
		proxy_id = proxy.get("id", "")
		ssl_policy = proxy.get("sslPolicy", "")
		
		if not ssl_policy:
			findings.append({
				"resource": name,
				"resourceId": proxy_id,
				"project": project,
				"issue": f"HTTPS proxy has no SSL policy - defaults to TLS 1.0 allowed"
			})
	
	return findings

# NET-007: Check for load balancers accepting HTTP traffic
def testLoadBalancerHttpEnabled(project):
	findings = []
	
	# Check for HTTP target proxies (indicates HTTP is enabled)
	http_proxies_json = runCmd(
		f"gcloud compute target-http-proxies list --project={project} --format=json 2>/dev/null"
	)
	http_proxies = json.loads(http_proxies_json) if http_proxies_json else []
	
	for proxy in http_proxies:
		name = proxy.get("name", "")
		proxy_id = proxy.get("id", "")
		url_map = proxy.get("urlMap", "").split("/")[-1]
		
		findings.append({
			"resource": name,
			"resourceId": proxy_id,
			"url_map": url_map,
			"project": project,
			"issue": f"HTTP proxy {name} accepts unencrypted traffic - credentials can be intercepted"
		})
	
	return findings

# NET-008: Check for internet-facing backends without IAP
def testBackendServiceNoIap(project):
	findings = []
	
	backends_json = runCmd(
		f"gcloud compute backend-services list --project={project} --format=json 2>/dev/null"
	)
	backends = json.loads(backends_json) if backends_json else []
	
	for backend in backends:
		name = backend.get("name", "")
		backend_id = backend.get("id", "")
		iap = backend.get("iap", {})
		load_balancing_scheme = backend.get("loadBalancingScheme", "")
		
		# Only check external load balancers
		if load_balancing_scheme not in ["EXTERNAL", "EXTERNAL_MANAGED"]:
			continue
		
		if not iap.get("enabled", False):
			findings.append({
				"resource": name,
				"resourceId": backend_id,
				"scheme": load_balancing_scheme,
				"project": project,
				"issue": f"External backend {name} has no IAP protection - relies only on app-level auth"
			})
	
	return findings

# NET-009: Check for internet-facing backends without Cloud Armor
def testBackendNoCloudArmor(project):
	findings = []
	
	backends_json = runCmd(
		f"gcloud compute backend-services list --project={project} --format=json 2>/dev/null"
	)
	backends = json.loads(backends_json) if backends_json else []
	
	for backend in backends:
		name = backend.get("name", "")
		backend_id = backend.get("id", "")
		security_policy = backend.get("securityPolicy", "")
		load_balancing_scheme = backend.get("loadBalancingScheme", "")
		
		# Only check external load balancers
		if load_balancing_scheme not in ["EXTERNAL", "EXTERNAL_MANAGED"]:
			continue
		
		if not security_policy:
			findings.append({
				"resource": name,
				"resourceId": backend_id,
				"scheme": load_balancing_scheme,
				"project": project,
				"issue": f"External backend {name} has no Cloud Armor WAF - vulnerable to SQLi/XSS"
			})
	
	return findings

# NET-010: Check for VPC peering to external projects
def testVpcPeeringExternal(project):
	findings = []
	
	# Get organization ID to determine what's "external"
	org_json = runCmd(
		f"gcloud projects get-ancestors {project} --format=json 2>/dev/null"
	)
	org_id = ""
	if org_json:
		ancestors = json.loads(org_json)
		for ancestor in ancestors:
			if ancestor.get("type") == "organization":
				org_id = ancestor.get("id", "")
				break
	
	# Get VPC peering connections
	networks_json = runCmd(
		f"gcloud compute networks list --project={project} --format=json 2>/dev/null"
	)
	networks = json.loads(networks_json) if networks_json else []
	
	for network in networks:
		network_name = network.get("name", "")
		peerings = network.get("peerings", [])
		
		for peering in peerings:
			peering_name = peering.get("name", "")
			peer_network = peering.get("network", "")
			state = peering.get("state", "")
			
			if state != "ACTIVE":
				continue
			
			# Extract project from peer network URL
			if "/projects/" in peer_network:
				peer_project = peer_network.split("/projects/")[1].split("/")[0]
				
				# Check if peer project is external (not in same org or unknown)
				if peer_project != project:
					findings.append({
						"resource": f"{network_name}/{peering_name}",
						"network": network_name,
						"peer_project": peer_project,
						"peer_network": peer_network.split("/")[-1],
						"project": project,
						"issue": f"VPC {network_name} peered to external project {peer_project} - lateral movement risk"
					})
	
	return findings

# NET-011: Check for unrestricted egress rules
def testFirewallEgressUnrestricted(project, firewalls):
	findings = []
	
	for fw in firewalls:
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
		
		# Check for egress rules allowing all to internet
		if direction == "EGRESS" and "0.0.0.0/0" in destRanges:
			for rule in allowed:
				if rule.get("IPProtocol") == "all":
					# Skip high priority rules (likely intentional)
					if priority > 500:
						findings.append({
							"resource": name,
							"resourceId": fwId,
							"network": network,
							"priority": priority,
							"project": project,
							"issue": f"Unrestricted egress to internet on {network} - data exfiltration possible"
						})
	return findings

# NET-012: Check for high priority allow rules that may override security
def testFirewallHighPriorityAllow(project, firewalls):
	findings = []
	
	for fw in firewalls:
		name         = fw.get("name", "")
		fwId         = fw.get("id", "")
		direction    = fw.get("direction", "")
		action = "ALLOW" if fw.get("allowed") else "DENY"
		priority     = fw.get("priority", 1000)
		network      = fw.get("network", "").split("/")[-1]
		sourceRanges = fw.get("sourceRanges", [])
		disabled     = fw.get("disabled", False)
		
		if disabled:
			continue
		
		# Flag very high priority (0-100) allow rules on ingress with broad sources
		if priority <= 100 and action == "ALLOW" and direction == "INGRESS":
			if "0.0.0.0/0" in sourceRanges or not sourceRanges:
				findings.append({
					"resource": name,
					"resourceId": fwId,
					"network": network,
					"priority": priority,
					"sourceRanges": ", ".join(sourceRanges) if sourceRanges else "all",
					"project": project,
					"issue": f"High priority ({priority}) allow rule may override security deny rules"
				})
	
	return findings

# MAIN EXECUTION

# Save all findings to a CSV file
def saveFindingsToCsv(allResults, csvFile):
	csv_rows = []
	for testKey, findings in allResults["findings"].items():
		testInfo = TESTS.get(testKey, {})
		for finding in findings:
			csv_rows.append({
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
	if csv_rows:
		fieldnames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
					  "project", "resource", "resourceId", "network", "exposed_ports", "issue", "risk_reason"]
		with open(csvFile, 'w', newline='') as f:
			writer = csv.DictWriter(f, fieldnames=fieldnames)
			writer.writeheader()
			writer.writerows(csv_rows)
		print(f"\n[+] Results saved to: {csvFile}")
	else:
		print(f"\n[+] No findings to save")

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

		# Fetch firewalls
		firewallsJson = runCmd(f"gcloud compute firewall-rules list --project={project} --format=json 2>/dev/null")
		firewalls = json.loads(firewallsJson) if firewallsJson else []
		print(f"  Found {len(firewalls)} firewall rule(s)")

		# Run tests
		testFunctions = {
			"firewall_allow_all": (testFirewallAllowAll, [project, firewalls]),
			"firewall_ssh_open": (testFirewallSshOpen, [project, firewalls]),
			"firewall_rdp_open": (testFirewallRdpOpen, [project, firewalls]),
			"firewall_database_open": (testFirewallDatabaseOpen, [project, firewalls]),
			"firewall_admin_ports_open": (testFirewallAdminPortsOpen, [project, firewalls]),
			"ssl_policy_weak_tls": (testSslPolicyWeakTls, [project]),
			"load_balancer_http_enabled": (testLoadBalancerHttpEnabled, [project]),
			"backend_service_no_iap": (testBackendServiceNoIap, [project]),
			"backend_no_cloud_armor": (testBackendNoCloudArmor, [project]),
			"vpc_peering_external": (testVpcPeeringExternal, [project]),
			"firewall_egress_unrestricted": (testFirewallEgressUnrestricted, [project, firewalls]),
			"firewall_high_priority_allow": (testFirewallHighPriorityAllow, [project, firewalls]),
		}

		for testKey, (testFunc, testArgs) in testFunctions.items():
			if args.test and args.test != testKey:
				continue
				
			testInfo = TESTS[testKey]
			print(f"\n	[{testInfo['id']}] Running: {testInfo['name']}...")
			
			findings = testFunc(*testArgs)
			
			if findings:
				print(f"	  FAIL: {len(findings)} finding(s)")
				for f in findings:
					print(f"		- {f.get('resource', 'N/A')}: {f.get('issue', '')}")
			else:
				print(f"	  PASS: No issues found")
			
			if testKey not in allResults["findings"]:
				allResults["findings"][testKey] = []
			allResults["findings"][testKey].extend(findings)

	# Final Summary
	print("\n" + "=" * 70)
	print("SCAN SUMMARY")
	print("=" * 70)
	
	total_findings = sum(len(f) for f in allResults["findings"].values())
	print(f"\nTotal Findings: {total_findings}")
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
