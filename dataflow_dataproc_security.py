#!/usr/bin/env python3

import json
import argparse
import subprocess
import csv
from datetime import datetime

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

# Execute a shell command and return output
def runCmd(cmd):
	result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
	return result.stdout.strip() if result.returncode == 0 else None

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

# Check for Dataflow jobs with public IP enabled
def testDataflowPublicIp(project, jobs):
	findings = []
	
	for job in jobs:
		jobName     = job.get("name", "")
		jobId       = job.get("id", "")
		environment = job.get("environment", {})
		workerPools = environment.get("workerPools", [])
		
		for pool in workerPools:
			ipConfig = pool.get("ipConfiguration", "")
			if ipConfig != "WORKER_IP_PRIVATE":
				findings.append({
					"resource": jobName,
					"job_id": jobId,
					"project": project,
					"ip_config": ipConfig or "PUBLIC (default)",
					"issue": "Dataflow job uses public IP addresses"
				})
	return findings

# Check for Dataflow jobs using default service account
def testDataflowDefaultSa(project, jobs):
	findings = []
	
	for job in jobs:
		jobName     = job.get("name", "")
		jobId       = job.get("id", "")
		environment = job.get("environment", {})
		
		serviceAccount = environment.get("serviceAccountEmail", "")
		if "-compute@developer.gserviceaccount.com" in serviceAccount or not serviceAccount:
			findings.append({
				"resource": jobName,
				"job_id": jobId,
				"project": project,
				"service_account": serviceAccount or "default",
				"issue": "Dataflow job uses default compute service account"
			})
	return findings

# Check for Dataflow jobs without CMEK encryption
def testDataflowCmekDisabled(project, jobs):
	findings = []
	
	for job in jobs:
		jobName     = job.get("name", "")
		jobId       = job.get("id", "")
		environment = job.get("environment", {})
		
		kmsKey = environment.get("serviceKmsKeyName", "")
		if not kmsKey:
			findings.append({
				"resource": jobName,
				"job_id": jobId,
				"project": project,
				"issue": "Dataflow job does not use CMEK encryption"
			})
	return findings

# Check for Dataflow jobs not using a VPC network
def testDataflowNoVpc(project, jobs):
	findings = []
	
	for job in jobs:
		jobName     = job.get("name", "")
		jobId       = job.get("id", "")
		environment = job.get("environment", {})
		workerPools = environment.get("workerPools", [])
		
		for pool in workerPools:
			network    = pool.get("network", "")
			subNetwork = pool.get("subnetwork", "")
			
			if not network and not subNetwork:
				findings.append({
					"resource": jobName,
					"job_id": jobId,
					"project": project,
					"issue": "Dataflow job does not specify VPC network"
				})
	return findings

# Check for Dataproc clusters with public IP enabled
def testDataprocPublicIp(project, clusters):
	findings = []
	
	for cluster in clusters:
		clusterName = cluster.get("clusterName", "")
		config      = cluster.get("config", {})
		gceConfig   = config.get("gceClusterConfig", {})
		
		internalOnly = gceConfig.get("internalIpOnly", False)
		if not internalOnly:
			findings.append({
				"resource": clusterName,
				"project": project,
				"issue": "Dataproc cluster has public IP enabled"
			})
	return findings

# Check for Dataproc clusters using default service account
def testDataprocDefaultSa(project, clusters):
	findings = []
	
	for cluster in clusters:
		clusterName = cluster.get("clusterName", "")
		config      = cluster.get("config", {})
		gceConfig   = config.get("gceClusterConfig", {})
		
		serviceAccount = gceConfig.get("serviceAccount", "")
		if "-compute@developer.gserviceaccount.com" in serviceAccount or not serviceAccount:
			findings.append({
				"resource": clusterName,
				"project": project,
				"service_account": serviceAccount or "default",
				"issue": "Dataproc cluster uses default compute service account"
			})
	return findings

# Check for Dataproc clusters without CMEK encryption
def testDataprocCmekDisabled(project, clusters):
	findings = []
	
	for cluster in clusters:
		clusterName      = cluster.get("clusterName", "")
		config           = cluster.get("config", {})
		encryptionConfig = config.get("encryptionConfig", {})
		
		kmsKey = encryptionConfig.get("gcePdKmsKeyName", "")
		if not kmsKey:
			findings.append({
				"resource": clusterName,
				"project": project,
				"issue": "Dataproc cluster does not use CMEK encryption"
			})
	return findings

# Check for Dataproc clusters without Shielded VMs
def testDataprocShieldedVm(project, clusters):
	findings = []
	
	for cluster in clusters:
		clusterName = cluster.get("clusterName", "")
		config      = cluster.get("config", {})
		gceConfig   = config.get("gceClusterConfig", {})
		
		shieldedConfig      = gceConfig.get("shieldedInstanceConfig", {})
		vtpmEnabled         = shieldedConfig.get("enableVtpm", False)
		integrityMonitoring = shieldedConfig.get("enableIntegrityMonitoring", False)
		
		if not vtpmEnabled or not integrityMonitoring:
			findings.append({
				"resource": clusterName,
				"project": project,
				"vtpm": vtpmEnabled,
				"integrity_monitoring": integrityMonitoring,
				"issue": "Dataproc cluster does not have full Shielded VM enabled"
			})
	return findings

# Check for Dataproc clusters without Secure Boot enabled
def testDataprocSecureBoot(project, clusters):
	findings = []
	
	for cluster in clusters:
		clusterName = cluster.get("clusterName", "")
		config      = cluster.get("config", {})
		gceConfig   = config.get("gceClusterConfig", {})
		
		shieldedConfig = gceConfig.get("shieldedInstanceConfig", {})
		secureBoot     = shieldedConfig.get("enableSecureBoot", False)
		
		if not secureBoot:
			findings.append({
				"resource": clusterName,
				"project": project,
				"issue": "Dataproc cluster does not have Secure Boot enabled"
			})
	return findings

# Check for Dataproc clusters without Kerberos authentication
def testDataprocKerberos(project, clusters):
	findings = []
	
	for cluster in clusters:
		clusterName    = cluster.get("clusterName", "")
		config         = cluster.get("config", {})
		securityConfig = config.get("securityConfig", {})
		
		kerberosConfig  = securityConfig.get("kerberosConfig", {})
		kerberosEnabled = kerberosConfig.get("enableKerberos", False)
		
		if not kerberosEnabled:
			findings.append({
				"resource": clusterName,
				"project": project,
				"issue": "Dataproc cluster does not have Kerberos authentication enabled"
			})
	return findings

# Check if project with Dataflow is protected by VPC Service Controls
def testDataflowVpcScMissing(project):
	findings = []
	
	# Check if project is in a VPC-SC perimeter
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
			"issue": "Project with Dataflow jobs is not protected by VPC Service Controls"
		})
	
	return findings

# Check for overly permissive Dataflow IAM bindings
def testDataflowAdminPermissions(project):
	findings = []
	
	iamJson = runCmd(
		f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null"
	)
	
	if iamJson:
		try:
			policy   = json.loads(iamJson)
			bindings = policy.get("bindings", [])
			
			riskyRoles = [
				"roles/dataflow.admin",
				"roles/dataflow.developer",
				"roles/editor",
				"roles/owner"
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
								"issue": f"Public Dataflow access via {role} to {member}"
							})
						elif "user:" in member and role in ["roles/dataflow.admin", "roles/dataflow.developer"]:
							# Individual users with dataflow admin/developer should be reviewed
							findings.append({
								"resource": project,
								"project": project,
								"role": role,
								"member": member,
								"issue": f"User has {role} - can create jobs to exfiltrate data"
							})
		except json.JSONDecodeError:
			pass
	
	return findings

# Check for streaming jobs without drain protection
def testDataflowStreamingNoDrain(project, jobs):
	findings = []
	
	for job in jobs:
		jobName = job.get("name", "")
		jobId   = job.get("id", "")
		jobType = job.get("type", "")
		
		# Check if streaming job
		if jobType == "JOB_TYPE_STREAMING":
			# Streaming jobs should have update/drain considerations
			environment     = job.get("environment", {})
			
			# Check if job has streaming engine (more resilient)
			streamingEngine = environment.get("flexResourceSchedulingGoal", "")
			
			findings.append({
				"resource": jobName,
				"job_id": jobId,
				"project": project,
				"job_type": jobType,
				"issue": "Streaming job - verify drain/update procedures protect in-flight data"
			})
	
	return findings

# Check for Dataproc clusters with Component Gateway exposing web UIs
def testDataprocComponentGateway(project, clusters):
	findings = []
	
	for cluster in clusters:
		clusterName    = cluster.get("clusterName", "")
		config         = cluster.get("config", {})
		endpointConfig = config.get("endpointConfig", {})
		
		gatewayEnabled = endpointConfig.get("enableHttpPortAccess", False)
		if gatewayEnabled:
			findings.append({
				"resource": clusterName,
				"project": project,
				"issue": "Dataproc Component Gateway enabled - Spark/Hadoop UIs exposed"
			})
	
	return findings

# Check for Dataproc clusters without OS Login enabled
def testDataprocOsLoginDisabled(project, clusters):
	findings = []
	
	for cluster in clusters:
		clusterName = cluster.get("clusterName", "")
		config      = cluster.get("config", {})
		gceConfig   = config.get("gceClusterConfig", {})
		
		metadata = gceConfig.get("metadata", {})
		osLogin  = metadata.get("enable-oslogin", "false").lower()
		
		if osLogin != "true":
			findings.append({
				"resource": clusterName,
				"project": project,
				"issue": "Dataproc cluster does not have OS Login enabled"
			})
	
	return findings

# Check for Dataproc staging buckets with public access
def testDataprocStagingBucketPublic(project, clusters):
	findings = []
	
	for cluster in clusters:
		clusterName = cluster.get("clusterName", "")
		config      = cluster.get("config", {})
		
		stagingBucket = config.get("configBucket", "")
		tempBucket    = config.get("tempBucket", "")
		
		for bucketName in [stagingBucket, tempBucket]:
			if bucketName:
				# Check bucket IAM
				iamJson = runCmd(
					f"gsutil iam get gs://{bucketName} 2>/dev/null"
				)
				
				if iamJson and ("allUsers" in iamJson or "allAuthenticatedUsers" in iamJson):
					findings.append({
						"resource": clusterName,
						"project": project,
						"bucket": bucketName,
						"issue": f"Dataproc staging bucket {bucketName} has public access"
					})
	
	return findings

# Check for Dataproc clusters with personal authentication mode
def testDataprocPersonalAuthEnabled(project, clusters):
	findings = []
	
	for cluster in clusters:
		clusterName    = cluster.get("clusterName", "")
		config         = cluster.get("config", {})
		securityConfig = config.get("securityConfig", {})
		
		identityConfig            = securityConfig.get("identityConfig", {})
		userServiceAccountMapping = identityConfig.get("userServiceAccountMapping", {})
		
		if userServiceAccountMapping:
			findings.append({
				"resource": clusterName,
				"project": project,
				"issue": "Dataproc cluster has personal authentication mode enabled"
			})
	
	return findings

# Check if project with Dataproc is protected by VPC Service Controls
def testDataprocVpcScMissing(project):
	findings = []
	
	# Check if project is in a VPC-SC perimeter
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
			"issue": "Project with Dataproc clusters is not protected by VPC Service Controls"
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
				"region": finding.get("region", finding.get("zone", "")),
				"issue": finding.get("issue", ""),
				"risk_reason": testInfo.get("risk_reason", ""),
			})
	if csvRows:
		fieldNames = ["scan_time", "test_id", "test_name", "severity", "cis_benchmark", 
					  "project", "resource", "region", "issue", "risk_reason"]
		with open(csvFile, 'w', newline='') as f:
			writer = csv.DictWriter(f, fieldnames=fieldNames)
			writer.writeheader()
			writer.writerows(csvRows)
		print(f"\n[+] Results saved to: {csvFile}")
	else:
		print(f"\n[+] No findings to save")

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

		# Fetch Dataflow jobs
		jobsJson = runCmd(
			f"gcloud dataflow jobs list --project={project} --format=json --status=active 2>/dev/null"
		)
		jobs = json.loads(jobsJson) if jobsJson else []
		print(f"  Found {len(jobs)} active Dataflow job(s)")

		# Fetch Dataproc clusters
		clustersJson = runCmd(
			f"gcloud dataproc clusters list --project={project} --format=json 2>/dev/null"
		)
		clusters = json.loads(clustersJson) if clustersJson else []
		print(f"  Found {len(clusters)} Dataproc cluster(s)")

		# Run Dataflow tests
		dataflowTests = {
			"dataflow_public_ip": (testDataflowPublicIp, [project, jobs]),
			"dataflow_default_sa": (testDataflowDefaultSa, [project, jobs]),
			"dataflow_cmek_disabled": (testDataflowCmekDisabled, [project, jobs]),
			"dataflow_no_vpc": (testDataflowNoVpc, [project, jobs]),
			"dataflow_vpc_sc_missing": (testDataflowVpcScMissing, [project]),
			"dataflow_admin_permissions": (testDataflowAdminPermissions, [project]),
			"dataflow_streaming_no_drain": (testDataflowStreamingNoDrain, [project, jobs]),
		}

		# Run Dataproc tests
		dataprocTests = {
			"dataproc_public_ip": (testDataprocPublicIp, [project, clusters]),
			"dataproc_default_sa": (testDataprocDefaultSa, [project, clusters]),
			"dataproc_cmek_disabled": (testDataprocCmekDisabled, [project, clusters]),
			"dataproc_shielded_vm": (testDataprocShieldedVm, [project, clusters]),
			"dataproc_secure_boot": (testDataprocSecureBoot, [project, clusters]),
			"dataproc_kerberos": (testDataprocKerberos, [project, clusters]),
			"dataproc_component_gateway": (testDataprocComponentGateway, [project, clusters]),
			"dataproc_os_login_disabled": (testDataprocOsLoginDisabled, [project, clusters]),
			"dataproc_staging_bucket_public": (testDataprocStagingBucketPublic, [project, clusters]),
			"dataproc_personal_auth_enabled": (testDataprocPersonalAuthEnabled, [project, clusters]),
			"dataproc_vpc_sc_missing": (testDataprocVpcScMissing, [project]),
		}

		allTests = {**dataflowTests, **dataprocTests}

		for testKey, (testFunc, testArgs) in allTests.items():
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
