#!/usr/bin/env python3
# GCPHound - GCP Security Audit Orchestrator
# Runs scanners, collects findings, produces CSV/JSON/HTML reports

import argparse
import csv
import json
import os
import subprocess
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

# Version
VERSION = "1.0.0"

# Scanner registry
# type: "project" = needs --project, "org" = needs --organization

SCANNERS = {
	"iam": {
		"script": "scanners/iam_security.py",
		"name": "IAM Security",
		"type": "project",
		"tests": 13,
		"description": "Service accounts, IAM bindings, delegation, separation of duties",
	},
	"compute": {
		"script": "scanners/compute_engine_security.py",
		"name": "Compute Engine Security",
		"type": "project",
		"tests": 10,
		"description": "VM instances, disks, snapshots, serial ports, OS login",
	},
	"storage": {
		"script": "scanners/cloud_storage_security.py",
		"name": "Cloud Storage Security",
		"type": "project",
		"tests": 14,
		"description": "Buckets, ACLs, encryption, versioning, retention, logging",
	},
	"sql": {
		"script": "scanners/cloud_sql_security.py",
		"name": "Cloud SQL Security",
		"type": "project",
		"tests": 17,
		"description": "Database instances, SSL, backups, public IPs, flags",
	},
	"network": {
		"script": "scanners/network_security.py",
		"name": "Network Security",
		"type": "project",
		"tests": 12,
		"description": "Firewall rules, VPCs, subnets, load balancers, DNS",
	},
	"gke": {
		"script": "scanners/gke_security.py",
		"name": "GKE Security",
		"type": "project",
		"tests": 21,
		"description": "Clusters, node pools, RBAC, network policies, workload identity",
	},
	"kms": {
		"script": "scanners/kms_security.py",
		"name": "KMS Security",
		"type": "project",
		"tests": 9,
		"description": "Key rings, crypto keys, rotation, IAM, HSM",
	},
	"functions": {
		"script": "scanners/cloud_functions_security.py",
		"name": "Cloud Functions Security",
		"type": "project",
		"tests": 17,
		"description": "Functions, triggers, networking, secrets, service accounts",
	},
	"run": {
		"script": "scanners/cloud_run_security.py",
		"name": "Cloud Run Security",
		"type": "project",
		"tests": 15,
		"description": "Services, revisions, ingress, VPC connectors, auth",
	},
	"bigquery": {
		"script": "scanners/bigquery_security.py",
		"name": "BigQuery Security",
		"type": "project",
		"tests": 11,
		"description": "Datasets, tables, encryption, access controls, audit",
	},
	"logging": {
		"script": "scanners/logging_monitoring_security.py",
		"name": "Logging & Monitoring Security",
		"type": "project",
		"tests": 10,
		"description": "Log sinks, metrics, alerts, audit logs, retention",
	},
	"pubsub": {
		"script": "scanners/pubsub_security.py",
		"name": "Pub/Sub Security",
		"type": "project",
		"tests": 10,
		"description": "Topics, subscriptions, encryption, IAM, dead letters",
	},
	"artifact_registry": {
		"script": "scanners/artifact_registry_security.py",
		"name": "Artifact Registry Security",
		"type": "project",
		"tests": 14,
		"description": "Repositories, images, vulnerability scanning, IAM",
	},
	"dataflow_dataproc": {
		"script": "scanners/dataflow_dataproc_security.py",
		"name": "Dataflow & Dataproc Security",
		"type": "project",
		"tests": 18,
		"description": "Jobs, clusters, encryption, networking, service accounts",
	},
	"secret_manager": {
		"script": "scanners/secret_manager_security.py",
		"name": "Secret Manager Security",
		"type": "project",
		"tests": 10,
		"description": "Secrets, versions, rotation, replication, CMEK",
	},
	"scc": {
		"script": "scanners/scc_security.py",
		"name": "Security Command Center",
		"type": "org",
		"tests": 10,
		"description": "Critical findings, vulnerabilities, threats, attack paths (requires org access)",
	},
}

TOTAL_TESTS = sum(s["tests"] for s in SCANNERS.values())

# Superset of all CSV columns across all scanners (order matters for output)
SUPERSET_COLUMNS = [
	"scan_time",
	"test_id",
	"test_name",
	"severity",
	"cis_benchmark",
	"project",
	"resource",
	"issue",
	"risk_reason",
	"zone",
	"region",
	"resource_id",
	"network",
	"exposed_ports",
	"service",
	"member",
	"role",
	"external_project",
	"category",
	"source_scanner",
]


# ANSI color codes for terminal output
class Colors:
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

	# Return colored severity string
	@staticmethod
	def severity(sev):
		colors = {
			"CRITICAL": Colors.RED + Colors.BOLD,
			"HIGH":     Colors.RED,
			"MEDIUM":   Colors.YELLOW,
			"LOW":      Colors.BLUE,
		}
		color = colors.get(sev, Colors.WHITE)
		return f"{color}{sev}{Colors.RESET}"


# Print the audit tool banner
def printBanner():
	banner = f"""
{Colors.CYAN}{Colors.BOLD}
  ╔══════════════════════════════════════════════════════════════════════╗
  	                                                                    
  	                      GCPHound v{VERSION} by OutHackThem                         
  	                                                                    
  	   Comprehensive security assessment across all GCP services        
  	   {TOTAL_TESTS} security checks • {len(SCANNERS)} scanners • CIS Benchmark aligned   
  	                                                                    
  ╚══════════════════════════════════════════════════════════════════════╝
{Colors.RESET}"""
	print(banner)


# Print formatted table of available scanners
def printScannerTable():
	print(f"\n{Colors.BOLD}  Available Scanners:{Colors.RESET}\n")
	print(f"  {'Key':<20} {'Name':<30} {'Type':<10} {'Tests':<6} Description")
	print(f"  {'─'*20} {'─'*30} {'─'*10} {'─'*6} {'─'*50}")
	for key, info in SCANNERS.items():
		typeStr   = info["type"].upper()
		typeColor = Colors.MAGENTA if info["type"] == "org" else Colors.GREEN
		print(
			f"  {key:<20} {info['name']:<30} "
			f"{typeColor}{typeStr:<10}{Colors.RESET} "
			f"{info['tests']:<6} {info['description']}"
		)
	print(f"\n  {Colors.DIM}Total: {len(SCANNERS)} scanners, {TOTAL_TESTS} security checks{Colors.RESET}\n")


# Resolve which scanners to run based on --include / --exclude
def resolveScannerList(include, exclude):
	allKeys = list(SCANNERS.keys())

	if include:
		selected = [k.strip() for k in include.split(",")]
		invalid  = [k for k in selected if k not in SCANNERS]
		if invalid:
			print(f"{Colors.RED}ERROR: Unknown scanner(s): {', '.join(invalid)}{Colors.RESET}")
			print(f"Use --list-scanners to see available scanners.")
			sys.exit(1)
		return selected

	if exclude:
		excluded = [k.strip() for k in exclude.split(",")]
		invalid  = [k for k in excluded if k not in SCANNERS]
		if invalid:
			print(f"{Colors.RED}ERROR: Unknown scanner(s) to exclude: {', '.join(invalid)}{Colors.RESET}")
			print(f"Use --list-scanners to see available scanners.")
			sys.exit(1)
		return [k for k in allKeys if k not in excluded]

	return allKeys


# Map scanner key to human-readable category label
def getCategoryLabel(scannerKey):
	labels = {
		"iam":              "IAM",
		"compute":          "Compute Engine",
		"storage":          "Cloud Storage",
		"sql":              "Cloud SQL",
		"network":          "Network",
		"gke":              "GKE",
		"kms":              "KMS",
		"functions":        "Cloud Functions",
		"run":              "Cloud Run",
		"bigquery":         "BigQuery",
		"logging":          "Logging & Monitoring",
		"pubsub":           "Pub/Sub",
		"artifact_registry": "Artifact Registry",
		"dataflow_dataproc": "Dataflow & Dataproc",
		"secret_manager":   "Secret Manager",
		"scc":              "Security Command Center",
	}
	return labels.get(scannerKey, scannerKey)


# Keep scanner result list stable by selected scanner order
def orderScannerResults(results, selectedScanners):
	indexByKey = {key: idx for idx, key in enumerate(selectedScanners)}
	return sorted(results, key=lambda item: indexByKey.get(item.get("key", ""), 10**6))


# Print one scanner completion line
def printScannerCompletion(result):
	if result["status"] == "PASS":
		print(f"         {Colors.GREEN}✓ PASS{Colors.RESET} — 0 findings ({result['duration']:.1f}s)")
	elif result["status"] == "FINDINGS":
		print(f"         {Colors.YELLOW}⚠ {result['findingsCount']} finding(s){Colors.RESET} ({result['duration']:.1f}s)")
	elif result["status"] == "ERROR":
		print(f"         {Colors.RED}✗ ERROR{Colors.RESET} — {result.get('error', 'Unknown error')}")
		stderrText = (result.get("stderr") or "").strip()
		if stderrText:
			stderrTail = " | ".join(stderrText.split("\n")[-2:])
			print(f"         {Colors.DIM}{stderrTail}{Colors.RESET}")
	elif result["status"] == "SKIPPED":
		print(f"         {Colors.DIM}⊘ SKIPPED{Colors.RESET} — {result.get('error', '')}")


# Run a single scanner subprocess and return result dict
def runScanner(scannerKey, projectId, orgId, outputDir, scriptDir):
	info       = SCANNERS[scannerKey]
	scriptPath = os.path.join(scriptDir, info["script"])
	csvPath    = os.path.join(outputDir, f"{scannerKey}.csv")

	result = {
		"key":           scannerKey,
		"name":          info["name"],
		"status":        "PENDING",
		"findingsCount": 0,
		"csvPath":       csvPath,
		"duration":      0.0,
		"error":         None,
		"stdout":        "",
		"stderr":        "",
		"startedAt":     None,
		"endedAt":       None,
	}

	# Check script exists
	if not os.path.isfile(scriptPath):
		result["status"] = "ERROR"
		result["error"]  = f"Script not found: {info['script']}"
		return result

	# Build command
	cmd = [sys.executable, scriptPath, "--csv", csvPath, "--output", "text"]

	if info["type"] == "org":
		# SCC scanner: needs --organization, optionally --project
		if not orgId:
			result["status"] = "SKIPPED"
			result["error"]  = "Organization ID not provided (use --org flag)"
			return result
		cmd.extend(["--organization", orgId])
		if projectId:
			cmd.extend(["--project", projectId])
	else:
		# Project-level scanner
		if not projectId:
			result["status"] = "ERROR"
			result["error"]  = "Project ID not provided"
			return result
		cmd.extend(["--project", projectId])

	# Execute
	startTime = time.time()
	result["startedAt"] = startTime
	try:
		proc = subprocess.run(
			cmd,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
			timeout=600,
		)
		result["duration"] = time.time() - startTime
		result["endedAt"] = time.time()
		result["stdout"] = proc.stdout or ""
		result["stderr"] = proc.stderr or ""

		if proc.returncode != 0:
			stderrTail      = (result["stderr"] or "").strip().split("\n")[-3:]
			result["error"] = " | ".join(stderrTail) if stderrTail else "Non-zero exit code"

		# Count findings from CSV if created
		if os.path.isfile(csvPath):
			with open(csvPath, "r", encoding="utf-8") as f:
				reader = csv.DictReader(f)
				rows   = list(reader)
				result["findingsCount"] = len(rows)

			if result["findingsCount"] > 0:
				result["status"] = "FINDINGS"
			else:
				result["status"] = "PASS"
		else:
			if proc.returncode == 0:
				result["status"]        = "PASS"
				result["findingsCount"] = 0
			else:
				result["status"] = "ERROR"

	except subprocess.TimeoutExpired:
		result["duration"] = time.time() - startTime
		result["status"]   = "ERROR"
		result["error"]    = "Scanner timed out after 600 seconds"
		result["endedAt"]  = time.time()
	except Exception as e:
		result["duration"] = time.time() - startTime
		result["status"]   = "ERROR"
		result["error"]    = str(e)
		result["endedAt"]  = time.time()

	return result


# Merge individual scanner CSVs into allFindings.csv
def mergeCsvs(outputDir, scannerResults):
	mergedPath = os.path.join(outputDir, "allFindings.csv")
	allRows    = []

	for res in scannerResults:
		if res["status"] not in ("FINDINGS", "PASS"):
			continue
		csvPath = res["csvPath"]
		if not os.path.isfile(csvPath):
			continue

		category = getCategoryLabel(res["key"])
		try:
			with open(csvPath, "r", encoding="utf-8") as f:
				reader = csv.DictReader(f)
				for row in reader:
					row["category"]       = category
					row["source_scanner"] = res["key"]
					allRows.append(row)
		except Exception:
			continue

	if not allRows:
		return mergedPath, 0

	with open(mergedPath, "w", encoding="utf-8", newline="") as f:
		extraCols = set()
		for row in allRows:
			extraCols.update(row.keys())
		extraCols -= set(SUPERSET_COLUMNS)
		columns    = SUPERSET_COLUMNS + sorted(extraCols)

		writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
		writer.writeheader()
		for row in allRows:
			writer.writerow(row)

	return mergedPath, len(allRows)


# Generate comprehensive JSON audit report
def generateJsonReport(outputDir, scannerResults, projectId, orgId, totalDuration):
	reportPath = os.path.join(outputDir, "audit_report.json")

	# Load all findings from merged CSV
	mergedCsv   = os.path.join(outputDir, "allFindings.csv")
	allFindings = []
	if os.path.isfile(mergedCsv):
		with open(mergedCsv, "r", encoding="utf-8") as f:
			reader      = csv.DictReader(f)
			allFindings = list(reader)

	# Build summary stats
	severityCounts = Counter()
	categoryCounts = defaultdict(lambda: {"count": 0, "severities": Counter()})
	testCounts     = defaultdict(lambda: {"count": 0, "name": "", "severity": "", "category": ""})

	for finding in allFindings:
		sev = finding.get("severity", "UNKNOWN")
		cat = finding.get("category", "UNKNOWN")
		tid = finding.get("test_id", "")
		tname = finding.get("test_name", "")

		severityCounts[sev] += 1
		categoryCounts[cat]["count"] += 1
		categoryCounts[cat]["severities"][sev] += 1

		if tid:
			testCounts[tid]["count"] += 1
			testCounts[tid]["name"] = tname
			testCounts[tid]["severity"] = sev
			testCounts[tid]["category"] = cat

	# Top 10 failing tests
	topTests = sorted(testCounts.items(), key=lambda x: x[1]["count"], reverse=True)[:10]

	report = {
		"metadata": {
			"tool": "GCPHound",
			"version": VERSION,
			"timestamp": datetime.now().isoformat(),
			"project": projectId,
			"organization": orgId,
			"duration_seconds": round(totalDuration, 2),
			"scanners_run": len([r for r in scannerResults if r["status"] in ("PASS", "FINDINGS")]),
			"scanners_failed": len([r for r in scannerResults if r["status"] == "ERROR"]),
			"scanners_skipped": len([r for r in scannerResults if r["status"] == "SKIPPED"]),
		},
		"summary": {
			"totalFindings": len(allFindings),
			"by_severity": dict(severityCounts),
			"by_category": {
				cat: {"count": data["count"], "severities": dict(data["severities"])}
				for cat, data in categoryCounts.items()
			},
			"top_10_tests": [
				{"test_id": tid, **data} for tid, data in topTests
			],
		},
		"scanners": [
			{
				"key": r["key"],
				"name": r["name"],
				"status": r["status"],
				"findings_count": r["findingsCount"],
				"duration_seconds": round(r["duration"], 2),
				"error": r["error"],
			}
			for r in scannerResults
		],
		"findings": allFindings,
	}

	with open(reportPath, "w", encoding="utf-8") as f:
		json.dump(report, f, indent=2, default=str)

	return reportPath, report


# Generate self-contained HTML report with inline CSS/JS
def generateHtmlReport(outputDir, reportData):
	htmlPath = os.path.join(outputDir, "audit_report.html")

	meta     = reportData["metadata"]
	summary  = reportData["summary"]
	scanners = reportData["scanners"]
	findings = reportData["findings"]

	total    = summary["totalFindings"]
	critical = summary["by_severity"].get("CRITICAL", 0)
	high     = summary["by_severity"].get("HIGH", 0)
	medium   = summary["by_severity"].get("MEDIUM", 0)

	# Build category rows
	catRows = ""
	for cat, data in sorted(summary["by_category"].items(), key=lambda x: x[1]["count"], reverse=True):
		sevs = data.get("severities", {})
		catRows += f"""
		<tr>
		  <td>{_h(cat)}</td>
		  <td>{data['count']}</td>
		  <td><span class="sev-critical">{sevs.get('CRITICAL', 0)}</span></td>
		  <td><span class="sev-high">{sevs.get('HIGH', 0)}</span></td>
		  <td><span class="sev-medium">{sevs.get('MEDIUM', 0)}</span></td>
		</tr>"""

	# Build top 10 test rows
	topRows = ""
	for item in summary.get("top_10_tests", []):
		sev_class = f"sev-{item.get('severity', 'MEDIUM').lower()}"
		topRows += f"""
		<tr>
		  <td><code>{_h(item.get('test_id', ''))}</code></td>
		  <td>{_h(item.get('name', ''))}</td>
		  <td><span class="{sev_class}">{_h(item.get('severity', ''))}</span></td>
		  <td>{_h(item.get('category', ''))}</td>
		  <td><strong>{item.get('count', 0)}</strong></td>
		</tr>"""

	# Build scanner status rows
	scannerRows = ""
	for s in scanners:
		status_class = {
			"PASS": "status-pass",
			"FINDINGS": "status-findings",
			"ERROR": "status-error",
			"SKIPPED": "status-skipped",
		}.get(s["status"], "")
		error_info = f'<span class="error-info">{_h(s.get("error", "") or "")}</span>' if s.get("error") else ""
		scannerRows += f"""
		<tr>
		  <td>{_h(s['name'])}</td>
		  <td><span class="{status_class}">{s['status']}</span></td>
		  <td>{s['findings_count']}</td>
		  <td>{s['duration_seconds']:.1f}s</td>
		  <td>{error_info}</td>
		</tr>"""

	# Build findings table rows
	findingsRows = ""
	for f in findings:
		sev = f.get("severity", "UNKNOWN")
		sev_class = f"sev-{sev.lower()}"
		findingsRows += f"""
		<tr class="finding-row" data-severity="{sev}">
		  <td><code>{_h(f.get('test_id', ''))}</code></td>
		  <td><span class="{sev_class}">{sev}</span></td>
		  <td>{_h(f.get('category', ''))}</td>
		  <td>{_h(f.get('project', ''))}</td>
		  <td class="resource-col">{_h(f.get('resource', ''))}</td>
		  <td class="issue-col">{_h(f.get('issue', ''))}</td>
		</tr>"""

	# Severity bar widths
	sev_total = max(critical + high + medium, 1)
	crit_pct = (critical / sev_total) * 100
	high_pct = (high / sev_total) * 100
	med_pct = (medium / sev_total) * 100

	html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>GCPHound Security Audit Report — {_h(meta.get('project', 'N/A'))}</title>
<style>
  :root {{
	--bg: #0f1117;
	--surface: #1a1d27;
	--surface2: #242736;
	--border: #2e3245;
	--text: #e4e6f0;
	--text-dim: #8b8fa3;
	--critical: #ff4d6a;
	--high: #ff8c42;
	--medium: #ffd166;
	--pass: #06d6a0;
	--blue: #4ea8de;
	--purple: #9b5de5;
  }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
	font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
	background: var(--bg);
	color: var(--text);
	line-height: 1.6;
	padding: 2rem;
  }}
  .container {{ max-width: 1400px; margin: 0 auto; }}
  h1 {{
	font-size: 1.8rem;
	margin-bottom: 0.3rem;
	background: linear-gradient(135deg, var(--blue), var(--purple));
	-webkit-background-clip: text;
	-webkit-text-fill-color: transparent;
  }}
  .subtitle {{ color: var(--text-dim); margin-bottom: 2rem; font-size: 0.95rem; }}
  .meta-row {{
	display: flex; gap: 2rem; margin-bottom: 2rem; flex-wrap: wrap;
	color: var(--text-dim); font-size: 0.85rem;
  }}
  .meta-row span {{ display: flex; align-items: center; gap: 0.4rem; }}

  /* KPI Cards */
  .kpis {{
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
	gap: 1rem;
	margin-bottom: 2rem;
  }}
  .kpi {{
	background: var(--surface);
	border: 1px solid var(--border);
	border-radius: 12px;
	padding: 1.5rem;
	text-align: center;
  }}
  .kpi .number {{ font-size: 2.5rem; font-weight: 700; }}
  .kpi .label {{ font-size: 0.85rem; color: var(--text-dim); margin-top: 0.3rem; }}
  .kpi.critical .number {{ color: var(--critical); }}
  .kpi.high .number {{ color: var(--high); }}
  .kpi.medium .number {{ color: var(--medium); }}
  .kpi.total .number {{ color: var(--blue); }}
  .kpi.scanners .number {{ color: var(--pass); }}

  /* Severity Bar */
  .sev-bar-container {{ margin-bottom: 2rem; }}
  .sev-bar {{
	display: flex; height: 28px; border-radius: 8px; overflow: hidden;
	background: var(--surface);
  }}
  .sev-bar div {{ display: flex; align-items: center; justify-content: center;
	font-size: 0.75rem; font-weight: 600; color: #fff; min-width: 40px; }}
  .sev-bar .bar-crit {{ background: var(--critical); }}
  .sev-bar .bar-high {{ background: var(--high); color: #1a1d27; }}
  .sev-bar .bar-med {{ background: var(--medium); color: #1a1d27; }}
  .sev-bar-legend {{ display: flex; gap: 1.5rem; margin-top: 0.5rem; font-size: 0.8rem; color: var(--text-dim); }}
  .sev-bar-legend span::before {{ content: '●'; margin-right: 0.3rem; }}
  .legend-crit::before {{ color: var(--critical) !important; }}
  .legend-high::before {{ color: var(--high) !important; }}
  .legend-med::before {{ color: var(--medium) !important; }}

  /* Section */
  .section {{
	background: var(--surface);
	border: 1px solid var(--border);
	border-radius: 12px;
	padding: 1.5rem;
	margin-bottom: 1.5rem;
  }}
  .section h2 {{ font-size: 1.1rem; margin-bottom: 1rem; color: var(--blue); }}

  /* Tables */
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th {{
	text-align: left; padding: 0.6rem 0.8rem; border-bottom: 2px solid var(--border);
	color: var(--text-dim); font-weight: 600; text-transform: uppercase; font-size: 0.75rem;
	cursor: pointer; user-select: none; white-space: nowrap;
  }}
  th:hover {{ color: var(--text); }}
  th.sorted-asc::after {{ content: ' ▲'; }}
  th.sorted-desc::after {{ content: ' ▼'; }}
  td {{ padding: 0.5rem 0.8rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
  tr:hover {{ background: var(--surface2); }}
  code {{ background: var(--surface2); padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.8rem; }}
  .resource-col, .issue-col {{ max-width: 300px; word-break: break-all; }}

  /* Severity badges */
  .sev-critical {{ color: var(--critical); font-weight: 700; }}
  .sev-high {{ color: var(--high); font-weight: 600; }}
  .sev-medium {{ color: var(--medium); }}
  .sev-low {{ color: var(--blue); }}
  .sev-unknown {{ color: var(--text-dim); }}

  /* Status badges */
  .status-pass {{ color: var(--pass); font-weight: 600; }}
  .status-findings {{ color: var(--high); font-weight: 600; }}
  .status-error {{ color: var(--critical); font-weight: 600; }}
  .status-skipped {{ color: var(--text-dim); }}
  .error-info {{ font-size: 0.8rem; color: var(--text-dim); }}

  /* Filters */
  .filters {{
	display: flex; gap: 0.5rem; margin-bottom: 1rem; flex-wrap: wrap;
  }}
  .filter-btn {{
	padding: 0.4rem 1rem; border-radius: 6px; border: 1px solid var(--border);
	background: var(--surface2); color: var(--text); cursor: pointer;
	font-size: 0.8rem; transition: all 0.2s;
  }}
  .filter-btn:hover {{ border-color: var(--blue); }}
  .filter-btn.active {{ background: var(--blue); color: #fff; border-color: var(--blue); }}

  /* Footer */
  .footer {{ text-align: center; color: var(--text-dim); font-size: 0.8rem; margin-top: 2rem; padding-top: 1rem; border-top: 1px solid var(--border); }}

  @media print {{
	body {{ background: #fff; color: #000; }}
	.section {{ border: 1px solid #ddd; }}
	.kpi {{ border: 1px solid #ddd; }}
  }}
</style>
</head>
<body>
<div class="container">

  <h1>GCPHound Security Audit Report</h1>
  <p class="subtitle">Comprehensive security assessment across GCP services</p>

  <div class="meta-row">
	<span>🏗 <strong>Project:</strong> {_h(meta.get('project', 'N/A'))}</span>
	<span>🏢 <strong>Organization:</strong> {_h(meta.get('organization') or 'N/A')}</span>
	<span>📅 <strong>Date:</strong> {_h(meta.get('timestamp', '')[:19])}</span>
	<span>⏱ <strong>Duration:</strong> {meta.get('duration_seconds', 0):.1f}s</span>
	<span>🔧 <strong>Version:</strong> {VERSION}</span>
  </div>

  <!-- KPI Cards -->
  <div class="kpis">
	<div class="kpi total">
	  <div class="number">{total}</div>
	  <div class="label">Total Findings</div>
	</div>
	<div class="kpi critical">
	  <div class="number">{critical}</div>
	  <div class="label">Critical</div>
	</div>
	<div class="kpi high">
	  <div class="number">{high}</div>
	  <div class="label">High</div>
	</div>
	<div class="kpi medium">
	  <div class="number">{medium}</div>
	  <div class="label">Medium</div>
	</div>
	<div class="kpi scanners">
	  <div class="number">{meta.get('scanners_run', 0)}/{meta.get('scanners_run', 0) + meta.get('scanners_failed', 0) + meta.get('scanners_skipped', 0)}</div>
	  <div class="label">Scanners Completed</div>
	</div>
  </div>

  <!-- Severity Distribution Bar -->
  <div class="sev-bar-container">
	<div class="sev-bar">
	  {"" if critical == 0 else f'<div class="bar-crit" style="width:{crit_pct:.1f}%">CRITICAL {critical}</div>'}
	  {"" if high == 0 else f'<div class="bar-high" style="width:{high_pct:.1f}%">HIGH {high}</div>'}
	  {"" if medium == 0 else f'<div class="bar-med" style="width:{med_pct:.1f}%">MEDIUM {medium}</div>'}
	</div>
	<div class="sev-bar-legend">
	  <span class="legend-crit">Critical ({critical})</span>
	  <span class="legend-high">High ({high})</span>
	  <span class="legend-med">Medium ({medium})</span>
	</div>
  </div>

  <!-- Findings by Category -->
  <div class="section">
	<h2>Findings by Category</h2>
	<table>
	  <thead>
		<tr><th>Category</th><th>Total</th><th>Critical</th><th>High</th><th>Medium</th></tr>
	  </thead>
	  <tbody>{catRows}</tbody>
	</table>
  </div>

  <!-- Top Issues -->
  <div class="section">
	<h2>Top 10 Issues by Count</h2>
	<table>
	  <thead>
		<tr><th>Test ID</th><th>Name</th><th>Severity</th><th>Category</th><th>Count</th></tr>
	  </thead>
	  <tbody>{topRows}</tbody>
	</table>
  </div>

  <!-- Scanner Execution Summary -->
  <div class="section">
	<h2>Scanner Execution Summary</h2>
	<table>
	  <thead>
		<tr><th>Scanner</th><th>Status</th><th>Findings</th><th>Duration</th><th>Notes</th></tr>
	  </thead>
	  <tbody>{scannerRows}</tbody>
	</table>
  </div>

  <!-- All Findings -->
  <div class="section">
	<h2>All Findings ({total})</h2>
	<div class="filters">
	  <button class="filter-btn active" onclick="filterFindings('ALL')">All ({total})</button>
	  <button class="filter-btn" onclick="filterFindings('CRITICAL')">Critical ({critical})</button>
	  <button class="filter-btn" onclick="filterFindings('HIGH')">High ({high})</button>
	  <button class="filter-btn" onclick="filterFindings('MEDIUM')">Medium ({medium})</button>
	</div>
	<table id="findings-table">
	  <thead>
		<tr>
		  <th onclick="sortTable(0)">Test ID</th>
		  <th onclick="sortTable(1)">Severity</th>
		  <th onclick="sortTable(2)">Category</th>
		  <th onclick="sortTable(3)">Project</th>
		  <th onclick="sortTable(4)">Resource</th>
		  <th onclick="sortTable(5)">Issue</th>
		</tr>
	  </thead>
	  <tbody>{findingsRows}</tbody>
	</table>
  </div>

  <div class="footer">
	Generated by GCPHound v{VERSION} &mdash; {_h(meta.get('timestamp', '')[:19])}
  </div>

</div>

<script>
  // Filter findings by severity
  function filterFindings(severity) {{
	document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
	event.target.classList.add('active');
	document.querySelectorAll('.finding-row').forEach(row => {{
	  if (severity === 'ALL' || row.dataset.severity === severity) {{
		row.style.display = '';
	  }} else {{
		row.style.display = 'none';
	  }}
	}});
  }}

  // Sort table by column
  let sortDirections = {{}};
  function sortTable(colIdx) {{
	const table = document.getElementById('findings-table');
	const tbody = table.querySelector('tbody');
	const rows = Array.from(tbody.querySelectorAll('tr'));
	const headers = table.querySelectorAll('th');

	const dir = sortDirections[colIdx] === 'asc' ? 'desc' : 'asc';
	sortDirections[colIdx] = dir;

	headers.forEach((h, i) => {{
	  h.classList.remove('sorted-asc', 'sorted-desc');
	  if (i === colIdx) h.classList.add(dir === 'asc' ? 'sorted-asc' : 'sorted-desc');
	}});

	rows.sort((a, b) => {{
	  const aText = (a.cells[colIdx]?.textContent || '').trim();
	  const bText = (b.cells[colIdx]?.textContent || '').trim();
	  const cmp = aText.localeCompare(bText, undefined, {{ numeric: true }});
	  return dir === 'asc' ? cmp : -cmp;
	}});

	rows.forEach(row => tbody.appendChild(row));
  }}
</script>
</body>
</html>"""

	with open(htmlPath, "w", encoding="utf-8") as f:
		f.write(html)

	return htmlPath


# HTML-escape a string
def _h(text):
	if text is None:
		return ""
	return (
		str(text)
		.replace("&", "&amp;")
		.replace("<", "&lt;")
		.replace(">", "&gt;")
		.replace('"', "&quot;")
	)


# Run summarize_findings.py on the output directory
def runAutoSummary(outputDir, scriptDir):
	summaryScript = os.path.join(scriptDir, "tools", "summarize_findings.py")
	if not os.path.isfile(summaryScript):
		print(f"  {Colors.YELLOW}Warning: summarize_findings.py not found, skipping summary{Colors.RESET}")
		return

	try:
		proc = subprocess.run(
			[sys.executable, summaryScript, "--dir", outputDir],
			capture_output=False,
			text=True,
			timeout=60,
		)
	except Exception as e:
		print(f"  {Colors.YELLOW}Warning: Summary failed: {e}{Colors.RESET}")


# Entry point
def main():
	parser = argparse.ArgumentParser(
		description="GCPHound — Run all security scanners and generate reports",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  %(prog)s --project my-project
  %(prog)s --project my-project --org 123456789
  %(prog)s --project my-project --include iam,compute,gke
  %(prog)s --project my-project --exclude scc,pubsub
  %(prog)s --list-scanners

Output:
  Creates a timestamped directory under --output-dir with:
	- Individual CSV per scanner
	- allFindings.csv (merged superset)
	- audit_report.json (full JSON report)
	- audit_report.html (self-contained HTML report)
		""",
	)
	parser.add_argument("--project", dest="project", help="GCP project ID to audit (required)")
	parser.add_argument("--org", dest="org", help="GCP organization ID (enables SCC scanner)")
	parser.add_argument("--include", dest="include", help="Comma-separated list of scanners to run (e.g., iam,compute,gke)")
	parser.add_argument("--exclude", dest="exclude", help="Comma-separated list of scanners to skip (e.g., scc,pubsub)")
	parser.add_argument("--output-dir", dest="outputDir", default="./audit_results", help="Base output directory (default: ./audit_results)")
	parser.add_argument("--list-scanners", dest="listScanners", action="store_true", help="List all available scanners and exit")
	parser.add_argument("--skip-html", dest="skipHtml", action="store_true", help="Skip HTML report generation")
	parser.add_argument("--skip-json", dest="skipJson", action="store_true", help="Skip JSON report generation")
	parser.add_argument("--skip-merge", dest="skipMerge", action="store_true", help="Skip merged CSV generation")
	parser.add_argument("--skip-summary", dest="skipSummary", action="store_true", help="Skip auto-run of summarize_findings.py")
	parser.add_argument("--parallel", dest="parallel", action="store_true", help="Run selected scanners concurrently (one worker per runnable scanner)")
	parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
	args = parser.parse_args()

	# List scanners mode
	if args.listScanners:
		printBanner()
		printScannerTable()
		return

	# Validate required args
	if not args.project:
		parser.error("--project is required. Use --list-scanners to see available scanners.")

	# Resolve scanner list
	if args.include and args.exclude:
		parser.error("Cannot use --include and --exclude together.")

	selected_scanners = resolveScannerList(args.include, args.exclude)

	# Create output directory
	timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
	run_dir = os.path.join(args.outputDir, f"{args.project}_{timestamp}")
	os.makedirs(run_dir, exist_ok=True)

	# Determine script directory (where all scanner scripts live)
	scriptDir = os.path.dirname(os.path.abspath(__file__))

	# Start audit
	printBanner()

	print(f"  {Colors.BOLD}Audit Configuration:{Colors.RESET}")
	print(f"    Project:     {Colors.CYAN}{args.project}{Colors.RESET}")
	print(f"    Organization:{Colors.CYAN} {args.org or 'Not provided (SCC will be skipped)'}{Colors.RESET}")
	print(f"    Scanners:    {len(selected_scanners)} selected")
	print(f"    Output:      {run_dir}")
	print(f"    Timestamp:   {timestamp}")
	print()

	# Count project vs org scanners
	project_scanners = [k for k in selected_scanners if SCANNERS[k]["type"] == "project"]
	org_scanners = [k for k in selected_scanners if SCANNERS[k]["type"] == "org"]

	total_to_run = len(project_scanners)
	if args.org:
		total_to_run += len(org_scanners)
	else:
		for k in org_scanners:
			print(f"  {Colors.YELLOW}⊘ Skipping {SCANNERS[k]['name']} (requires --org flag){Colors.RESET}")

	if args.parallel:
		print(f"\n{Colors.BOLD}  Starting security audit ({total_to_run} scanners) in parallel...{Colors.RESET}")
	else:
		print(f"\n{Colors.BOLD}  Starting security audit ({total_to_run} scanners)...{Colors.RESET}")
	print(f"  {'═'*65}\n")

	# Run scanners
	scannerResults = []
	skippedResults = []
	audit_start = time.time()
	runnable_scanners = list(project_scanners)
	if args.org:
		runnable_scanners.extend(org_scanners)
	else:
		for key in org_scanners:
			skippedResults.append({
				"key": key,
				"name": SCANNERS[key]["name"],
				"status": "SKIPPED",
				"findingsCount": 0,
				"csvPath": "",
				"duration": 0.0,
				"error": "Organization ID not provided",
				"stdout": "",
				"stderr": "",
				"startedAt": None,
				"endedAt": None,
			})

	if args.parallel and runnable_scanners:
		with ThreadPoolExecutor(max_workers=len(runnable_scanners)) as executor:
			futureToKey = {
				executor.submit(runScanner, key, args.project, args.org, run_dir, scriptDir): key
				for key in runnable_scanners
			}
			completed = 0
			for future in as_completed(futureToKey):
				key = futureToKey[future]
				info = SCANNERS[key]
				completed += 1
				print(f"  [{completed}/{total_to_run}] {Colors.BOLD}{info['name']}{Colors.RESET} ({info['tests']} tests)")
				try:
					result = future.result()
				except Exception as err:
					result = {
						"key": key,
						"name": info["name"],
						"status": "ERROR",
						"findingsCount": 0,
						"csvPath": os.path.join(run_dir, f"{key}.csv"),
						"duration": 0.0,
						"error": str(err),
						"stdout": "",
						"stderr": "",
						"startedAt": None,
						"endedAt": None,
					}
				scannerResults.append(result)
				printScannerCompletion(result)
				print()
	else:
		current = 0
		for key in runnable_scanners:
			current += 1
			info = SCANNERS[key]
			print(f"  [{current}/{total_to_run}] {Colors.BOLD}{info['name']}{Colors.RESET} ({info['tests']} tests)")
			result = runScanner(key, args.project, args.org, run_dir, scriptDir)
			scannerResults.append(result)
			printScannerCompletion(result)
			print()

	scannerResults = orderScannerResults(scannerResults + skippedResults, selected_scanners)

	audit_duration = time.time() - audit_start

	# Post-scan processing
	print(f"\n  {'═'*65}")
	print(f"  {Colors.BOLD}Post-scan processing...{Colors.RESET}\n")

	# Merge CSVs
	merged_path = None
	total_merged = 0
	if not args.skipMerge:
		print(f"  → Merging findings into unified CSV...")
		merged_path, total_merged = mergeCsvs(run_dir, scannerResults)
		print(f"    {Colors.GREEN}✓{Colors.RESET} {total_merged} findings → allFindings.csv")

	# JSON report
	report_json_path = None
	reportData = None
	if not args.skipJson:
		print(f"  → Generating JSON report...")
		report_json_path, reportData = generateJsonReport(
			run_dir, scannerResults, args.project, args.org, audit_duration
		)
		print(f"    {Colors.GREEN}✓{Colors.RESET} audit_report.json")

	# HTML report
	report_htmlPath = None
	if not args.skipHtml:
		if reportData is None:
			# Need report data for HTML even if JSON was skipped
			_, reportData = generateJsonReport(
				run_dir, scannerResults, args.project, args.org, audit_duration
			)
		print(f"  → Generating HTML report...")
		report_htmlPath = generateHtmlReport(run_dir, reportData)
		print(f"    {Colors.GREEN}✓{Colors.RESET} audit_report.html")

	# Auto-summary
	if not args.skipSummary:
		print(f"  → Running findings summary...\n")
		runAutoSummary(run_dir, scriptDir)

	# Final completion banner
	totalFindings = sum(r["findingsCount"] for r in scannerResults)
	passed = len([r for r in scannerResults if r["status"] == "PASS"])
	with_findings = len([r for r in scannerResults if r["status"] == "FINDINGS"])
	errored = len([r for r in scannerResults if r["status"] == "ERROR"])
	skipped = len([r for r in scannerResults if r["status"] == "SKIPPED"])

	# Count severities from merged data
	severity_totals = Counter()
	if reportData:
		severity_totals = Counter(reportData["summary"]["by_severity"])

	print(f"\n{'═'*70}")
	print(f"{Colors.BOLD}{Colors.CYAN}  AUDIT COMPLETE{Colors.RESET}")
	print(f"{'═'*70}")
	print(f"""
  Project:       {args.project}
  Duration:      {audit_duration:.1f} seconds
  Scanners:      {passed + with_findings} passed, {errored} errors, {skipped} skipped

  {Colors.BOLD}Findings:{Colors.RESET}       {totalFindings} total
	{Colors.RED}{Colors.BOLD}CRITICAL:{Colors.RESET}     {severity_totals.get('CRITICAL', 0)}
	{Colors.RED}HIGH:{Colors.RESET}         {severity_totals.get('HIGH', 0)}
	{Colors.YELLOW}MEDIUM:{Colors.RESET}       {severity_totals.get('MEDIUM', 0)}

  {Colors.BOLD}Output Files:{Colors.RESET}
	📁 {run_dir}/""")

	# List generated files
	for f in sorted(os.listdir(run_dir)):
		fpath = os.path.join(run_dir, f)
		size = os.path.getsize(fpath)
		size_str = f"{size / 1024:.1f} KB" if size > 1024 else f"{size} B"
		marker = "📊" if f.endswith(".html") else "📋" if f.endswith(".json") else "📄"
		print(f"       {marker} {f} ({size_str})")

	print(f"\n{'═'*70}\n")

	# Exit code: 1 if critical findings exist
	if severity_totals.get("CRITICAL", 0) > 0:
		print(f"  {Colors.RED}{Colors.BOLD}⚠ CRITICAL findings detected — exiting with code 1{Colors.RESET}\n")
		sys.exit(1)
	else:
		print(f"  {Colors.GREEN}No CRITICAL findings — exiting with code 0{Colors.RESET}\n")
		sys.exit(0)


if __name__ == "__main__":
	main()
