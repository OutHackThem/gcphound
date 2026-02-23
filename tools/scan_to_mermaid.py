#!/usr/bin/env python3

import json
import argparse
import sys
from datetime import datetime

DANGEROUS_ROLES = {
	"roles/owner",
	"roles/editor",
	"roles/iam.serviceAccountUser",
	"roles/iam.serviceAccountTokenCreator",
	"roles/iam.serviceAccountKeyAdmin",
	"roles/run.admin",
	"roles/cloudfunctions.admin",
	"roles/compute.admin",
	"roles/container.admin",
	"roles/resourcemanager.projectIamAdmin",
}

BROAD_ROLES = {
	"roles/bigquery.dataEditor",
	"roles/bigquery.admin",
	"roles/storage.objectAdmin",
	"roles/storage.admin",
	"roles/secretmanager.admin",
	"roles/cloudkms.admin",
	"roles/pubsub.admin",
}

RISK_COLORS = {
	"CRITICAL": "#b71c1c",
	"HIGH":     "#d32f2f",
	"MEDIUM":   "#ef6c00",
	"LOW":      "#f9a825",
}

# Sanitize node IDs for mermaid
def sanitizeId(text):
	cleaned = text.replace("@", "_at_")
	cleaned = cleaned.replace(".", "_")
	cleaned = cleaned.replace("-", "_")
	cleaned = cleaned.replace("/", "_")
	cleaned = cleaned.replace(":", "_")
	cleaned = cleaned.replace(" ", "_")
	cleaned = cleaned.replace("(", "")
	cleaned = cleaned.replace(")", "")
	cleaned = cleaned.replace(",", "")
	return cleaned

# Truncate long names for display
def truncateName(name, maxLen=35):
	if len(name) <= maxLen:
		return name
	return name[:maxLen - 3] + "..."

# Extract short SA name from email
def shortSaName(email):
	if not email:
		return ""
	return email.split("@")[0]

# Load scan JSON from file
def loadScanData(inputFile):
	with open(inputFile, "r") as f:
		return json.load(f)

# Build list of exposed entry points from exposure array
def buildEntryPoints(exposureData):
	entryPoints = []
	for item in exposureData:
		resource = item.get("resource", "")
		detail   = item.get("detail", "")
		risk     = item.get("risk", "LOW")
		entryPoints.append({
			"resource": resource,
			"detail":   detail,
			"risk":     risk,
		})
	return entryPoints

# Group attack paths by service account for blast radius
def buildBlastRadius(attackPaths, sharedSas):
	saMap = {}

	for path in attackPaths:
		saEmail       = path.get("sa_email", "")
		resourceType  = path.get("resource_type", "")
		resourceName  = path.get("resource_name", "")
		exposure      = path.get("exposure", "")
		dangerousRls  = [r.get("role", "") for r in path.get("dangerous_roles", [])]
		broadRls      = [r.get("role", "") for r in path.get("broad_roles", [])]

		if not saEmail:
			continue

		if saEmail not in saMap:
			saMap[saEmail] = {
				"resources":      [],
				"dangerousRoles": set(),
				"broadRoles":     set(),
				"allRoles":       set(),
				"exposedCount":   0,
			}

		saMap[saEmail]["resources"].append({
			"type":     resourceType,
			"name":     resourceName,
			"exposed":  bool(exposure),
			"exposure": exposure,
		})

		saMap[saEmail]["dangerousRoles"].update(dangerousRls)
		saMap[saEmail]["broadRoles"].update(broadRls)
		saMap[saEmail]["allRoles"].update(dangerousRls + broadRls)

		if exposure:
			saMap[saEmail]["exposedCount"] += 1

	# Enrich with shared SA data
	for saEmail, saInfo in sharedSas.items():
		if saEmail not in saMap:
			saMap[saEmail] = {
				"resources":      [],
				"dangerousRoles": set(),
				"broadRoles":     set(),
				"allRoles":       set(),
				"exposedCount":   0,
			}

		privEsc = set(saInfo.get("priv_esc_roles", []))
		roles   = set(saInfo.get("roles", []))

		saMap[saEmail]["dangerousRoles"].update(privEsc)
		saMap[saEmail]["allRoles"].update(roles)

		for r in roles:
			if r in BROAD_ROLES:
				saMap[saEmail]["broadRoles"].add(r)

	return saMap

# Classify SA risk level based on roles
def classifySaRisk(saInfo):
	if saInfo["dangerousRoles"] & DANGEROUS_ROLES:
		return "CRITICAL" if saInfo["exposedCount"] > 0 else "HIGH"
	if saInfo["broadRoles"] & BROAD_ROLES:
		return "MEDIUM"
	return "LOW"

# Determine which data services a role can reach
def rolesToDataTargets(roles):
	targets = set()
	for role in roles:
		if "bigquery" in role.lower():
			targets.add("BigQuery")
		if "storage" in role.lower():
			targets.add("Cloud Storage")
		if "secretmanager" in role.lower():
			targets.add("Secret Manager")
		if "cloudkms" in role.lower() or "kms" in role.lower():
			targets.add("KMS")
		if "pubsub" in role.lower():
			targets.add("Pub/Sub")
		if role in ("roles/editor", "roles/owner"):
			targets.update(["BigQuery", "Cloud Storage", "Secret Manager", "KMS", "Pub/Sub"])
	return targets

# Generate the mermaid diagram string
def generateMermaid(scanData):
	project      = scanData.get("project", "unknown")
	summary      = scanData.get("summary", {})
	exposureData = scanData.get("exposure", [])
	attackPaths  = scanData.get("attack_paths", [])
	sharedSas    = scanData.get("shared_service_accounts", {})
	services     = scanData.get("services", {})

	entryPoints  = buildEntryPoints(exposureData)
	blastRadius  = buildBlastRadius(attackPaths, sharedSas)

	totalResources = summary.get("total_resources", 0)
	exposureCount  = summary.get("exposure_points", 0)
	highCount      = summary.get("high_exposures", 0)

	lines = []
	lines.append("graph TB")
	lines.append(f"    %% GCP Attack Surface & Blast Radius — {project}")
	lines.append(f"    %% {totalResources} resources | {exposureCount} exposure points | {highCount} high-risk")
	lines.append("")

	# Internet node
	lines.append('    INTERNET((("🌐 Internet")))')
	lines.append("")

	# ── Exposed entry points grouped by risk ──
	highExposures   = [e for e in entryPoints if e["risk"] == "HIGH"]
	mediumExposures = [e for e in entryPoints if e["risk"] == "MEDIUM"]
	lowExposures    = [e for e in entryPoints if e["risk"] == "LOW"]

	lines.append('    subgraph ENTRY["⚡ Entry Points — External Exposure"]')
	lines.append("        direction TB")

	if highExposures:
		lines.append('        subgraph HIGH_EXP["🔴 HIGH Risk"]')
		for i, ep in enumerate(highExposures):
			nodeId    = f"HE_{i}"
			resource  = truncateName(ep["resource"])
			detail    = truncateName(ep["detail"], 40)
			lines.append(f'            {nodeId}["{resource}\\n{detail}"]')
		lines.append("        end")

	if mediumExposures:
		lines.append('        subgraph MED_EXP["🟠 MEDIUM Risk"]')
		for i, ep in enumerate(mediumExposures):
			nodeId    = f"ME_{i}"
			resource  = truncateName(ep["resource"])
			detail    = truncateName(ep["detail"], 40)
			lines.append(f'            {nodeId}["{resource}\\n{detail}"]')
		lines.append("        end")

	if lowExposures:
		lines.append('        subgraph LOW_EXP["🟡 LOW Risk"]')
		for i, ep in enumerate(lowExposures):
			nodeId    = f"LE_{i}"
			resource  = truncateName(ep["resource"])
			detail    = truncateName(ep["detail"], 40)
			lines.append(f'            {nodeId}["{resource}\\n{detail}"]')
		lines.append("        end")

	lines.append("    end")
	lines.append("")

	# Internet connections
	if highExposures:
		lines.append("    INTERNET ==> HIGH_EXP")
	if mediumExposures:
		lines.append("    INTERNET --> MED_EXP")
	if lowExposures:
		lines.append("    INTERNET -.-> LOW_EXP")
	lines.append("")

	# ── Blast Radius: SA layer ──
	# Sort SAs by risk (most dangerous first)
	sortedSas = sorted(
		blastRadius.items(),
		key=lambda x: (
			len(x[1]["dangerousRoles"] & DANGEROUS_ROLES),
			x[1]["exposedCount"],
			len(x[1]["resources"]),
		),
		reverse=True,
	)

	lines.append('    subgraph BLAST["💥 Blast Radius — Service Account Pivot"]')
	lines.append("        direction TB")

	saNodeMap = {}
	for idx, (saEmail, saInfo) in enumerate(sortedSas):
		saShort      = shortSaName(saEmail)
		saNodeId     = f"SA_{idx}"
		saNodeMap[saEmail] = saNodeId
		riskLevel    = classifySaRisk(saInfo)
		resCount     = len(saInfo["resources"])
		dangerCount  = len(saInfo["dangerousRoles"] & DANGEROUS_ROLES)

		riskIcon = {"CRITICAL": "⛔", "HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟢"}.get(riskLevel, "⚪")

		# SA subgraph with roles
		saLabel = f"{riskIcon} {truncateName(saShort, 25)}"
		lines.append(f'        subgraph {saNodeId}["{saLabel}\\n{resCount} resources"]')

		# Show dangerous roles
		dangerousDisplay = saInfo["dangerousRoles"] & DANGEROUS_ROLES
		broadDisplay     = saInfo["broadRoles"] & BROAD_ROLES

		if dangerousDisplay:
			roleLines = "\\n".join(sorted(dangerousDisplay))
			lines.append(f'            {saNodeId}_DR["⚠️ PRIVESC\\n{roleLines}"]')

		if broadDisplay:
			roleLines = "\\n".join(sorted(broadDisplay))
			lines.append(f'            {saNodeId}_BR["📋 BROAD ACCESS\\n{roleLines}"]')

		# List attached resources
		resTypes = {}
		for res in saInfo["resources"]:
			resType = res["type"]
			if resType not in resTypes:
				resTypes[resType] = []
			resTypes[resType].append(res)

		for resType, resList in resTypes.items():
			resNodeId  = f"{saNodeId}_{sanitizeId(resType)}"
			names      = [truncateName(r["name"], 20) for r in resList[:4]]
			overflow   = f"\\n+{len(resList) - 4} more" if len(resList) > 4 else ""
			nameStr    = "\\n".join(names) + overflow
			exposed    = sum(1 for r in resList if r["exposed"])
			expLabel   = f" 🌐{exposed}" if exposed else ""
			lines.append(f'            {resNodeId}["{resType}{expLabel}\\n{nameStr}"]')

		lines.append("        end")

	lines.append("    end")
	lines.append("")

	# ── Connect exposed entry points to SAs via attack paths ──
	lines.append("    %% Attack path connections: entry point → SA")
	connSeen = set()
	for path in attackPaths:
		saEmail      = path.get("sa_email", "")
		exposure     = path.get("exposure", "")
		resourceName = path.get("resource_name", "")

		if not saEmail or saEmail not in saNodeMap:
			continue
		if not exposure:
			continue

		saNodeId = saNodeMap[saEmail]

		# Find matching entry point node
		for i, ep in enumerate(highExposures):
			if resourceName in ep["resource"] or ep["resource"].split(": ")[-1] in resourceName:
				connKey = f"HE_{i}_{saNodeId}"
				if connKey not in connSeen:
					lines.append(f"    HE_{i} ==> {saNodeId}")
					connSeen.add(connKey)

		for i, ep in enumerate(mediumExposures):
			if resourceName in ep["resource"] or ep["resource"].split(": ")[-1] in resourceName:
				connKey = f"ME_{i}_{saNodeId}"
				if connKey not in connSeen:
					lines.append(f"    ME_{i} --> {saNodeId}")
					connSeen.add(connKey)

	# Also connect Cloud Run/Function entry points by matching SA
	for path in attackPaths:
		saEmail      = path.get("sa_email", "")
		exposure     = path.get("exposure", "")
		resourceName = path.get("resource_name", "")

		if not saEmail or not exposure or saEmail not in saNodeMap:
			continue

		saNodeId = saNodeMap[saEmail]

		# Match by resource name substring in exposure entries
		for i, ep in enumerate(mediumExposures):
			epResName = ep["resource"].split(": ")[-1].strip()
			if epResName.lower() == resourceName.lower():
				connKey = f"ME_{i}_{saNodeId}"
				if connKey not in connSeen:
					lines.append(f"    ME_{i} --> {saNodeId}")
					connSeen.add(connKey)

	lines.append("")

	# ── Data targets (what gets compromised) ──
	lines.append('    subgraph DATA["🎯 Compromised Assets — Data Layer"]')
	lines.append("        direction TB")

	bqCount  = services.get("BigQuery", {}).get("count", 0)
	gcsCount = services.get("Cloud Storage Buckets", {}).get("count", 0)
	smCount  = services.get("Secret Manager", {}).get("count", 0)
	kmsCount = services.get("KMS Keys", {}).get("count", 0)
	psCount  = services.get("Pub/Sub Topics", {}).get("count", 0)

	lines.append(f'        DATA_BQ["📊 BigQuery\\n{bqCount} tables/views"]')
	lines.append(f'        DATA_GCS["🪣 Cloud Storage\\n{gcsCount} buckets"]')
	lines.append(f'        DATA_SM["🔐 Secret Manager\\n{smCount} secrets"]')
	lines.append(f'        DATA_KMS["🔑 KMS\\n{kmsCount} keys"]')
	lines.append(f'        DATA_PS["📨 Pub/Sub\\n{psCount} topics"]')
	lines.append("    end")
	lines.append("")

	# Connect SAs to data targets based on roles
	lines.append("    %% Blast radius: SA → data targets")
	dataNodeMap = {
		"BigQuery":       "DATA_BQ",
		"Cloud Storage":  "DATA_GCS",
		"Secret Manager": "DATA_SM",
		"KMS":            "DATA_KMS",
		"Pub/Sub":        "DATA_PS",
	}

	dataConnSeen = set()
	for saEmail, saInfo in sortedSas:
		saNodeId    = saNodeMap[saEmail]
		allRoles    = saInfo["dangerousRoles"] | saInfo["broadRoles"] | saInfo["allRoles"]
		dataTargets = rolesToDataTargets(allRoles)

		for target in dataTargets:
			if target in dataNodeMap:
				connKey = f"{saNodeId}_{dataNodeMap[target]}"
				if connKey not in dataConnSeen:
					edgeStyle = "==>" if classifySaRisk(saInfo) in ("CRITICAL", "HIGH") else "-->"
					lines.append(f"    {saNodeId} {edgeStyle} {dataNodeMap[target]}")
					dataConnSeen.add(connKey)

	lines.append("")

	# ── Compute / GKE (lateral movement targets) ──
	gkeClusters = services.get("GKE Clusters", {}).get("resources", [])
	vmCount     = services.get("VM Instances", {}).get("count", 0)
	nodePools   = services.get("GKE Node Pools", {}).get("resources", [])
	arCount     = services.get("Artifact Registry", {}).get("count", 0)

	lines.append('    subgraph LATERAL["🔀 Lateral Movement Targets"]')
	lines.append("        direction TB")

	if gkeClusters:
		npStr = "\\n".join(truncateName(np, 25) for np in nodePools[:4])
		lines.append(f'        LAT_GKE["☸️ GKE\\n{", ".join(gkeClusters)}\\n{npStr}"]')

	if vmCount:
		lines.append(f'        LAT_VM["🖥️ VMs\\n{vmCount} instances"]')

	if arCount:
		lines.append(f'        LAT_AR["📦 Artifact Registry\\n{arCount} repos"]')

	lines.append("    end")
	lines.append("")

	# Connect SAs that have editor/compute roles to lateral targets
	lines.append("    %% Lateral movement paths")
	for saEmail, saInfo in sortedSas:
		saNodeId  = saNodeMap[saEmail]
		allRoles  = saInfo["dangerousRoles"] | saInfo["allRoles"]

		hasCompute = any(
			r in allRoles for r in (
				"roles/editor", "roles/owner", "roles/compute.admin",
				"roles/container.admin", "roles/run.admin",
			)
		)
		if not hasCompute:
			continue

		if gkeClusters:
			lines.append(f"    {saNodeId} ==> LAT_GKE")
		if vmCount:
			lines.append(f"    {saNodeId} ==> LAT_VM")

		hasAr = any(r in allRoles for r in ("roles/editor", "roles/owner", "roles/artifactregistry.writer"))
		if hasAr and arCount:
			lines.append(f"    {saNodeId} -.-> LAT_AR")

	lines.append("")

	# ── Styling ──
	lines.append("    %% Styling")
	lines.append("    classDef critical fill:#b71c1c,color:#fff,stroke:#880e0e,stroke-width:3px")
	lines.append("    classDef high fill:#d32f2f,color:#fff,stroke:#b71c1c,stroke-width:2px")
	lines.append("    classDef medium fill:#ef6c00,color:#fff,stroke:#e65100,stroke-width:2px")
	lines.append("    classDef low fill:#f9a825,color:#333,stroke:#f57f17")
	lines.append("    classDef data fill:#4a148c,color:#fff,stroke:#311b92,stroke-width:2px")
	lines.append("    classDef lateral fill:#1b5e20,color:#fff,stroke:#0d3311,stroke-width:2px")
	lines.append("    classDef internet fill:#0d47a1,color:#fff,stroke:#002171,stroke-width:3px")

	# Apply styles to entry points
	highNodes   = [f"HE_{i}" for i in range(len(highExposures))]
	medNodes    = [f"ME_{i}" for i in range(len(mediumExposures))]
	lowNodes    = [f"LE_{i}" for i in range(len(lowExposures))]

	if highNodes:
		lines.append(f"    class {','.join(highNodes)} high")
	if medNodes:
		lines.append(f"    class {','.join(medNodes)} medium")
	if lowNodes:
		lines.append(f"    class {','.join(lowNodes)} low")

	# Style SA nodes by risk
	for saEmail, saInfo in sortedSas:
		saNodeId  = saNodeMap[saEmail]
		riskLevel = classifySaRisk(saInfo)
		if riskLevel == "CRITICAL":
			lines.append(f"    class {saNodeId} critical")
		elif riskLevel == "HIGH":
			lines.append(f"    class {saNodeId} high")
		elif riskLevel == "MEDIUM":
			lines.append(f"    class {saNodeId} medium")

	lines.append("    class DATA_BQ,DATA_GCS,DATA_SM,DATA_KMS,DATA_PS data")
	lines.append("    class LAT_GKE,LAT_VM,LAT_AR lateral")
	lines.append("    class INTERNET internet")

	return "\n".join(lines)

# Write mermaid output to file or stdout
def writeMermaid(mermaidStr, outputFile):
	if outputFile:
		with open(outputFile, "w") as f:
			f.write(mermaidStr)
		print(f"[+] Mermaid diagram written to {outputFile}")
	else:
		print(mermaidStr)

# Entry point
def main():
	parser = argparse.ArgumentParser(description="Convert GCP scan JSON to Mermaid attack surface diagram")
	parser.add_argument("--input", "-i", default="scan.json", help="Input scan JSON file (default: scan.json)")
	parser.add_argument("--output", "-o", default=None, help="Output .mmd file (default: stdout)")
	parser.add_argument("--html", action="store_true", help="Wrap output in HTML with mermaid.js renderer")
	args = parser.parse_args()

	scanData   = loadScanData(args.input)
	mermaidStr = generateMermaid(scanData)

	if args.html:
		htmlOut = args.output or "attack_surface.html"
		writeHtml(mermaidStr, scanData, htmlOut)
	else:
		writeMermaid(mermaidStr, args.output)

# Generate self-contained HTML with mermaid.js
def writeHtml(mermaidStr, scanData, outputFile):
	project   = scanData.get("project", "unknown")
	scanTime  = scanData.get("scan_time", "")
	summary   = scanData.get("summary", {})

	htmlContent = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Attack Surface — {project}</title>
<style>
	body {{
		font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
		background: #0d1117;
		color: #c9d1d9;
		margin: 0;
		padding: 20px;
	}}
	.header {{
		text-align: center;
		padding: 20px 0;
		border-bottom: 1px solid #30363d;
		margin-bottom: 20px;
	}}
	.header h1 {{
		color: #58a6ff;
		margin: 0 0 8px 0;
	}}
	.header .meta {{
		color: #8b949e;
		font-size: 14px;
	}}
	.stats {{
		display: flex;
		justify-content: center;
		gap: 24px;
		margin: 16px 0;
		flex-wrap: wrap;
	}}
	.stat {{
		background: #161b22;
		border: 1px solid #30363d;
		border-radius: 8px;
		padding: 12px 20px;
		text-align: center;
	}}
	.stat .num {{
		font-size: 28px;
		font-weight: bold;
	}}
	.stat .label {{
		font-size: 12px;
		color: #8b949e;
	}}
	.stat.critical .num {{ color: #f85149; }}
	.stat.high .num {{ color: #da3633; }}
	.stat.medium .num {{ color: #d29922; }}
	.stat.ok .num {{ color: #3fb950; }}
	.diagram {{
		background: #161b22;
		border: 1px solid #30363d;
		border-radius: 8px;
		padding: 20px;
		overflow-x: auto;
	}}
	.mermaid {{
		display: flex;
		justify-content: center;
	}}
</style>
</head>
<body>
<div class="header">
	<h1>🎯 GCP Attack Surface & Blast Radius</h1>
	<div class="meta">{project} — Scanned {scanTime}</div>
</div>
<div class="stats">
	<div class="stat ok"><div class="num">{summary.get('total_resources', 0)}</div><div class="label">Resources</div></div>
	<div class="stat medium"><div class="num">{summary.get('exposure_points', 0)}</div><div class="label">Exposure Points</div></div>
	<div class="stat high"><div class="num">{summary.get('high_exposures', 0)}</div><div class="label">High Risk</div></div>
	<div class="stat critical"><div class="num">{summary.get('exposed_with_priv_esc', 0)}</div><div class="label">Priv Esc Paths</div></div>
</div>
<div class="diagram">
	<pre class="mermaid">
{mermaidStr}
	</pre>
</div>
<script type="module">
	import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';
	mermaid.initialize({{
		startOnLoad: true,
		theme: 'dark',
		securityLevel: 'loose',
		flowchart: {{ curve: 'basis', htmlLabels: true }},
	}});
</script>
</body>
</html>"""

	with open(outputFile, "w") as f:
		f.write(htmlContent)
	print(f"[+] HTML attack surface diagram written to {outputFile}")

if __name__ == '__main__':
	main()
