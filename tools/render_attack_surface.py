#!/usr/bin/env python3

import argparse
import html
import json
import sys
from datetime import datetime


# ─── HTML Report ─────────────────────────────────────────────────────────

# Generate self-contained HTML report
def generateHtml(data, outputPath):

	project = data.get("project", "unknown")
	scanTime = data.get("scan_time", "")
	summary = data.get("summary", {})
	services = data.get("services", {})
	exposure = data.get("exposure", [])
	attackPaths = data.get("attack_paths", [])
	sharedSa = data.get("shared_service_accounts", {})

	hasAttackPaths = bool(attackPaths)

	# ── Counts ───────────────────────────────────────────────────────

	totalResources = summary.get("total_resources", 0)
	activeServices = summary.get("active_services", 0)
	exposureCount = summary.get("exposure_points", 0)
	criticalCount = summary.get("critical_exposures", 0)
	highCount = summary.get("high_exposures", 0)
	resourcesMapped = summary.get("resources_mapped", 0)
	exposedPrivEsc = summary.get("exposed_with_priv_esc", 0)

	# Risk rating
	if exposureCount == 0:
		riskLevel = "LOW"
		riskColor = "#2ecc71"
	elif criticalCount > 0:
		riskLevel = "CRITICAL"
		riskColor = "#e74c3c"
	elif exposureCount <= 5:
		riskLevel = "MEDIUM"
		riskColor = "#f39c12"
	elif exposureCount <= 15:
		riskLevel = "HIGH"
		riskColor = "#e74c3c"
	else:
		riskLevel = "CRITICAL"
		riskColor = "#e74c3c"

	# ── Build services table rows ────────────────────────────────────

	serviceRows = ""
	for name, info in sorted(services.items(), key=lambda x: x[1]["count"], reverse=True):
		count = info["count"]
		resources = info.get("resources", [])
		if count == 0:
			serviceRows += f'<tr class="inactive"><td>{h(name)}</td><td>0</td><td class="dim">—</td></tr>\n'
		else:
			resList = ", ".join(h(r) for r in resources[:10])
			if len(resources) > 10:
				resList += f" … and {len(resources) - 10} more"
			serviceRows += f'<tr><td><strong>{h(name)}</strong></td><td>{count}</td><td class="resource-list">{resList}</td></tr>\n'

	# ── Build exposure table rows ────────────────────────────────────

	exposureRows = ""
	for i, ep in enumerate(exposure, 1):
		risk = ep.get("risk", "UNKNOWN")
		riskClass = risk.lower()
		exposureRows += (
			f'<tr class="risk-{riskClass}">'
			f'<td>{i}</td>'
			f'<td><span class="badge badge-{riskClass}">{risk}</span></td>'
			f'<td>{h(ep.get("resource", ""))}</td>'
			f'<td>{h(ep.get("detail", ""))}</td>'
			f'</tr>\n'
		)

	# ── Build attack path cards ──────────────────────────────────────

	attackPathHtml = ""
	if hasAttackPaths:
		pathsWithSa = [p for p in attackPaths if p.get("sa_email")]
		pathsWithSa.sort(
			key=lambda p: (
				bool(p.get("exposure")),
				len(p.get("dangerous_roles", [])),
				len(p.get("broad_roles", [])),
			),
			reverse=True,
		)

		for path in pathsWithSa:
			exposed = bool(path.get("exposure"))
			dangerous = path.get("dangerous_roles", [])
			broad = path.get("broad_roles", [])
			other = path.get("other_roles", [])

			if exposed and dangerous:
				cardClass = "card-critical"
				icon = "&#10007;"
			elif exposed:
				cardClass = "card-high"
				icon = "&#9888;"
			elif dangerous:
				cardClass = "card-medium"
				icon = "!"
			else:
				cardClass = "card-low"
				icon = "&#9675;"

			# Roles HTML
			rolesHtml = ""
			if dangerous:
				rolesHtml += '<div class="role-group role-danger"><strong>&#9888; Privilege Escalation Roles:</strong><ul>'
				for r in dangerous:
					rolesHtml += f'<li><code>{h(r["role"])}</code><br><span class="role-detail">{h(r["detail"])}</span></li>'
				rolesHtml += "</ul></div>"
			if broad:
				rolesHtml += '<div class="role-group role-broad"><strong>Broad Access Roles:</strong><ul>'
				for r in broad:
					rolesHtml += f'<li><code>{h(r["role"])}</code><br><span class="role-detail">{h(r["detail"])}</span></li>'
				rolesHtml += "</ul></div>"
			if other:
				shown = other[:5]
				rolesHtml += '<div class="role-group role-other"><strong>Other Roles:</strong><ul>'
				for r in shown:
					rolesHtml += f"<li><code>{h(r)}</code></li>"
				if len(other) > 5:
					rolesHtml += f"<li>… and {len(other) - 5} more</li>"
				rolesHtml += "</ul></div>"
			if not dangerous and not broad and not other:
				rolesHtml = '<div class="role-group role-other"><em>No project-level IAM roles found</em></div>'

			exposureHtml = ""
			if exposed:
				exposureHtml = f'<div class="exposure-tag">EXPOSED: {h(path["exposure"])}</div>'

			attackPathHtml += (
				f'<div class="attack-card {cardClass}">'
				f'<div class="card-header" onclick="this.parentElement.classList.toggle(\'expanded\')">'
				f'<span class="card-icon">{icon}</span>'
				f'<span class="card-title">{h(path.get("resource_type", ""))}: {h(path.get("resource_name", ""))}</span>'
				f'<span class="card-chevron">&#9656;</span>'
				f'</div>'
				f'<div class="card-body">'
				f'{exposureHtml}'
				f'<div class="sa-label">Runs as: <code>{h(path.get("sa_email", "N/A"))}</code></div>'
				f'{rolesHtml}'
				f'</div>'
				f'</div>'
			)

	# ── Build shared SA section ──────────────────────────────────────

	sharedSa_html = ""
	if sharedSa:
		for email, info in sorted(sharedSa.items(), key=lambda x: x[1].get("resource_count", 0), reverse=True):
			resCount = info.get("resource_count", 0)
			privEsc = info.get("priv_esc_roles", [])
			roles = info.get("roles", [])
			resources = info.get("resources", [])
			hasExposed = any(r.get("exposure") for r in resources)

			if privEsc and hasExposed:
				saClass = "sa-critical"
			elif privEsc or hasExposed:
				saClass = "sa-high"
			elif resCount >= 5:
				saClass = "sa-medium"
			else:
				saClass = "sa-low"

			resHtml = "<ul>"
			for r in resources:
				expTag = f' <span class="exposed-tag">&#8592; EXPOSED ({h(r["exposure"])})</span>' if r.get("exposure") else ""
				resHtml += f'<li>{h(r["type"])}: {h(r["name"])}{expTag}</li>'
			resHtml += "</ul>"

			rolesHtml = "<ul>"
			for role in roles[:10]:
				roleClass = "priv-esc" if role in privEsc else ""
				rolesHtml += f'<li class="{roleClass}"><code>{h(role)}</code></li>'
			if len(roles) > 10:
				rolesHtml += f"<li>… and {len(roles) - 10} more</li>"
			rolesHtml += "</ul>"

			sharedSa_html += (
				f'<div class="sa-card {saClass}">'
				f'<div class="card-header" onclick="this.parentElement.classList.toggle(\'expanded\')">'
				f'<span class="card-title"><code>{h(email)}</code> — {resCount} resources</span>'
				f'<span class="card-chevron">&#9656;</span>'
				f'</div>'
				f'<div class="card-body">'
				f'<strong>Resources:</strong>{resHtml}'
				f'<strong>Roles ({len(roles)}):</strong>{rolesHtml}'
				f'</div>'
				f'</div>'
			)

	# ── Attack paths tab visibility ──────────────────────────────────

	attackPaths_tab = ""
	attackPaths_content = ""
	if hasAttackPaths:
		attackPaths_tab = '<button class="tab-btn" onclick="showTab(\'attack-paths\')">Attack Paths</button>'

		sharedSection = ""
		if sharedSa_html:
			sharedSection = '<h2>Shared Service Accounts</h2><p class="subtitle">SAs used by multiple resources (high blast radius)</p>' + sharedSa_html

		attackPaths_content = (
			'<div id="tab-attack-paths" class="tab-content" style="display:none;">'
			'<h2>Attack Path Analysis</h2>'
			'<p class="subtitle">Resource &#8594; Service Account &#8594; IAM Permissions</p>'
			'<div class="filter-bar">'
			'<button class="filter-btn active" onclick="filterCards(\'all\')">All</button>'
			'<button class="filter-btn" onclick="filterCards(\'card-critical\')">Critical</button>'
			'<button class="filter-btn" onclick="filterCards(\'card-high\')">High</button>'
			'<button class="filter-btn" onclick="filterCards(\'card-medium\')">Medium</button>'
			'<button class="filter-btn" onclick="filterCards(\'card-low\')">Low</button>'
			'</div>'
			f'{attackPathHtml}'
			f'{sharedSection}'
			'</div>'
		)

	# ── KPI cards for attack paths ───────────────────────────────────

	extraKpis = ""
	if hasAttackPaths:
		extraKpis += f'<div class="kpi"><div class="value">{resourcesMapped}</div><div class="label">Resources Mapped</div></div>'
		if exposedPrivEsc:
			extraKpis += f'<div class="kpi" style="border-color: #e74c3c"><div class="value" style="color: #e74c3c">{exposedPrivEsc}</div><div class="label">Exposed + Priv-Esc</div></div>'

	# ── Exposure KPI color ───────────────────────────────────────────

	expKpiColor = "#e74c3c" if exposureCount else "#2ecc71"

	# ── Exposure table ───────────────────────────────────────────────

	if exposureRows:
		exposureTable = (
			'<table><thead><tr><th>#</th><th>Risk</th><th>Resource</th><th>Detail</th></tr></thead>'
			f'<tbody>{exposureRows}</tbody></table>'
		)
	else:
		exposureTable = '<p class="dim">No external exposure points detected.</p>'

	# ── Full HTML ────────────────────────────────────────────────────

	htmlContent = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Attack Surface Report — {h(project)}</title>
<style>
  :root {{
	--bg: #0d1117; --surface: #161b22; --border: #30363d;
	--text: #e6edf3; --dim: #8b949e; --accent: #58a6ff;
	--green: #2ecc71; --yellow: #f39c12; --red: #e74c3c;
	--critical-bg: #2d1b1b; --high-bg: #2d2217; --medium-bg: #2d2a17; --low-bg: #172d1f;
  }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
	font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
	background: var(--bg); color: var(--text); line-height: 1.6; padding: 20px;
  }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  .header {{ text-align: center; padding: 30px 0; border-bottom: 1px solid var(--border); margin-bottom: 20px; }}
  .header h1 {{ font-size: 24px; margin-bottom: 5px; }}
  .header .meta {{ color: var(--dim); font-size: 14px; }}

  /* KPI Cards */
  .kpi-row {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px; text-align: center; }}
  .kpi .value {{ font-size: 28px; font-weight: bold; }}
  .kpi .label {{ font-size: 12px; color: var(--dim); text-transform: uppercase; letter-spacing: 1px; }}
  .kpi.risk {{ border-color: {riskColor}; }}
  .kpi.risk .value {{ color: {riskColor}; }}

  /* Tabs */
  .tab-bar {{ display: flex; gap: 4px; margin-bottom: 20px; border-bottom: 1px solid var(--border); }}
  .tab-btn {{ background: transparent; color: var(--dim); border: none; padding: 10px 20px; cursor: pointer;
	font-size: 14px; border-bottom: 2px solid transparent; transition: all 0.2s; }}
  .tab-btn:hover {{ color: var(--text); }}
  .tab-btn.active {{ color: var(--accent); border-bottom-color: var(--accent); }}

  /* Tables */
  table {{ width: 100%; border-collapse: collapse; background: var(--surface); border-radius: 8px; overflow: hidden; margin-bottom: 20px; }}
  th {{ background: #1c2128; text-align: left; padding: 10px 14px; font-size: 12px;
	text-transform: uppercase; letter-spacing: 1px; color: var(--dim); border-bottom: 1px solid var(--border); }}
  td {{ padding: 10px 14px; border-bottom: 1px solid var(--border); font-size: 14px; }}
  tr:last-child td {{ border-bottom: none; }}
  tr.inactive td {{ color: var(--dim); }}
  .resource-list {{ font-size: 12px; color: var(--dim); max-width: 600px; word-break: break-all; }}

  /* Badges */
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; letter-spacing: 0.5px; }}
  .badge-critical {{ background: var(--red); color: #fff; }}
  .badge-high {{ background: #c0392b; color: #fff; }}
  .badge-medium {{ background: var(--yellow); color: #000; }}
  .badge-low {{ background: var(--accent); color: #000; }}

  /* Attack Path Cards */
  .attack-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 8px; overflow: hidden; }}
  .attack-card.card-critical {{ border-left: 4px solid var(--red); background: var(--critical-bg); }}
  .attack-card.card-high {{ border-left: 4px solid #e67e22; background: var(--high-bg); }}
  .attack-card.card-medium {{ border-left: 4px solid var(--yellow); background: var(--medium-bg); }}
  .attack-card.card-low {{ border-left: 4px solid var(--green); background: var(--low-bg); }}
  .card-header {{ display: flex; align-items: center; padding: 12px 16px; cursor: pointer; gap: 10px; }}
  .card-header:hover {{ background: rgba(255,255,255,0.03); }}
  .card-icon {{ font-size: 18px; width: 24px; text-align: center; }}
  .card-title {{ flex: 1; font-weight: 600; font-size: 14px; }}
  .card-chevron {{ color: var(--dim); transition: transform 0.2s; }}
  .attack-card.expanded .card-chevron {{ transform: rotate(90deg); }}
  .card-body {{ display: none; padding: 0 16px 16px 50px; font-size: 13px; border-top: 1px solid var(--border); }}
  .attack-card.expanded .card-body {{ display: block; padding-top: 12px; }}

  /* Exposure tags */
  .exposure-tag {{ background: rgba(231, 76, 60, 0.15); color: var(--red); padding: 6px 12px;
	border-radius: 4px; margin-bottom: 10px; font-weight: 600; font-size: 12px; }}
  .sa-label {{ margin-bottom: 10px; }}
  .sa-label code {{ background: rgba(88,166,255,0.1); padding: 2px 6px; border-radius: 3px; color: var(--accent); }}

  /* Role groups */
  .role-group {{ margin-bottom: 10px; }}
  .role-group ul {{ list-style: none; padding-left: 16px; }}
  .role-group li {{ margin: 4px 0; }}
  .role-group li::before {{ content: "\\251C\\2500 "; color: var(--dim); }}
  .role-group code {{ background: rgba(255,255,255,0.05); padding: 1px 5px; border-radius: 3px; font-size: 12px; }}
  .role-detail {{ color: var(--dim); font-size: 11px; margin-left: 20px; }}
  .role-danger {{ color: var(--red); }}
  .role-broad {{ color: var(--yellow); }}
  .role-other {{ color: var(--dim); }}

  /* Shared SA cards */
  .sa-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 8px; overflow: hidden; }}
  .sa-card.sa-critical {{ border-left: 4px solid var(--red); }}
  .sa-card.sa-high {{ border-left: 4px solid #e67e22; }}
  .sa-card.sa-medium {{ border-left: 4px solid var(--yellow); }}
  .sa-card.sa-low {{ border-left: 4px solid var(--green); }}
  .sa-card .card-body ul {{ list-style: none; padding-left: 16px; }}
  .sa-card .card-body li {{ margin: 3px 0; font-size: 13px; }}
  .sa-card .card-body li::before {{ content: "\\251C\\2500 "; color: var(--dim); }}
  .sa-card .card-body li.priv-esc code {{ color: var(--red); }}
  .exposed-tag {{ color: var(--red); font-weight: 600; font-size: 11px; }}

  /* Filter bar */
  .filter-bar {{ display: flex; gap: 6px; margin-bottom: 16px; }}
  .filter-btn {{ background: var(--surface); border: 1px solid var(--border); color: var(--dim);
	padding: 4px 14px; border-radius: 4px; cursor: pointer; font-size: 12px; }}
  .filter-btn:hover {{ border-color: var(--accent); color: var(--text); }}
  .filter-btn.active {{ background: var(--accent); color: #000; border-color: var(--accent); }}

  .subtitle {{ color: var(--dim); margin-bottom: 16px; font-size: 14px; }}
  h2 {{ margin-bottom: 8px; font-size: 18px; }}
  .dim {{ color: var(--dim); }}
  .footer {{ text-align: center; color: var(--dim); font-size: 12px; margin-top: 40px; padding-top: 20px; border-top: 1px solid var(--border); }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
	<h1>GCP Attack Surface Report</h1>
	<div class="meta">Project: <strong>{h(project)}</strong> &nbsp;|&nbsp; Scanned: {h(scanTime)}</div>
  </div>

  <div class="kpi-row">
	<div class="kpi risk">
	  <div class="value">{riskLevel}</div>
	  <div class="label">Risk Level</div>
	</div>
	<div class="kpi">
	  <div class="value">{totalResources}</div>
	  <div class="label">Total Resources</div>
	</div>
	<div class="kpi">
	  <div class="value">{activeServices}</div>
	  <div class="label">Active Services</div>
	</div>
	<div class="kpi" style="border-color: {expKpiColor}">
	  <div class="value" style="color: {expKpiColor}">{exposureCount}</div>
	  <div class="label">Exposure Points</div>
	</div>
	{extraKpis}
  </div>

  <div class="tab-bar">
	<button class="tab-btn active" onclick="showTab('services')">Services</button>
	<button class="tab-btn" onclick="showTab('exposure')">Exposure ({exposureCount})</button>
	{attackPaths_tab}
  </div>

  <div id="tab-services" class="tab-content">
	<h2>Resource Inventory</h2>
	<table>
	  <thead><tr><th>Service</th><th>Count</th><th>Resources</th></tr></thead>
	  <tbody>{serviceRows}</tbody>
	</table>
  </div>

  <div id="tab-exposure" class="tab-content" style="display:none;">
	<h2>External Exposure Points</h2>
	{exposureTable}
  </div>

  {attackPaths_content}

  <div class="footer">
	GCP Attack Surface Mapper &nbsp;|&nbsp; Generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
  </div>
</div>

<script>
function showTab(name) {{
  document.querySelectorAll('.tab-content').forEach(t => t.style.display = 'none');
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).style.display = 'block';
  event.target.classList.add('active');
}}

function filterCards(cls) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  document.querySelectorAll('.attack-card').forEach(card => {{
	if (cls === 'all' || card.classList.contains(cls)) {{
	  card.style.display = 'block';
	}} else {{
	  card.style.display = 'none';
	}}
  }});
}}
</script>
</body>
</html>"""

	with open(outputPath, "w", encoding="utf-8") as f:
		f.write(htmlContent)


# ─── SVG Graph ───────────────────────────────────────────────────────────

# Generate SVG attack-path graph
def generateSvg(data, outputPath):

	project = data.get("project", "unknown")
	attackPaths = data.get("attack_paths", [])
	sharedSa = data.get("shared_service_accounts", {})
	exposureList = data.get("exposure", [])
	summary = data.get("summary", {})

	# ── Collect unique nodes ─────────────────────────────────────────

	resources = {}   # resLabel -> {exposed, exposureText}
	saNodes = {}    # email -> {shared}
	roleNodes = {}  # role -> type (dangerous/broad/other)

	edgesResSa = set()   # (resLabel, email)
	edgesSaRole = set()  # (email, role, type)

	for path in attackPaths:
		email = path.get("sa_email", "")
		if not email:
			continue
		resLabel = f'{path["resource_type"]}: {path["resource_name"]}'
		isExposed = bool(path.get("exposure"))
		if resLabel not in resources:
			resources[resLabel] = {"exposed": isExposed, "exposureText": path.get("exposure", "")}
		elif isExposed:
			resources[resLabel]["exposed"] = True
			resources[resLabel]["exposureText"] = path.get("exposure", "")

		if email not in saNodes:
			saNodes[email] = {"shared": email in sharedSa}

		edgesResSa.add((resLabel, email))

		for r in path.get("dangerous_roles", []):
			roleNodes[r["role"]] = "dangerous"
			edgesSaRole.add((email, r["role"], "dangerous"))
		for r in path.get("broad_roles", []):
			if r["role"] not in roleNodes:
				roleNodes[r["role"]] = "broad"
			edgesSaRole.add((email, r["role"], "broad"))
		for r in path.get("other_roles", []):
			if r not in roleNodes:
				roleNodes[r] = "other"
			edgesSaRole.add((email, r, "other"))

	# ── Layout constants ─────────────────────────────────────────────

	colX = [120, 500, 900]          # x centers for 3 columns
	nodeW = 280                      # node width
	nodeH = 36                       # node height
	vGap = 14                        # vertical gap between nodes
	headerH = 70                     # top area for title
	colLabelH = 40                  # column header area
	topPad = headerH + colLabelH

	resKeys = sorted(resources.keys())
	saKeys = sorted(saNodes.keys())
	roleKeys = sorted(roleNodes.keys())

	def colHeight(count):
		return count * nodeH + max(0, count - 1) * vGap

	maxNodes = max(len(resKeys), len(saKeys), len(roleKeys), 1)
	contentH = colHeight(maxNodes)
	legendH = 160
	canvasW = colX[2] + nodeW // 2 + 120
	canvasH = topPad + contentH + 60 + legendH + 40

	# Center nodes vertically within content area
	def nodeY(index, total):
		totalH = colHeight(total)
		startY = topPad + (contentH - totalH) / 2
		return startY + index * (nodeH + vGap)

	# Build position maps
	resPos = {}   # label -> (cx, cy)
	saPos = {}    # email -> (cx, cy)
	rolePos = {}  # role -> (cx, cy)

	for i, key in enumerate(resKeys):
		y = nodeY(i, len(resKeys))
		resPos[key] = (colX[0], y + nodeH / 2)

	for i, key in enumerate(saKeys):
		y = nodeY(i, len(saKeys))
		saPos[key] = (colX[1], y + nodeH / 2)

	for i, key in enumerate(roleKeys):
		y = nodeY(i, len(roleKeys))
		rolePos[key] = (colX[2], y + nodeH / 2)

	# ── SVG builder ──────────────────────────────────────────────────

	svgParts = []
	a = svgParts.append

	a(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {canvasW} {canvasH}"')
	a(f'  width="{canvasW}" height="{canvasH}" font-family="Helvetica, Arial, sans-serif">')
	a('')
	a('  <defs>')
	a('    <marker id="arrow-red" markerWidth="8" markerHeight="6" refX="8" refY="3" orient="auto">')
	a('      <path d="M0,0 L8,3 L0,6" fill="#e74c3c" />')
	a('    </marker>')
	a('    <marker id="arrow-blue" markerWidth="8" markerHeight="6" refX="8" refY="3" orient="auto">')
	a('      <path d="M0,0 L8,3 L0,6" fill="#58a6ff" />')
	a('    </marker>')
	a('    <marker id="arrow-yellow" markerWidth="8" markerHeight="6" refX="8" refY="3" orient="auto">')
	a('      <path d="M0,0 L8,3 L0,6" fill="#f39c12" />')
	a('    </marker>')
	a('    <marker id="arrow-dim" markerWidth="8" markerHeight="6" refX="8" refY="3" orient="auto">')
	a('      <path d="M0,0 L8,3 L0,6" fill="#30363d" />')
	a('    </marker>')
	a('  </defs>')
	a('')

	# Background
	a(f'  <rect width="{canvasW}" height="{canvasH}" fill="#0d1117" rx="8" />')
	a('')

	# Title
	a(f'  <text x="{canvasW/2}" y="35" text-anchor="middle" fill="#e6edf3" font-size="18" font-weight="bold">')
	a(f'    Attack Surface Graph: {s(project)}')
	a(f'  </text>')
	scanTime = data.get("scan_time", "")
	if scanTime:
		a(f'  <text x="{canvasW/2}" y="55" text-anchor="middle" fill="#8b949e" font-size="11">')
		a(f'    Scanned: {s(scanTime)}')
		a(f'  </text>')

	# Column headers
	colLabels = ["Resources", "Service Accounts", "IAM Roles"]
	colColors = ["#58a6ff", "#f39c12", "#e6edf3"]
	for i, (label, color) in enumerate(zip(colLabels, colColors)):
		a(f'  <text x="{colX[i]}" y="{headerH + 20}" text-anchor="middle" fill="{color}" font-size="13" font-weight="bold">')
		a(f'    {label}')
		a(f'  </text>')

	# ── Draw edges (behind nodes) ─────────────────────────────────────

	a('')
	a('  <!-- Edges -->')

	# Draw curved edge with arrowhead
	def drawEdge(x1, y1, x2, y2, color, marker, width=1.5, dashed=False):
		midX = (x1 + x2) / 2
		dash = ' stroke-dasharray="6,4"' if dashed else ''
		a(f'  <path d="M{x1},{y1} C{midX},{y1} {midX},{y2} {x2},{y2}"'
		  f' fill="none" stroke="{color}" stroke-width="{width}"{dash}'
		  f' marker-end="url(#{marker})" />')

	# Resource -> SA edges
	for resLabel, email in sorted(edgesResSa):
		if resLabel in resPos and email in saPos:
			rx, ry = resPos[resLabel]
			sx, sy = saPos[email]
			exposed = resources.get(resLabel, {}).get("exposed", False)
			color = "#e74c3c" if exposed else "#58a6ff"
			marker = "arrow-red" if exposed else "arrow-blue"
			drawEdge(rx + nodeW // 2, ry, sx - nodeW // 2, sy, color, marker, width=1.8 if exposed else 1.4)

	# SA -> Role edges
	for email, role, rtype in sorted(edgesSaRole):
		if email in saPos and role in rolePos:
			sx, sy = saPos[email]
			rox, roy = rolePos[role]
			if rtype == "dangerous":
				color, marker, w = "#e74c3c", "arrow-red", 2.0
			elif rtype == "broad":
				color, marker, w = "#f39c12", "arrow-yellow", 1.5
			else:
				color, marker, w = "#30363d", "arrow-dim", 1.0
			drawEdge(sx + nodeW // 2, sy, rox - nodeW // 2, roy, color, marker, width=w)

	# ── Draw resource nodes ──────────────────────────────────────────

	a('')
	a('  <!-- Resource nodes -->')
	for key in resKeys:
		cx, cy = resPos[key]
		x = cx - nodeW // 2
		y = cy - nodeH // 2
		info = resources[key]
		truncated = key if len(key) <= 36 else key[:33] + "..."
		if info["exposed"]:
			a(f'  <rect x="{x}" y="{y}" width="{nodeW}" height="{nodeH}" rx="6" '
			  f'fill="#2d1b1b" stroke="#e74c3c" stroke-width="2" />')
			a(f'  <text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#e74c3c" font-size="11" font-weight="bold">{s(truncated)}</text>')
			exp_text = info.get("exposureText", "")[:40]
			if exp_text:
				a(f'  <text x="{cx}" y="{y + nodeH + 11}" text-anchor="middle" fill="#e74c3c" font-size="8" opacity="0.8">&#9888; {s(exp_text)}</text>')
		else:
			a(f'  <rect x="{x}" y="{y}" width="{nodeW}" height="{nodeH}" rx="6" '
			  f'fill="#161b22" stroke="#30363d" stroke-width="1" />')
			a(f'  <text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#e6edf3" font-size="11">{s(truncated)}</text>')

	# ── Draw SA nodes ────────────────────────────────────────────────

	a('')
	a('  <!-- Service Account nodes -->')
	for key in saKeys:
		cx, cy = saPos[key]
		x = cx - nodeW // 2
		y = cy - nodeH // 2
		info = saNodes[key]
		short = key if len(key) <= 36 else key[:33] + "..."
		if info["shared"]:
			a(f'  <rect x="{x}" y="{y}" width="{nodeW}" height="{nodeH}" rx="18" '
			  f'fill="#2d2a17" stroke="#f39c12" stroke-width="2" />')
			a(f'  <text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#f39c12" font-size="10" font-weight="bold">{s(short)}</text>')
		else:
			a(f'  <rect x="{x}" y="{y}" width="{nodeW}" height="{nodeH}" rx="18" '
			  f'fill="#172d2d" stroke="#30363d" stroke-width="1" />')
			a(f'  <text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#58a6ff" font-size="10">{s(short)}</text>')

	# ── Draw Role nodes ──────────────────────────────────────────────

	a('')
	a('  <!-- Role nodes -->')
	for key in roleKeys:
		cx, cy = rolePos[key]
		shortRole = key.split("/")[-1] if "/" in key else key
		if len(shortRole) > 30:
			shortRole = shortRole[:27] + "..."
		rtype = roleNodes[key]
		half = nodeH // 2 + 2
		w2 = nodeW // 2
		if rtype == "dangerous":
			a(f'  <rect x="{cx - w2}" y="{cy - half}" width="{nodeW}" height="{half * 2}" rx="4" '
			  f'fill="#e74c3c" stroke="#e74c3c" stroke-width="1" />')
			a(f'  <text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#ffffff" font-size="10" font-weight="bold">{s(shortRole)}</text>')
		elif rtype == "broad":
			a(f'  <rect x="{cx - w2}" y="{cy - half}" width="{nodeW}" height="{half * 2}" rx="4" '
			  f'fill="#f39c12" stroke="#f39c12" stroke-width="1" />')
			a(f'  <text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#000000" font-size="10" font-weight="bold">{s(shortRole)}</text>')
		else:
			a(f'  <rect x="{cx - w2}" y="{cy - half}" width="{nodeW}" height="{half * 2}" rx="4" '
			  f'fill="#1c2128" stroke="#30363d" stroke-width="1" />')
			a(f'  <text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#8b949e" font-size="10">{s(shortRole)}</text>')

	# ── Legend ────────────────────────────────────────────────────────

	legendY = topPad + contentH + 40
	a('')
	a('  <!-- Legend -->')
	a(f'  <rect x="40" y="{legendY}" width="{canvasW - 80}" height="{legendH}" rx="8" '
	  f'fill="#161b22" stroke="#30363d" stroke-width="1" />')
	a(f'  <text x="60" y="{legendY + 24}" fill="#e6edf3" font-size="13" font-weight="bold">Legend</text>')

	legendItems = [
		("#2d1b1b", "#e74c3c", "#e74c3c", "Exposed Resource"),
		("#161b22", "#30363d", "#e6edf3", "Internal Resource"),
		("#172d2d", "#30363d", "#58a6ff", "Service Account"),
		("#2d2a17", "#f39c12", "#f39c12", "Shared SA"),
		("#e74c3c", "#e74c3c", "#ffffff", "Priv-Esc Role"),
		("#f39c12", "#f39c12", "#000000", "Broad Access Role"),
		("#1c2128", "#30363d", "#8b949e", "Other Role"),
	]
	itemsPerRow = 4
	for idx, (bg, border, fg, label) in enumerate(legendItems):
		row = idx // itemsPerRow
		col = idx % itemsPerRow
		lx = 60 + col * 240
		ly = legendY + 44 + row * 30
		a(f'  <rect x="{lx}" y="{ly}" width="16" height="16" rx="3" fill="{bg}" stroke="{border}" stroke-width="1" />')
		a(f'  <text x="{lx + 24}" y="{ly + 12}" fill="{fg}" font-size="11">{label}</text>')

	# Edge legend
	ely = legendY + 44 + 2 * 30 + 10
	edgeLegend = [
		("#e74c3c", "arrow-red", 2.0, "Exposed / Priv-esc path"),
		("#58a6ff", "arrow-blue", 1.5, "Normal binding"),
		("#f39c12", "arrow-yellow", 1.5, "Broad access"),
		("#30363d", "arrow-dim", 1.0, "Other role"),
	]
	for idx, (color, marker, w, label) in enumerate(edgeLegend):
		elx = 60 + idx * 240
		a(f'  <line x1="{elx}" y1="{ely + 8}" x2="{elx + 30}" y2="{ely + 8}" '
		  f'stroke="{color}" stroke-width="{w}" marker-end="url(#{marker})" />')
		a(f'  <text x="{elx + 38}" y="{ely + 12}" fill="#8b949e" font-size="11">{label}</text>')

	a('')
	a('</svg>')

	with open(outputPath, "w", encoding="utf-8") as f:
		f.write("\n".join(svgParts) + "\n")


# ─── Helpers ─────────────────────────────────────────────────────────────

# HTML-escape a string
def h(text):
	return html.escape(str(text))


# Escape text for SVG/XML embedding
def s(text):
	return html.escape(str(text))


# ─── Main ────────────────────────────────────────────────────────────────

def main():
	parser = argparse.ArgumentParser(
		description="Render GCP attack surface data as HTML report and/or SVG graph",
		formatter_class=argparse.RawDescriptionHelpFormatter,
		epilog="""
Examples:
  # From saved JSON file:
  python3 render_attack_surface.py --input scan.json --html report.html
  python3 render_attack_surface.py --input scan.json --svg graph.svg
  python3 render_attack_surface.py --input scan.json --html report.html --svg graph.svg

  # Piped from attack surface mapper:
  python3 gcp_attack_surface.py --project my-proj --attack-paths --output json \\
	| python3 render_attack_surface.py --html report.html

  # SVG opens directly in any browser or image viewer - no extra tools needed
		""",
	)
	parser.add_argument("--input", help="Path to JSON file from gcp_attack_surface.py (reads stdin if omitted)")
	parser.add_argument("--html", metavar="FILE", help="Output path for HTML report")
	parser.add_argument("--svg", metavar="FILE", help="Output path for SVG graph")
	args = parser.parse_args()

	# Auto-generate both if neither specified
	auto = not args.html and not args.svg

	# Load JSON data
	if args.input:
		try:
			with open(args.input, "r", encoding="utf-8") as f:
				data = json.load(f)
		except FileNotFoundError:
			print(f"Error: File not found: {args.input}", file=sys.stderr)
			sys.exit(1)
		except json.JSONDecodeError as e:
			print(f"Error: Invalid JSON in {args.input}: {e}", file=sys.stderr)
			sys.exit(1)
	else:
		if sys.stdin.isatty():
			print("Error: No input file specified and no data piped to stdin.", file=sys.stderr)
			print("Usage: python3 render_attack_surface.py --input scan.json --html report.html", file=sys.stderr)
			sys.exit(1)
		try:
			data = json.load(sys.stdin)
		except json.JSONDecodeError as e:
			print(f"Error: Invalid JSON from stdin: {e}", file=sys.stderr)
			sys.exit(1)

	# Validate basic structure
	if "project" not in data or "services" not in data:
		print("Error: JSON data does not look like gcp_attack_surface.py output.", file=sys.stderr)
		print("Expected keys: project, services, exposure", file=sys.stderr)
		sys.exit(1)

	project = data.get("project", "unknown")

	# Auto-generate filenames if neither specified
	if auto:
		timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
		args.html = f"attack_surface_{project}_{timestamp}.html"
		args.svg = f"attack_surface_{project}_{timestamp}.svg"

	# Generate outputs
	if args.html:
		generateHtml(data, args.html)
		print(f"HTML report saved: {args.html}")

	if args.svg:
		generateSvg(data, args.svg)
		print(f"SVG graph saved:   {args.svg}")
		print(f"  Open in browser or any image viewer - no extra tools needed")


if __name__ == "__main__":
	main()
