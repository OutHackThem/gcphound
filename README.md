# GCPHound

GCP Security Audit & Attack Surface Mapping Tool.

GCPHound is a comprehensive security assessment toolkit for Google Cloud Platform. It discovers all resources in a GCP project, maps external-facing attack surfaces, identifies privilege escalation paths, and runs 200+ security checks across 16 service-specific scanners. Each scanner can be run individually or orchestrated together via the central audit tool.

> **Note:** All scanners use the `gcloud` CLI under the hood. Configure `gcloud` with a **read-only / Viewer role** service account that has access to your target project. The tool is designed to scan one project at a time using the `--project PROJECT_ID` parameter.

## Features

- **Attack Surface Mapping** — Discovers all resources via Cloud Asset Inventory and identifies external exposure points (public IPs, open firewall rules, unauthenticated endpoints)
- **Attack Path Analysis** — Maps resources → service accounts → IAM permissions to find privilege escalation chains
- **200+ Security Checks** — Covers IAM, Compute, GKE, Cloud Run, Cloud Functions, Cloud SQL, BigQuery, Storage, Networking, KMS, Secrets, Pub/Sub, Artifact Registry, Dataflow/Dataproc, Logging, and SCC
- **CIS Benchmark Alignment** — Tests reference GCP CIS Benchmark sections where applicable
- **Multiple Output Formats** — Text, JSON, CSV, and self-contained HTML reports
- **Visual Diagrams** — Mermaid and SVG attack surface diagrams with blast radius visualization
- **Modular Design** — Run any scanner independently or all at once through the orchestrator

## Prerequisites

### Required

- **Python 3.x**
- **Google Cloud SDK** (`gcloud` CLI) — [Install Guide](https://cloud.google.com/sdk/docs/install)

### Authentication

The scripts rely entirely on `gcloud` CLI for GCP API calls. Configure authentication using one of:

**Option 1: User Account (for local testing)**
```bash
gcloud auth login
gcloud auth application-default login
```

**Option 2: Service Account (recommended for automation)**
```bash
gcloud auth activate-service-account --key-file=/path/to/sa-key.json
```

Use a service account with **Viewer** (`roles/viewer`) permissions at the project or organization level. This provides read-only access to all resources needed for security scanning.

### Required Permissions

The authenticated identity needs read access to the services being scanned:

| Role | Scope | Purpose |
|------|-------|---------|
| `roles/viewer` | Project/Org | Read access to all resources |
| `roles/iam.securityReviewer` | Project/Org | IAM policy inspection |
| `roles/cloudasset.viewer` | Project/Org | Attack surface mapping |
| `roles/securitycenter.findingsViewer` | Org only | SCC scanner (optional) |

### Enable Required APIs

```bash
gcloud services enable cloudasset.googleapis.com --project=<PROJECT_ID>
```

## Attack Surface Mapping

`gcp_attack_surface.py` maps all resources in a GCP project using Cloud Asset Inventory, checks for external exposure, and optionally traces attack paths through service accounts and IAM permissions.

### Usage

```bash
# Basic resource discovery and exposure check
python3 gcp_attack_surface.py --project my-project-prod

# Include attack path analysis (resource → SA → IAM permissions)
python3 gcp_attack_surface.py --project my-project-prod --attack-paths

# Output as JSON (for piping to other tools)
python3 gcp_attack_surface.py --project my-project-prod --attack-paths --output json

# Save JSON and render as HTML report
python3 gcp_attack_surface.py --project my-project-prod --attack-paths --output json > scan.json
python3 render_attack_surface.py --input scan.json --html report.html

# Generate Mermaid diagram from scan results
python3 scan_to_mermaid.py --input scan.json --output attack_surface.mmd

# Generate Mermaid as self-contained HTML
python3 scan_to_mermaid.py --input scan.json --html
```

### Sample Output (text)

```text
  ╔══════════════════════════════════════════════════════════════════════╗
  ║          GCP ATTACK SURFACE MAPPER — my-project-prod               ║
  ╚══════════════════════════════════════════════════════════════════════╝

	[1/3] Fetching resource inventory via Cloud Asset API...

  ┌─────────────────────────────────────────────────────────────────────┐
  │  RESOURCE INVENTORY                                                │
  ├───────────────────────────┬───────┬──────────────────────────────────┤
  │ Category                  │ Count │ Resources                        │
  ├───────────────────────────┼───────┼──────────────────────────────────┤
  │ VM Instances              │     3 │ web-server-01, api-server-01,    │
  │                           │       │ worker-node-01                   │
  │ GKE Clusters              │     1 │ prod-cluster                     │
  │ Cloud SQL Databases       │     2 │ main-db, analytics-db            │
  │ Cloud Storage Buckets     │     5 │ app-assets, logs-archive,        │
  │                           │       │ data-exports, backups, configs   │
  │ Cloud Run Services        │     2 │ auth-service, webhook-handler    │
  │ Cloud Functions           │     3 │ process-upload, send-email,      │
  │                           │       │ daily-cleanup                    │
  │ Service Accounts          │     8 │ compute-sa, gke-sa, deploy-sa... │
  └───────────────────────────┴───────┴──────────────────────────────────┘

	[2/3] Checking external exposure points...

  ┌─────────────────────────────────────────────────────────────────────┐
  │  EXPOSURE POINTS (8 found)                                         │
  ├──────┬──────────┬──────────────────────────┬────────────────────────┤
  │  #   │ Risk     │ Resource                 │ Detail                 │
  ├──────┼──────────┼──────────────────────────┼────────────────────────┤
  │  1   │ CRITICAL │ Firewall: allow-all-web  │ 0.0.0.0/0 → tcp:80,443│
  │  2   │ HIGH     │ VM: web-server-01        │ External IP 34.1.2.3  │
  │  3   │ HIGH     │ Cloud SQL: main-db       │ Public IP 35.4.5.6    │
  │  4   │ MEDIUM   │ Cloud Run: auth-service  │ Unauthenticated       │
  │  5   │ MEDIUM   │ GKE: prod-cluster        │ Public endpoint       │
  └──────┴──────────┴──────────────────────────┴────────────────────────┘

	[3/3] Mapping attack paths (resource → SA → IAM)...

  ATTACK PATH: web-server-01
    → SA: compute-sa@my-project-prod.iam.gserviceaccount.com
      ⚠ roles/editor (Project editor — near-full access)
      ⚠ roles/storage.admin (Read/write/delete ALL buckets)
```

### Sample Output (JSON)

```json
{
  "project": "my-project-prod",
  "scan_time": "2025-01-15T14:30:00",
  "summary": {
    "total_resources": 47,
    "active_services": 12,
    "exposure_points": 8,
    "high_exposures": 3,
    "critical_exposures": 1,
    "exposed_with_priv_esc": 2
  },
  "exposure": [
    {
      "resource": "Firewall: allow-all-web",
      "detail": "Allows 0.0.0.0/0 → tcp:80,443",
      "risk": "CRITICAL"
    },
    {
      "resource": "VM: web-server-01 (us-central1-a)",
      "detail": "External IP 34.1.2.3",
      "risk": "HIGH"
    }
  ],
  "attack_paths": [
    {
      "resource_type": "VM Instance",
      "resource_name": "web-server-01",
      "sa_email": "compute-sa@my-project-prod.iam.gserviceaccount.com",
      "exposure": "External IP 34.1.2.3",
      "dangerous_roles": [
        {"role": "roles/editor", "reason": "Project editor — near-full access"}
      ],
      "broad_roles": [
        {"role": "roles/storage.admin", "reason": "Read/write/delete ALL buckets"}
      ]
    }
  ]
}
```

### Visualization

- **`scan_to_mermaid.py`** — Converts scan JSON into a Mermaid diagram showing entry points, service account pivot chains, and blast radius to data assets. Supports `--html` for a self-contained viewer.
- **`render_attack_surface.py`** — Generates a self-contained HTML report and/or SVG graph from scan JSON. Can read from a file (`--input`) or piped stdin.

## GCP Audit Scanner

`gcp_audit.py` is the central orchestrator that runs all 16 security scanners against a GCP project and produces consolidated reports.

### Usage

```bash
# Full audit of a project
python3 gcp_audit.py --project my-project-prod

# Include SCC scanner (requires org ID)
python3 gcp_audit.py --project my-project-prod --org 123456789012

# Run only specific scanners
python3 gcp_audit.py --project my-project-prod --include iam,compute,gke

# Exclude specific scanners
python3 gcp_audit.py --project my-project-prod --exclude scc,pubsub

# Custom output directory
python3 gcp_audit.py --project my-project-prod --output-dir ./my-audit

# List all available scanners
python3 gcp_audit.py --list-scanners

# Skip optional outputs
python3 gcp_audit.py --project my-project-prod --skip-html --skip-json
```

### Sample Output

```text
  ╔══════════════════════════════════════════════════════════════════════╗
  ║                                                                    ║
  ║              GCP SECURITY AUDIT TOOL v1.0.0                        ║
  ║                                                                    ║
  ║   Comprehensive security assessment across all GCP services        ║
  ║   200 security checks • 16 scanners • CIS Benchmark aligned       ║
  ║                                                                    ║
  ╚══════════════════════════════════════════════════════════════════════╝

  Project: my-project-prod
  Started: 2025-01-15 14:30:00

  [1/16] IAM Security ..................................... 5 findings
  [2/16] Compute Engine Security .......................... 3 findings
  [3/16] Cloud Storage Security ........................... 7 findings
  [4/16] Cloud SQL Security ............................... 4 findings
  [5/16] Network Security ................................. 6 findings
  [6/16] GKE Security ..................................... 8 findings
  [7/16] KMS Security ..................................... 2 findings
  [8/16] Cloud Functions Security ......................... 3 findings
  [9/16] Cloud Run Security ............................... 1 finding
  [10/16] BigQuery Security ............................... 2 findings
  [11/16] Logging & Monitoring Security ................... 4 findings
  [12/16] Pub/Sub Security ................................ 1 finding
  [13/16] Artifact Registry Security ...................... 2 findings
  [14/16] Dataflow & Dataproc Security .................... 0 findings
  [15/16] Secret Manager Security ......................... 3 findings
  [16/16] Security Command Center ......................... SKIPPED (no org)

  ══════════════════════════════════════════════════════════════════════
  SUMMARY
  ══════════════════════════════════════════════════════════════════════

  Total Findings: 51
    CRITICAL:  8
    HIGH:     22
    MEDIUM:   17
    LOW:       4

  Output Directory: ./audit_results/2025-01-15_143000/
    - iam.csv, compute.csv, ... (individual scanner CSVs)
    - allFindings.csv (merged superset)
    - audit_report.json
    - audit_report.html
```

**Completion Summary:**

![GCP Audit Completion](docs/images/gcp_audit_complete.jpg)

### Output Structure

The orchestrator creates a timestamped directory containing:
- **Individual CSVs** — One per scanner (e.g., `iam.csv`, `network.csv`)
- **`allFindings.csv`** — Merged superset of all findings
- **`audit_report.json`** — Full structured JSON report
- **`audit_report.html`** — Self-contained HTML report with severity charts

## Individual Security Scanners

Each scanner can be run independently with its own CLI. All scanners share common flags:

```bash
# Common flags for all scanners
--project PROJECT_ID    # Specific GCP project to scan (omit to scan all accessible projects)
--test TEST_NAME        # Run a specific test only
--list-tests            # List all available tests in the scanner
--output text|json      # Output format (default: text)
--csv FILENAME          # Save results to a CSV file
```

### Scanners

| Scanner | Script | Tests | Description |
|---------|--------|-------|-------------|
| IAM Security | `iam_security.py` | 13 | Service accounts, IAM bindings, delegation, separation of duties |
| Network Security | `network_security.py` | 12 | Firewall rules, VPCs, load balancers, TLS, Cloud Armor |
| Compute Engine | `compute_engine_security.py` | 10 | VM instances, disks, snapshots, serial ports, OS login |
| GKE Security | `gke_security.py` | 21 | Clusters, node pools, RBAC, network policies, workload identity |
| Cloud Run | `cloud_run_security.py` | 15 | Services, revisions, ingress, VPC connectors, auth |
| Cloud Storage | `cloud_storage_security.py` | 14 | Buckets, ACLs, encryption, versioning, retention, logging |
| Cloud SQL | `cloud_sql_security.py` | 17 | Database instances, SSL, backups, public IPs, flags |
| BigQuery | `bigquery_security.py` | 11 | Datasets, tables, encryption, access controls, audit |
| Cloud Functions | `cloud_functions_security.py` | 17 | Functions, triggers, networking, secrets, service accounts |
| Pub/Sub | `pubsub_security.py` | 10 | Topics, subscriptions, encryption, IAM, dead letters |
| KMS | `kms_security.py` | 9 | Key rings, crypto keys, rotation, IAM, HSM |
| Secret Manager | `secret_manager_security.py` | 10 | Secrets, versions, rotation, replication, CMEK |
| Artifact Registry | `artifact_registry_security.py` | 14 | Repositories, images, vulnerability scanning, IAM |
| Dataflow & Dataproc | `dataflow_dataproc_security.py` | 18 | Jobs, clusters, encryption, networking, service accounts |
| Logging & Monitoring | `logging_monitoring_security.py` | 10 | Log sinks, metrics, alerts, audit logs, retention |
| Security Command Center | `scc_security.py` | 10 | Critical findings, vulnerabilities, threats, attack paths |

### Examples

```bash
# Run IAM scanner on a specific project
python3 iam_security.py --project my-project-prod

# Run a specific test
python3 network_security.py --project my-project-prod --test firewall_ssh_open

# List available tests in a scanner
python3 cloud_storage_security.py --list-tests

# Get JSON output
python3 iam_security.py --project my-project-prod --output json

# Save results to CSV
python3 network_security.py --project my-project-prod --csv network_findings.csv

# Scan all accessible projects (omit --project)
python3 compute_engine_security.py
```

### Sample Scanner Output

```text
======================================================================
GCP NETWORK SECURITY SCANNER
Scan Started: 2025-01-15 14:30:00
======================================================================

TESTS TO BE EXECUTED:
----------------------------------------------------------------------
  [NET-001] Firewall Allow All Traffic
           Severity: CRITICAL | CIS: 3.6
           Check for firewall rules allowing all traffic from 0.0.0.0/0

  [NET-002] SSH Open to Internet
           Severity: HIGH | CIS: 3.7
           Check for firewall rules allowing SSH (22) from 0.0.0.0/0
  ...
----------------------------------------------------------------------

======================================================================
PROJECT: my-project-prod
======================================================================
  Found 24 firewall rule(s)

    [NET-001] Running: Firewall Allow All Traffic...
      PASS: No issues found

    [NET-002] Running: SSH Open to Internet...
      FAIL: 2 finding(s)
        - allow-ssh-all: SSH (port 22) exposed to internet on default - targets: all
        - dev-ssh-rule: SSH (port 22) exposed to internet on dev-vpc - targets: ['dev-servers']

    [NET-004] Running: Database Ports Open to Internet...
      FAIL: 1 finding(s)
        - allow-db-ports: Database ports exposed to internet: MySQL:3306, PostgreSQL:5432

======================================================================
SCAN SUMMARY
======================================================================

Total Findings: 5
Projects Scanned: 1

  [NET-002] SSH Open to Internet: 2 finding(s) [HIGH]
  [NET-004] Database Ports Open to Internet: 1 finding(s) [CRITICAL]
  [NET-009] Backend Without Cloud Armor: 2 finding(s) [MEDIUM]
```

## Helper Scripts

| Script | Description | Usage |
|--------|-------------|-------|
| `summarize_findings.py` | Aggregates CSV findings and prints a summary by severity, category, and top issues | `python3 summarize_findings.py --dir ./audit_results/2025-01-15_143000` |
| `scan_to_mermaid.py` | Converts attack surface JSON to a Mermaid diagram showing entry points, SA pivots, and blast radius | `python3 scan_to_mermaid.py --input scan.json --output diagram.mmd` |
| `render_attack_surface.py` | Renders attack surface JSON as a self-contained HTML report and/or SVG graph | `python3 render_attack_surface.py --input scan.json --html report.html --svg graph.svg` |

```bash
# Summarize findings from CSV directory
python3 summarize_findings.py --dir findings/
python3 summarize_findings.py --dir findings/ --json

# Generate Mermaid diagram
python3 scan_to_mermaid.py --input scan.json --output attack_surface.mmd
python3 scan_to_mermaid.py --input scan.json --html

# Render HTML/SVG from scan data
python3 render_attack_surface.py --input scan.json --html report.html
python3 render_attack_surface.py --input scan.json --svg graph.svg
python3 render_attack_surface.py --input scan.json --html report.html --svg graph.svg

# Pipe directly from attack surface mapper
python3 gcp_attack_surface.py --project my-project-prod --attack-paths --output json \
  | python3 render_attack_surface.py --html report.html
```

## Output Formats

GCPHound supports three output formats across all scanners:

| Format | Flag | Description |
|--------|------|-------------|
| **Text** | `--output text` (default) | Human-readable terminal output with color-coded severity |
| **JSON** | `--output json` | Structured JSON for programmatic consumption and piping to other tools |
| **CSV** | `--csv <file>` | Tabular format with columns: scan_time, test_id, test_name, severity, cis_benchmark, project, resource, issue, risk_reason |

The audit orchestrator (`gcp_audit.py`) additionally generates:
- **Merged CSV** (`allFindings.csv`) — All scanner results in a single file
- **HTML Report** (`audit_report.html`) — Self-contained HTML with severity breakdown and findings table

## Report Generation

The `report-gen/` directory contains tools for loading findings into BigQuery and building Looker dashboards:

- `load_findings_to_bigquery.py` — Loads CSV findings into a BigQuery table
- `bigquery_schema.sql` — Schema definition for the findings table
- `looker_queries.sql` — Pre-built Looker queries for security dashboards
- `app.py` — Web application for viewing reports
- `requirements.txt` — Python dependencies for the report generation tools
