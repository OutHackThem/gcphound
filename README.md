# GCPHound

GCP Security Audit & Attack Surface Mapping Tool.

GCPHound is a comprehensive security auditing toolkit for Google Cloud Platform, built from real world cloud security testing and large scale production environments, with integrated attack surface and exposure analysis.

While using industry tools such as ScoutSuite and Prowler across complex GCP environments, I consistently encountered missing security checks, limited visibility into attack paths, and little context around blast radius. Drawing on hands on GCP security engineering and offensive testing experience, GCPHound was created to close those gaps.

It discovers all resources in a GCP project, maps externally exposed services, identifies privilege escalation opportunities, and runs 200+ security checks across 16 service specific scanners covering IAM, Compute, GKE, Cloud Run, Cloud Functions, Cloud SQL, BigQuery, Storage, Networking, KMS, Secrets, Pub Sub, Artifact Registry, Dataflow and Dataproc, Logging, and Security Command Center.

Each scanner can run independently or as part of a unified audit workflow, helping teams understand exposure, assess real risk, and prioritize what actually matters.

## Usage

### Screenshot

<!-- TODO: Add screenshot here -->
<!-- ![GCPHound](docs/images/gcphound_screenshot.png) -->

### List Available Scanners
The main gcp_audit script will list all scanners and run them all with the ability to export findings in json, html and csv

```bash
python3 gcp_audit.py --list-scanners
```
![script example run](https://files.catbox.moe/la8962.jpg)

## Output of gcp_audit
```python
python3 gcp_audit.py --project mytest-project
```
![output 1](https://files.catbox.moe/lbaglw.jpg)
![output 2](https://files.catbox.moe/rn8zm3.jpg)
### Run a Full Audit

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

# Run scanners in parallel
python3 gcp_audit.py --project my-project-prod --parallel

# Skip optional outputs
python3 gcp_audit.py --project my-project-prod --skip-html --skip-json
```



### Run Individual Scanners

Each scanner can also be run independently with its own CLI:

```bash
# Run IAM scanner on a specific project
python3 scanners/iam_security.py --project my-project-prod

# List available tests in a scanner
python3 scanners/cloud_storage_security.py --list-tests

# Get JSON output
python3 scanners/iam_security.py --project my-project-prod --output json

# Save results to CSV
python3 scanners/network_security.py --project my-project-prod --csv network_findings.csv
```

### Attack Surface Mapping

`tools/gcp_attack_surface.py` maps all resources in a GCP project using Cloud Asset Inventory, checks for external exposure, and optionally traces attack paths through service accounts and IAM permissions. This uses the Resource Manager API so that should be enabled in your project. Will work on releasing a version without requiring resource API but that is resource intensive

```bash
# Basic resource discovery and exposure check
python3 tools/gcp_attack_surface.py --project my-project-prod

# Include attack path analysis (resource → SA → IAM permissions)
python3 tools/gcp_attack_surface.py --project my-project-prod --attack-paths

# Output as JSON (for piping to other tools)
python3 tools/gcp_attack_surface.py --project my-project-prod --attack-paths --output json

# Save JSON and render as HTML report
python3 tools/gcp_attack_surface.py --project my-project-prod --attack-paths --output json > scan.json
python3 tools/render_attack_surface.py --input scan.json --html report.html

# Generate Mermaid diagram from scan results
python3 tools/scan_to_mermaid.py --input scan.json --output attack_surface.mmd

# Generate Mermaid as self-contained HTML
python3 tools/scan_to_mermaid.py --input scan.json --html
```

This screenshot shows what happens if a SA or any other account is is compromised. It maps the blast radius

python3 tools/gcp_attack_surface.py --project my-project-prod --attack-paths
![blast_output1](https://files.catbox.moe/gw2cnv.jpg)

This screenshot shows Attack Paths mapping exposed services to lateral movement
![blast_output2](https://files.catbox.moe/tup1a0.jpg)




## Prerequisites

### Google Cloud SDK

GCPHound relies entirely on the `gcloud` CLI for all GCP API calls. Install it first:

- **Install Guide:** [https://cloud.google.com/sdk/docs/install](https://cloud.google.com/sdk/docs/install)

### Python Dependencies

```bash
pip install -r requirements.txt
```

### Authentication

Configure `gcloud` authentication using one of:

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

## Security Checks

### IAM Security — `scanners/iam_security.py` (13 checks)

| ID | Check | Severity |
|----|-------|----------|
| IAM-001 | Service Account Admin Privileges | HIGH |
| IAM-002 | User-Managed SA Keys | HIGH |
| IAM-003 | Domain-Wide Delegation Enabled | CRITICAL |
| IAM-004 | Separation of Duties Violation | HIGH |
| IAM-005 | SA Token Creator Permissions | HIGH |
| IAM-006 | External Users with Access | MEDIUM |
| IAM-007 | Default Service Account Usage | HIGH |
| IAM-008 | Public IAM Bindings | CRITICAL |
| IAM-009 | KMS Admin Separation Violation | HIGH |
| IAM-010 | Cross-Project SA Access | MEDIUM |
| IAM-011 | SA Token Creator on Self | HIGH |
| IAM-012 | Organization-Level Admin Bindings | CRITICAL |
| IAM-013 | Workload Identity High Privilege | HIGH |

### Compute Engine Security — `scanners/compute_engine_security.py` (10 checks)

| ID | Check | Severity |
|----|-------|----------|
| CE-001 | VM Public IP Check | MEDIUM |
| CE-002 | VM Default Service Account | HIGH |
| CE-003 | VM Serial Port Access | MEDIUM |
| CE-004 | VM OS Login Disabled | MEDIUM |
| CE-005 | VM Shielded VM Disabled | MEDIUM |
| CE-006 | VM IP Forwarding Enabled | LOW |
| CE-007 | Disk CMEK Encryption | MEDIUM |
| CE-008 | Snapshot Encryption | MEDIUM |
| CE-009 | Project-Wide SSH Keys | MEDIUM |
| CE-010 | Confidential Computing | LOW |

### Cloud Storage Security — `scanners/cloud_storage_security.py` (14 checks)

| ID | Check | Severity |
|----|-------|----------|
| GCS-001 | Bucket Public Access | CRITICAL |
| GCS-002 | Uniform Bucket Access | MEDIUM |
| GCS-003 | Bucket Logging | MEDIUM |
| GCS-004 | Bucket CMEK Encryption | MEDIUM |
| GCS-005 | Bucket CORS Policy | MEDIUM |
| GCS-006 | Public Access Prevention | HIGH |
| GCS-007 | VPC-SC Protection Missing | HIGH |
| GCS-008 | Overly Permissive IAM | HIGH |
| GCS-009 | Cross-Project Access | MEDIUM |
| GCS-010 | Default Service Account Access | HIGH |
| GCS-011 | Legacy ACL Permissions | MEDIUM |
| GCS-012 | Public Objects in Bucket | HIGH |
| GCS-013 | Sensitive Files Exposed | HIGH |
| GCS-014 | Requester Pays Disabled | MEDIUM |

### Cloud SQL Security — `scanners/cloud_sql_security.py` (17 checks)

| ID | Check | Severity |
|----|-------|----------|
| SQL-001 | Instance Public IP | HIGH |
| SQL-002 | SSL Not Required | HIGH |
| SQL-003 | Authorized Networks | CRITICAL |
| SQL-004 | Automated Backups | MEDIUM |
| SQL-005 | Binary Logging (MySQL) | MEDIUM |
| SQL-006 | Contained Database Auth (SQL Server) | MEDIUM |
| SQL-007 | Cross DB Ownership Chaining (SQL Server) | MEDIUM |
| SQL-008 | IAM Database Authentication Disabled | HIGH |
| SQL-009 | Database Audit Logging Disabled | MEDIUM |
| SQL-010 | local_infile Enabled (MySQL) | HIGH |
| SQL-011 | log_connections Disabled (PostgreSQL) | MEDIUM |
| SQL-012 | log_disconnections Disabled (PostgreSQL) | MEDIUM |
| SQL-013 | VPC-SC Protection Missing | HIGH |
| SQL-014 | Private IP Not Configured | MEDIUM |
| SQL-015 | Backup Not CMEK Encrypted | MEDIUM |
| SQL-016 | Password Policy Weak (SQL Server) | MEDIUM |
| SQL-017 | External Scripts Enabled (SQL Server) | HIGH |

### Network Security — `scanners/network_security.py` (12 checks)

| ID | Check | Severity |
|----|-------|----------|
| NET-001 | Firewall Allow All Traffic | CRITICAL |
| NET-002 | SSH Open to Internet | HIGH |
| NET-003 | RDP Open to Internet | CRITICAL |
| NET-004 | Database Ports Open to Internet | CRITICAL |
| NET-005 | Admin/Management Ports Open | HIGH |
| NET-006 | Weak TLS Configuration | HIGH |
| NET-007 | HTTP Enabled on HTTPS Load Balancer | MEDIUM |
| NET-008 | Backend Service Without IAP | MEDIUM |
| NET-009 | Backend Without Cloud Armor | MEDIUM |
| NET-010 | VPC Peering to External Projects | HIGH |
| NET-011 | Unrestricted Egress to Internet | MEDIUM |
| NET-012 | High Priority Allow Rules | MEDIUM |

### GKE Security — `scanners/gke_security.py` (21 checks)

| ID | Check | Severity |
|----|-------|----------|
| GKE-001 | Private Cluster Endpoint | HIGH |
| GKE-002 | Legacy ABAC Enabled | HIGH |
| GKE-003 | Network Policy Disabled | MEDIUM |
| GKE-004 | Master Authorized Networks | HIGH |
| GKE-005 | Pod Security Policy | HIGH |
| GKE-006 | Workload Identity | HIGH |
| GKE-007 | Shielded GKE Nodes | MEDIUM |
| GKE-008 | Binary Authorization | HIGH |
| GKE-009 | Cluster Logging | HIGH |
| GKE-010 | Secrets Encryption | HIGH |
| GKE-011 | Node Pool Default Service Account | HIGH |
| GKE-012 | Metadata Concealment Disabled | HIGH |
| GKE-013 | VPC Service Controls Missing | HIGH |
| GKE-014 | Overly Permissive GKE IAM | HIGH |
| GKE-015 | Private Nodes Disabled | HIGH |
| GKE-016 | Non-COS Node Image | MEDIUM |
| GKE-017 | Confidential GKE Nodes | MEDIUM |
| GKE-018 | Client Certificate Authentication | MEDIUM |
| GKE-019 | Inter-Node Encryption Disabled | HIGH |
| GKE-020 | VPC-Native Routing Disabled | MEDIUM |
| GKE-021 | Workload Vulnerability Scanning Disabled | HIGH |

### KMS Security — `scanners/kms_security.py` (9 checks)

| ID | Check | Severity |
|----|-------|----------|
| KMS-001 | Key Public Access | CRITICAL |
| KMS-002 | Weak Key Algorithm | MEDIUM |
| KMS-003 | Admin/Encrypter Role Separation | HIGH |
| KMS-004 | Overly Permissive Decrypter Access | HIGH |
| KMS-005 | Cross-Project Key Access | MEDIUM |
| KMS-006 | Asymmetric Signing Key Public Access | HIGH |
| KMS-007 | Imported Key Material | MEDIUM |
| KMS-008 | VPC Service Controls Missing | HIGH |
| KMS-009 | Key Destruction Not Protected | MEDIUM |

### Cloud Functions Security — `scanners/cloud_functions_security.py` (17 checks)

| ID | Check | Severity |
|----|-------|----------|
| CF-001 | Function Public Access | HIGH |
| CF-002 | HTTPS Only Trigger | HIGH |
| CF-003 | Ingress All Traffic | MEDIUM |
| CF-004 | Default Service Account | HIGH |
| CF-005 | Secrets in Environment | HIGH |
| CF-006 | VPC Connector | MEDIUM |
| CF-007 | Admin Permissions | HIGH |
| CF-008 | Deprecated Runtime | MEDIUM |
| CF-009 | Function Audit Logging | MEDIUM |
| CF-010 | CMEK Encryption Missing | MEDIUM |
| CF-011 | VPC-SC Protection Missing | HIGH |
| CF-012 | Cross-Project Invocation | MEDIUM |
| CF-013 | Egress Settings Unrestricted | HIGH |
| CF-014 | Build Service Account Overprivileged | HIGH |
| CF-015 | Secret Manager Not Used | MEDIUM |
| CF-016 | Gen1 Function (Legacy) | MEDIUM |
| CF-017 | Source Repository Public | CRITICAL |

### Cloud Run Security — `scanners/cloud_run_security.py` (15 checks)

| ID | Check | Severity |
|----|-------|----------|
| RUN-001 | Service Public Access | MEDIUM |
| RUN-002 | Ingress All Traffic | MEDIUM |
| RUN-003 | VPC Connector Missing | MEDIUM |
| RUN-004 | Default Service Account | HIGH |
| RUN-005 | CMEK Encryption | MEDIUM |
| RUN-006 | Binary Authorization | HIGH |
| RUN-007 | Secrets in Environment | HIGH |
| RUN-008 | Audit Logging Disabled | MEDIUM |
| RUN-009 | VPC-SC Protection Missing | HIGH |
| RUN-010 | Egress Settings Unrestricted | HIGH |
| RUN-011 | Admin Permissions Granted | HIGH |
| RUN-012 | Container Image Vulnerabilities | HIGH |
| RUN-013 | Secret Manager Not Used | MEDIUM |
| RUN-014 | Cloud SQL Connection Insecure | MEDIUM |
| RUN-015 | Cross-Project Invoker Access | MEDIUM |

### BigQuery Security — `scanners/bigquery_security.py` (11 checks)

| ID | Check | Severity |
|----|-------|----------|
| BQ-001 | Dataset Public Access | CRITICAL |
| BQ-002 | Dataset CMEK Encryption | MEDIUM |
| BQ-003 | Authorized Views Review | MEDIUM |
| BQ-004 | Routine Public Access | HIGH |
| BQ-005 | Overly Permissive IAM Bindings | HIGH |
| BQ-006 | Cross-Project Dataset Access | MEDIUM |
| BQ-007 | Default Service Account Access | HIGH |
| BQ-008 | Audit Logging Disabled | MEDIUM |
| BQ-009 | VPC Service Controls Missing | HIGH |
| BQ-010 | External Tables Security | MEDIUM |
| BQ-011 | Column-Level Security Missing | MEDIUM |

### Logging & Monitoring Security — `scanners/logging_monitoring_security.py` (10 checks)

| ID | Check | Severity |
|----|-------|----------|
| LOG-001 | Admin Activity Log Exemptions | HIGH |
| LOG-002 | Data Access Log Exemptions | HIGH |
| LOG-003 | Log Exclusion Filters | HIGH |
| LOG-004 | Log Bucket Public Access | CRITICAL |
| LOG-005 | VPC Flow Logs Disabled | MEDIUM |
| LOG-006 | DNS Logging Disabled | MEDIUM |
| LOG-007 | Log Bucket Not Locked | HIGH |
| LOG-008 | Sink to External Project | HIGH |
| LOG-009 | Log Router IAM Overly Permissive | MEDIUM |
| LOG-010 | Data Access Logs Not Enabled | MEDIUM |

### Pub/Sub Security — `scanners/pubsub_security.py` (10 checks)

| ID | Check | Severity |
|----|-------|----------|
| PS-001 | Topic Public Access | CRITICAL |
| PS-002 | Subscription Public Access | CRITICAL |
| PS-003 | Push Subscription No Authentication | HIGH |
| PS-004 | Push Endpoint Using HTTP | HIGH |
| PS-005 | Topic Cross-Project Access | HIGH |
| PS-006 | Subscription Cross-Project Access | HIGH |
| PS-007 | Push Endpoint External Domain | HIGH |
| PS-008 | Topic Overly Permissive IAM | HIGH |
| PS-009 | Subscription No Expiration | MEDIUM |
| PS-010 | BigQuery Subscription Unrestricted | MEDIUM |

### Artifact Registry Security — `scanners/artifact_registry_security.py` (14 checks)

| ID | Check | Severity |
|----|-------|----------|
| AR-001 | Repository Public Access | HIGH |
| AR-002 | Vulnerability Scanning | HIGH |
| AR-003 | CMEK Encryption | MEDIUM |
| AR-004 | Immutable Tags | MEDIUM |
| AR-005 | Cleanup Policies | LOW |
| AR-006 | Repository Labels | LOW |
| AR-007 | Broad Writer Access | MEDIUM |
| AR-008 | Virtual Repository Config | LOW |
| AR-009 | Remote Repository Public Upstream | HIGH |
| AR-010 | Service Account Admin Access | HIGH |
| AR-011 | Cross-Project Access | MEDIUM |
| AR-012 | Images with Critical Vulnerabilities | CRITICAL |
| AR-013 | Audit Logging Disabled | MEDIUM |
| AR-014 | VPC Service Controls Missing | HIGH |

### Dataflow & Dataproc Security — `scanners/dataflow_dataproc_security.py` (18 checks)

| ID | Check | Severity |
|----|-------|----------|
| DF-001 | Dataflow Public IP | MEDIUM |
| DF-002 | Dataflow Default Service Account | HIGH |
| DF-003 | Dataflow CMEK Encryption | MEDIUM |
| DF-004 | Dataflow VPC Network | MEDIUM |
| DF-005 | Dataflow VPC Service Controls | HIGH |
| DF-006 | Dataflow Overly Permissive IAM | HIGH |
| DF-007 | Dataflow Streaming Without Drain Protection | MEDIUM |
| DP-001 | Dataproc Public IP | HIGH |
| DP-002 | Dataproc Default Service Account | HIGH |
| DP-003 | Dataproc CMEK Encryption | MEDIUM |
| DP-004 | Dataproc Shielded VM | MEDIUM |
| DP-005 | Dataproc Secure Boot | MEDIUM |
| DP-006 | Dataproc Kerberos | HIGH |
| DP-007 | Dataproc Component Gateway Enabled | MEDIUM |
| DP-008 | Dataproc OS Login Disabled | MEDIUM |
| DP-009 | Dataproc Staging Bucket Public | HIGH |
| DP-010 | Dataproc Personal Auth Mode | MEDIUM |
| DP-011 | Dataproc VPC Service Controls | HIGH |

### Secret Manager Security — `scanners/secret_manager_security.py` (10 checks)

| ID | Check | Severity |
|----|-------|----------|
| SM-001 | Secret Public Access | CRITICAL |
| SM-002 | Broad Secret Access | HIGH |
| SM-003 | External Project Access | HIGH |
| SM-004 | Default Service Account Access | HIGH |
| SM-005 | Editor/Owner Secret Access | MEDIUM |
| SM-006 | Public Secret Management | CRITICAL |
| SM-007 | Combined Accessor and Manager | HIGH |
| SM-008 | Latest Version Alias Accessible | MEDIUM |
| SM-009 | Secret Access Without Conditions | MEDIUM |
| SM-010 | SA Key with Secret Access | HIGH |

### Security Command Center — `scanners/scc_security.py` (10 checks)

| ID | Check | Severity |
|----|-------|----------|
| SCC-001 | Active Critical Findings | CRITICAL |
| SCC-002 | Active High Findings | HIGH |
| SCC-003 | Active Vulnerability Findings | CRITICAL |
| SCC-004 | Public Resource Exposure | CRITICAL |
| SCC-005 | IAM Misconfiguration Findings | HIGH |
| SCC-006 | Cryptomining and Malware Findings | CRITICAL |
| SCC-007 | Data Exfiltration Findings | CRITICAL |
| SCC-008 | Service Account Key Findings | CRITICAL |
| SCC-009 | Network Security Findings | HIGH |
| SCC-010 | Attack Path Findings | HIGH |

## Output Formats

GCPHound supports multiple output formats across all scanners:

| Format | Flag | Description |
|--------|------|-------------|
| **Text** | `--output text` (default) | Human-readable terminal output with color-coded severity |
| **JSON** | `--output json` | Structured JSON for programmatic consumption and piping to other tools |
| **CSV** | `--csv <file>` | Tabular format with columns: `scan_time`, `test_id`, `test_name`, `severity`, `cis_benchmark`, `project`, `resource`, `issue`, `risk_reason` |

The audit orchestrator (`gcp_audit.py`) additionally generates:
- **Individual CSVs** — One per scanner (e.g., `iam.csv`, `network.csv`)
- **Merged CSV** (`allFindings.csv`) — All scanner results in a single file
- **JSON Report** (`audit_report.json`) — Full structured JSON report
- **HTML Report** (`audit_report.html`) — Self-contained HTML with severity breakdown and findings table

### Working with `scan.json`

The attack surface mapper's JSON output (`scan.json`) is a structured data file you can use however you want — pipe it into other tools, parse it with `jq`, load it into a SIEM, or feed it to the included visualization helpers:

```bash
# Save scan results to JSON
python3 tools/gcp_attack_surface.py --project my-project-prod --attack-paths --output json > scan.json

# Render as self-contained HTML report
python3 tools/render_attack_surface.py --input scan.json --html report.html

# Render as SVG graph
python3 tools/render_attack_surface.py --input scan.json --svg graph.svg

# Generate Mermaid diagram
python3 tools/scan_to_mermaid.py --input scan.json --output attack_surface.mmd

# Generate Mermaid as self-contained HTML viewer
python3 tools/scan_to_mermaid.py --input scan.json --html

# Parse with jq
cat scan.json | jq '.exposure[] | select(.risk == "CRITICAL")'

# Pipe directly from the mapper
python3 tools/gcp_attack_surface.py --project my-project-prod --attack-paths --output json \
  | python3 tools/render_attack_surface.py --html report.html
```

## Helper Scripts

| Script | Description | Usage |
|--------|-------------|-------|
| `tools/summarize_findings.py` | Aggregates CSV findings and prints a summary by severity, category, and top issues | `python3 tools/summarize_findings.py --dir ./audit_results/` |
| `tools/scan_to_mermaid.py` | Converts attack surface JSON to a Mermaid diagram showing entry points, SA pivots, and blast radius | `python3 tools/scan_to_mermaid.py --input scan.json --output diagram.mmd` |
| `tools/render_attack_surface.py` | Renders attack surface JSON as a self-contained HTML report and/or SVG graph | `python3 tools/render_attack_surface.py --input scan.json --html report.html` |
