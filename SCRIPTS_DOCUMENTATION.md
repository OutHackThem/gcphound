# GCP Audit Scripts Documentation


## Main Folder Scripts At a Glance

| Script | Type | Purpose | Coverage |
|---|---|---|---|
| `artifact_registry_security.py` | Scanner | GCP Artifact Registry Security Tests | 14 tests |
| `bigquery_security.py` | Scanner | GCP BigQuery Security Tests | 11 tests |
| `cloud_functions_security.py` | Scanner | GCP Cloud Functions Security Tests | 17 tests |
| `cloud_run_security.py` | Scanner | GCP Cloud Run Security Tests | 15 tests |
| `cloud_sql_security.py` | Scanner | GCP Cloud SQL Security Tests | 17 tests |
| `cloud_storage_security.py` | Scanner | GCP Cloud Storage Security Tests | 14 tests |
| `compute_engine_security.py` | Scanner | GCP Compute Engine Security Tests | 10 tests |
| `dataflow_dataproc_security.py` | Scanner | GCP Dataflow and Dataproc Security Tests | 18 tests |
| `gke_security.py` | Scanner | GCP Kubernetes Engine (GKE) Security Tests | 21 tests |
| `iam_security.py` | Scanner | GCP IAM Security Tests | 13 tests |
| `kms_security.py` | Scanner | GCP Cloud KMS Security Tests | 9 tests |
| `logging_monitoring_security.py` | Scanner | GCP Logging and Monitoring Security Tests | 10 tests |
| `network_security.py` | Scanner | GCP Network Security Tests | 12 tests |
| `pubsub_security.py` | Scanner | GCP Pub/Sub Security Tests | 10 tests |
| `scc_security.py` | Scanner | GCP Security Command Center (SCC) Security Tests | 10 tests |
| `secret_manager_security.py` | Scanner | GCP Secret Manager Security Tests | 10 tests |
| `Self-scans.py` | Helper | Helper script | No `TESTS` catalog |
| `summarize_findings.py` | Helper | GCP Security Findings Summary Tool | No `TESTS` catalog |

## Detailed Script Documentation

### `artifact_registry_security.py`

- Purpose: GCP Artifact Registry Security Tests
- Script path: `artifact_registry_security.py`
- Coverage summary: 14 checks (CRITICAL:1, HIGH:5, LOW:3, MEDIUM:5)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| AR-001 | `repo_public_access` | Repository Public Access | HIGH | Check for repositories allowing allUsers or allAuthenticatedUsers |
| AR-002 | `repo_vuln_scanning` | Vulnerability Scanning | HIGH | Check if Container Scanning is enabled for Docker repositories |
| AR-003 | `repo_cmek_disabled` | CMEK Encryption | MEDIUM | Check for repositories without CMEK encryption |
| AR-004 | `repo_immutable_tags` | Immutable Tags | MEDIUM | Check if repositories enforce immutable tags |
| AR-005 | `repo_cleanup_policies` | Cleanup Policies | LOW | Check for repositories without cleanup policies |
| AR-006 | `repo_labels_missing` | Repository Labels | LOW | Check for repositories without labels for governance |
| AR-007 | `repo_broad_writer_access` | Broad Writer Access | MEDIUM | Check for repositories with overly broad writer permissions |
| AR-008 | `repo_virtual_config` | Virtual Repository Config | LOW | Check virtual repository upstream configurations |
| AR-009 | `repo_remote_public_upstream` | Remote Repository Public Upstream | HIGH | Check for remote repositories pulling from public registries |
| AR-010 | `repo_sa_admin_access` | Service Account Admin Access | HIGH | Check for service accounts with admin/writer access to repositories |
| AR-011 | `repo_cross_project_access` | Cross-Project Access | MEDIUM | Check for repositories accessible by external projects |
| AR-012 | `repo_images_with_vulnerabilities` | Images with Critical Vulnerabilities | CRITICAL | Check for container images with critical or high severity CVEs |
| AR-013 | `repo_audit_logging_disabled` | Audit Logging Disabled | MEDIUM | Check if Data Access audit logs are enabled for Artifact Registry |
| AR-014 | `repo_vpc_sc_not_configured` | VPC Service Controls Missing | HIGH | Check if Artifact Registry is protected by VPC Service Controls |

### `bigquery_security.py`

- Purpose: GCP BigQuery Security Tests
- Script path: `bigquery_security.py`
- Coverage summary: 11 checks (CRITICAL:1, HIGH:4, MEDIUM:6)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| BQ-001 | `dataset_public_access` | Dataset Public Access | CRITICAL | Check for datasets accessible by allUsers or allAuthenticatedUsers |
| BQ-002 | `dataset_not_encrypted_cmek` | Dataset CMEK Encryption | MEDIUM | Check for datasets not using CMEK encryption |
| BQ-003 | `authorized_views_overly_permissive` | Authorized Views Review | MEDIUM | Check authorized views configuration |
| BQ-004 | `routine_public_access` | Routine Public Access | HIGH | Check for stored procedures/functions with public access |
| BQ-005 | `dataset_overly_permissive_iam` | Overly Permissive IAM Bindings | HIGH | Check for datasets with overly permissive IAM roles |
| BQ-006 | `dataset_cross_project_access` | Cross-Project Dataset Access | MEDIUM | Check for datasets accessible by external projects |
| BQ-007 | `dataset_default_sa_access` | Default Service Account Access | HIGH | Check for default service accounts with data access |
| BQ-008 | `audit_logging_disabled` | Audit Logging Disabled | MEDIUM | Check if Data Access audit logs are enabled for BigQuery |
| BQ-009 | `vpc_sc_not_configured` | VPC Service Controls Missing | HIGH | Check if BigQuery is protected by VPC Service Controls |
| BQ-010 | `external_tables_public_sources` | External Tables Security | MEDIUM | Check for external tables pointing to public or external sources |
| BQ-011 | `sensitive_data_without_policy_tags` | Column-Level Security Missing | MEDIUM | Check for tables with potentially sensitive columns lacking policy tags |

### `cloud_functions_security.py`

- Purpose: GCP Cloud Functions Security Tests
- Script path: `cloud_functions_security.py`
- Coverage summary: 17 checks (CRITICAL:1, HIGH:8, MEDIUM:8)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| CF-001 | `function_public_access` | Function Public Access | HIGH | Check for functions allowing allUsers or allAuthenticatedUsers |
| CF-002 | `function_https_only` | HTTPS Only Trigger | HIGH | Check if HTTP-triggered functions require HTTPS |
| CF-003 | `function_ingress_all` | Ingress All Traffic | MEDIUM | Check for functions allowing all ingress traffic |
| CF-004 | `function_default_sa` | Default Service Account | HIGH | Check for functions using default service account |
| CF-005 | `function_secrets_in_env` | Secrets in Environment | HIGH | Check for potential secrets in environment variables |
| CF-006 | `function_vpc_connector` | VPC Connector | MEDIUM | Check for functions without VPC connector |
| CF-007 | `function_admin_permissions` | Admin Permissions | HIGH | Check for functions with overly broad admin IAM permissions |
| CF-008 | `function_runtime_deprecated` | Deprecated Runtime | MEDIUM | Check for functions using deprecated runtimes |
| CF-009 | `function_audit_logs` | Function Audit Logging | MEDIUM | Check if audit logging is enabled for Cloud Functions |
| CF-010 | `function_cmek_missing` | CMEK Encryption Missing | MEDIUM | Check for functions not using customer-managed encryption keys |
| CF-011 | `function_vpc_sc_missing` | VPC-SC Protection Missing | HIGH | Check if functions are protected by VPC Service Controls |
| CF-012 | `function_cross_project_invoke` | Cross-Project Invocation | MEDIUM | Check if function service account can invoke functions in other projects |
| CF-013 | `function_egress_unrestricted` | Egress Settings Unrestricted | HIGH | Check for functions without egress restrictions through VPC connector |
| CF-014 | `function_build_sa_overprivileged` | Build Service Account Overprivileged | HIGH | Check if Cloud Build SA used for function deployment has excessive permissions |
| CF-015 | `function_secret_manager_not_used` | Secret Manager Not Used | MEDIUM | Check for functions with secrets in env vars instead of Secret Manager references |
| CF-016 | `function_gen1_legacy` | Gen1 Function (Legacy) | MEDIUM | Check for functions using Gen1 environment instead of Gen2 |
| CF-017 | `function_source_public` | Source Repository Public | CRITICAL | Check if function source is from a publicly accessible repository |

### `cloud_run_security.py`

- Purpose: GCP Cloud Run Security Tests
- Script path: `cloud_run_security.py`
- Coverage summary: 15 checks (HIGH:7, MEDIUM:8)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| RUN-001 | `service_public_access` | Service Public Access | MEDIUM | Check for services allowing unauthenticated access |
| RUN-002 | `service_ingress_all` | Ingress All Traffic | MEDIUM | Check for services allowing all ingress traffic |
| RUN-003 | `service_vpc_connector_missing` | VPC Connector Missing | MEDIUM | Check for services without VPC connector for egress |
| RUN-004 | `service_default_sa` | Default Service Account | HIGH | Check for services using default compute service account |
| RUN-005 | `service_cmek_disabled` | CMEK Encryption | MEDIUM | Check for services without CMEK encryption |
| RUN-006 | `service_binary_auth_disabled` | Binary Authorization | HIGH | Check for services without Binary Authorization |
| RUN-007 | `service_secrets_in_env` | Secrets in Environment | HIGH | Check for potential secrets in environment variables |
| RUN-008 | `service_audit_logs_disabled` | Audit Logging Disabled | MEDIUM | Check if Data Access audit logs are enabled for Cloud Run |
| RUN-009 | `service_vpc_sc_missing` | VPC-SC Protection Missing | HIGH | Check if Cloud Run is protected by VPC Service Controls |
| RUN-010 | `service_egress_unrestricted` | Egress Settings Unrestricted | HIGH | Check for services with VPC connector but unrestricted egress |
| RUN-011 | `service_admin_permissions` | Admin Permissions Granted | HIGH | Check for services with admin IAM permissions granted |
| RUN-012 | `service_image_vulnerabilities` | Container Image Vulnerabilities | HIGH | Check for services using container images with known CVEs |
| RUN-013 | `service_secret_manager_not_used` | Secret Manager Not Used | MEDIUM | Check for services with sensitive env vars not using Secret Manager |
| RUN-014 | `service_cloudsql_insecure` | Cloud SQL Connection Insecure | MEDIUM | Check for Cloud SQL connections without IAM authentication |
| RUN-015 | `service_cross_project_invoker` | Cross-Project Invoker Access | MEDIUM | Check if service accounts from other projects can invoke this service |

### `cloud_sql_security.py`

- Purpose: GCP Cloud SQL Security Tests
- Script path: `cloud_sql_security.py`
- Coverage summary: 17 checks (CRITICAL:1, HIGH:6, MEDIUM:10)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| SQL-001 | `instance_public_ip` | Instance Public IP | HIGH | Check for Cloud SQL instances with public IP addresses |
| SQL-002 | `instance_ssl_not_required` | SSL Not Required | HIGH | Check for instances not requiring SSL for connections |
| SQL-003 | `instance_no_authorized_networks` | Authorized Networks | CRITICAL | Check instances with overly permissive authorized networks (0.0.0.0/0) |
| SQL-004 | `instance_backup_disabled` | Automated Backups | MEDIUM | Check for instances without automated backups enabled |
| SQL-005 | `instance_binary_logging_disabled` | Binary Logging (MySQL) | MEDIUM | Check MySQL instances without binary logging for point-in-time recovery |
| SQL-006 | `instance_contained_database_auth` | Contained Database Auth (SQL Server) | MEDIUM | Check SQL Server instances for contained database authentication |
| SQL-007 | `instance_cross_db_ownership_chaining` | Cross DB Ownership Chaining (SQL Server) | MEDIUM | Check SQL Server instances for cross database ownership chaining |
| SQL-008 | `instance_no_iam_auth` | IAM Database Authentication Disabled | HIGH | Check for instances not using IAM database authentication |
| SQL-009 | `instance_audit_logging_disabled` | Database Audit Logging Disabled | MEDIUM | Check for instances without proper audit logging flags |
| SQL-010 | `instance_local_infile_enabled` | local_infile Enabled (MySQL) | HIGH | Check MySQL instances for local_infile flag enabled |
| SQL-011 | `instance_log_connections_disabled` | log_connections Disabled (PostgreSQL) | MEDIUM | Check PostgreSQL instances for log_connections flag |
| SQL-012 | `instance_log_disconnections_disabled` | log_disconnections Disabled (PostgreSQL) | MEDIUM | Check PostgreSQL instances for log_disconnections flag |
| SQL-013 | `instance_vpc_sc_missing` | VPC-SC Protection Missing | HIGH | Check if Cloud SQL is protected by VPC Service Controls |
| SQL-014 | `instance_private_ip_missing` | Private IP Not Configured | MEDIUM | Check for instances without private IP configured |
| SQL-015 | `instance_backup_not_cmek` | Backup Not CMEK Encrypted | MEDIUM | Check for instances with backups not using CMEK encryption |
| SQL-016 | `instance_password_policy_weak` | Password Policy Weak (SQL Server) | MEDIUM | Check SQL Server instances for weak password policy settings |
| SQL-017 | `instance_external_scripts_enabled` | External Scripts Enabled (SQL Server) | HIGH | Check SQL Server instances for external scripts enabled |

### `cloud_storage_security.py`

- Purpose: GCP Cloud Storage Security Tests
- Script path: `cloud_storage_security.py`
- Coverage summary: 14 checks (CRITICAL:1, HIGH:6, MEDIUM:7)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| GCS-001 | `bucket_public_access` | Bucket Public Access | CRITICAL | Check for buckets accessible by allUsers or allAuthenticatedUsers |
| GCS-002 | `bucket_uniform_access_disabled` | Uniform Bucket Access | MEDIUM | Check for buckets without uniform bucket-level access |
| GCS-003 | `bucket_logging_disabled` | Bucket Logging | MEDIUM | Check for buckets without access logging enabled |
| GCS-004 | `bucket_not_encrypted_cmek` | Bucket CMEK Encryption | MEDIUM | Check for buckets not using CMEK encryption |
| GCS-005 | `bucket_cors_overly_permissive` | Bucket CORS Policy | MEDIUM | Check for buckets with overly permissive CORS |
| GCS-006 | `bucket_public_prevention_not_enforced` | Public Access Prevention | HIGH | Check for buckets without public access prevention enforced |
| GCS-007 | `bucket_vpc_sc_missing` | VPC-SC Protection Missing | HIGH | Check if Cloud Storage is protected by VPC Service Controls |
| GCS-008 | `bucket_overly_permissive_iam` | Overly Permissive IAM | HIGH | Check for buckets with overly permissive IAM roles |
| GCS-009 | `bucket_cross_project_access` | Cross-Project Access | MEDIUM | Check for buckets accessible by external project service accounts |
| GCS-010 | `bucket_default_sa_access` | Default Service Account Access | HIGH | Check for default service accounts with bucket access |
| GCS-011 | `bucket_legacy_acl` | Legacy ACL Permissions | MEDIUM | Check for buckets with legacy ACLs when uniform access is disabled |
| GCS-012 | `bucket_object_public_access` | Public Objects in Bucket | HIGH | Check for individual objects with public access in private buckets |
| GCS-013 | `bucket_sensitive_file_patterns` | Sensitive Files Exposed | HIGH | Check for buckets containing potentially sensitive files |
| GCS-014 | `bucket_requester_pays_disabled` | Requester Pays Disabled | MEDIUM | Check public buckets without requester pays to prevent cost abuse |

### `compute_engine_security.py`

- Purpose: GCP Compute Engine Security Tests
- Script path: `compute_engine_security.py`
- Coverage summary: 10 checks (HIGH:1, LOW:2, MEDIUM:7)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| CE-001 | `vm_public_ip` | VM Public IP Check | MEDIUM | Check for VMs with external/public IP addresses |
| CE-002 | `vm_default_service_account` | VM Default Service Account | HIGH | Check for VMs using default compute service account |
| CE-003 | `vm_serial_port_enabled` | VM Serial Port Access | MEDIUM | Check for VMs with serial port access enabled |
| CE-004 | `vm_os_login_disabled` | VM OS Login Disabled | MEDIUM | Check for VMs without OS Login enabled |
| CE-005 | `vm_shielded_disabled` | VM Shielded VM Disabled | MEDIUM | Check for VMs without Shielded VM features enabled |
| CE-006 | `vm_ip_forwarding_enabled` | VM IP Forwarding Enabled | LOW | Check for VMs with IP forwarding enabled |
| CE-007 | `disk_not_encrypted_cmek` | Disk CMEK Encryption | MEDIUM | Check for disks not encrypted with CMEK |
| CE-008 | `snapshot_not_encrypted` | Snapshot Encryption | MEDIUM | Check for snapshots without CMEK encryption |
| CE-009 | `vm_project_wide_ssh_keys` | Project-Wide SSH Keys | MEDIUM | Check for VMs allowing project-wide SSH keys |
| CE-010 | `vm_confidential_computing_disabled` | Confidential Computing | LOW | Check for VMs without Confidential Computing |

### `dataflow_dataproc_security.py`

- Purpose: GCP Dataflow and Dataproc Security Tests
- Script path: `dataflow_dataproc_security.py`
- Coverage summary: 18 checks (HIGH:8, MEDIUM:10)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| DF-001 | `dataflow_public_ip` | Dataflow Public IP | MEDIUM | Check for Dataflow jobs with public IP enabled |
| DF-002 | `dataflow_default_sa` | Dataflow Default Service Account | HIGH | Check for Dataflow jobs using default service account |
| DF-003 | `dataflow_cmek_disabled` | Dataflow CMEK Encryption | MEDIUM | Check for Dataflow jobs without CMEK encryption |
| DF-004 | `dataflow_no_vpc` | Dataflow VPC Network | MEDIUM | Check for Dataflow jobs not using a VPC network |
| DF-005 | `dataflow_vpc_sc_missing` | Dataflow VPC Service Controls | HIGH | Check if project with Dataflow jobs is protected by VPC Service Controls |
| DF-006 | `dataflow_admin_permissions` | Dataflow Overly Permissive IAM | HIGH | Check for overly permissive Dataflow IAM bindings |
| DF-007 | `dataflow_streaming_no_drain` | Dataflow Streaming Without Drain Protection | MEDIUM | Check for streaming jobs without proper drain/update controls |
| DP-001 | `dataproc_public_ip` | Dataproc Public IP | HIGH | Check for Dataproc clusters with public IP enabled |
| DP-002 | `dataproc_default_sa` | Dataproc Default Service Account | HIGH | Check for Dataproc clusters using default service account |
| DP-003 | `dataproc_cmek_disabled` | Dataproc CMEK Encryption | MEDIUM | Check for Dataproc clusters without CMEK encryption |
| DP-004 | `dataproc_shielded_vm` | Dataproc Shielded VM | MEDIUM | Check for Dataproc clusters without Shielded VMs |
| DP-005 | `dataproc_secure_boot` | Dataproc Secure Boot | MEDIUM | Check for Dataproc clusters without Secure Boot enabled |
| DP-006 | `dataproc_kerberos` | Dataproc Kerberos | HIGH | Check for Dataproc clusters without Kerberos authentication |
| DP-007 | `dataproc_component_gateway` | Dataproc Component Gateway Enabled | MEDIUM | Check for Dataproc clusters with Component Gateway exposing web UIs |
| DP-008 | `dataproc_os_login_disabled` | Dataproc OS Login Disabled | MEDIUM | Check for Dataproc clusters without OS Login enabled |
| DP-009 | `dataproc_staging_bucket_public` | Dataproc Staging Bucket Public | HIGH | Check for Dataproc staging buckets with public access |
| DP-010 | `dataproc_personal_auth_enabled` | Dataproc Personal Auth Mode | MEDIUM | Check for Dataproc clusters with personal authentication mode |
| DP-011 | `dataproc_vpc_sc_missing` | Dataproc VPC Service Controls | HIGH | Check if project with Dataproc clusters is protected by VPC Service Controls |

### `gke_security.py`

- Purpose: GCP Kubernetes Engine (GKE) Security Tests
- Script path: `gke_security.py`
- Coverage summary: 21 checks (HIGH:15, MEDIUM:6)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| GKE-001 | `cluster_private_endpoint_disabled` | Private Cluster Endpoint | HIGH | Check for clusters without private endpoint enabled |
| GKE-002 | `cluster_legacy_abac_enabled` | Legacy ABAC Enabled | HIGH | Check for clusters with legacy ABAC authorization enabled |
| GKE-003 | `cluster_network_policy_disabled` | Network Policy Disabled | MEDIUM | Check for clusters without network policy enabled |
| GKE-004 | `cluster_master_authorized_networks_disabled` | Master Authorized Networks | HIGH | Check for clusters without master authorized networks |
| GKE-005 | `cluster_pod_security_policy_disabled` | Pod Security Policy | HIGH | Check for clusters without pod security admission |
| GKE-006 | `cluster_workload_identity_disabled` | Workload Identity | HIGH | Check for clusters without Workload Identity enabled |
| GKE-007 | `cluster_shielded_nodes_disabled` | Shielded GKE Nodes | MEDIUM | Check for clusters without shielded nodes enabled |
| GKE-008 | `cluster_binary_authorization_disabled` | Binary Authorization | HIGH | Check for clusters without Binary Authorization enabled |
| GKE-009 | `cluster_logging_disabled` | Cluster Logging | HIGH | Check for clusters without Cloud Logging enabled |
| GKE-010 | `cluster_secrets_encryption_disabled` | Secrets Encryption | HIGH | Check for clusters without application-layer secrets encryption |
| GKE-011 | `nodepool_default_sa` | Node Pool Default Service Account | HIGH | Check for node pools using default compute service account |
| GKE-012 | `cluster_metadata_concealment_disabled` | Metadata Concealment Disabled | HIGH | Check for clusters without metadata concealment or GKE metadata server |
| GKE-013 | `cluster_vpc_sc_missing` | VPC Service Controls Missing | HIGH | Check if project with GKE clusters is protected by VPC Service Controls |
| GKE-014 | `cluster_admin_iam_bindings` | Overly Permissive GKE IAM | HIGH | Check for overly permissive GKE IAM bindings at project level |
| GKE-015 | `cluster_private_nodes_disabled` | Private Nodes Disabled | HIGH | Check for clusters where nodes have external IP addresses |
| GKE-016 | `cluster_cos_node_image` | Non-COS Node Image | MEDIUM | Check for clusters not using Container-Optimized OS node image |
| GKE-017 | `cluster_confidential_nodes_disabled` | Confidential GKE Nodes | MEDIUM | Check for clusters without Confidential GKE Nodes for sensitive workloads |
| GKE-018 | `cluster_client_certificate_enabled` | Client Certificate Authentication | MEDIUM | Check for clusters with client certificate authentication enabled |
| GKE-019 | `cluster_internode_encryption_disabled` | Inter-Node Encryption Disabled | HIGH | Check for clusters without inter-node transparent encryption enabled |
| GKE-020 | `cluster_vpc_native_disabled` | VPC-Native Routing Disabled | MEDIUM | Check for clusters not using VPC-native (alias IP) networking |
| GKE-021 | `cluster_workload_vulnerability_scanning_disabled` | Workload Vulnerability Scanning Disabled | HIGH | Check for clusters without workload vulnerability scanning enabled |

### `iam_security.py`

- Purpose: GCP IAM Security Tests
- Script path: `iam_security.py`
- Coverage summary: 13 checks (CRITICAL:3, HIGH:8, MEDIUM:2)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| IAM-001 | `sa_admin_privileges` | Service Account Admin Privileges | HIGH | Check for service accounts with admin/owner roles |
| IAM-002 | `sa_user_managed_keys` | User-Managed SA Keys | HIGH | Check for service accounts with user-managed keys |
| IAM-003 | `sa_domain_wide_delegation` | Domain-Wide Delegation Enabled | CRITICAL | Check for service accounts with domain-wide delegation to Google Workspace |
| IAM-004 | `separation_of_duties` | Separation of Duties Violation | HIGH | Check for users with both SA Admin and SA User roles |
| IAM-005 | `sa_impersonation_permissions` | SA Token Creator Permissions | HIGH | Check for excessive service account token creator permissions |
| IAM-006 | `external_users` | External Users with Access | MEDIUM | Check for external (non-organization) users with project access |
| IAM-007 | `default_sa_usage` | Default Service Account Usage | HIGH | Check for default service accounts with IAM bindings |
| IAM-008 | `overly_permissive_bindings` | Public IAM Bindings | CRITICAL | Check for allUsers or allAuthenticatedUsers in IAM bindings |
| IAM-009 | `kms_admin_separation` | KMS Admin Separation Violation | HIGH | Check for users with both KMS admin and encrypter/decrypter roles |
| IAM-010 | `sa_cross_project_access` | Cross-Project SA Access | MEDIUM | Check for service accounts from other projects with access |
| IAM-011 | `sa_token_creator_on_self` | SA Token Creator on Self | HIGH | Check for service accounts that can create tokens for themselves |
| IAM-012 | `org_level_admin_bindings` | Organization-Level Admin Bindings | CRITICAL | Check for admin roles granted at organization level |
| IAM-013 | `workload_identity_high_privilege` | Workload Identity High Privilege | HIGH | Check for Kubernetes workload identity bindings to high-privilege SAs |

### `kms_security.py`

- Purpose: GCP Cloud KMS Security Tests
- Script path: `kms_security.py`
- Coverage summary: 9 checks (CRITICAL:1, HIGH:4, MEDIUM:4)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| KMS-001 | `key_public_access` | Key Public Access | CRITICAL | Check for keys with allUsers or allAuthenticatedUsers access |
| KMS-002 | `key_algorithm_weak` | Weak Key Algorithm | MEDIUM | Check for keys using weak or deprecated algorithms |
| KMS-003 | `admin_encrypter_separation` | Admin/Encrypter Role Separation | HIGH | Check for users with both KMS admin and encrypter/decrypter roles |
| KMS-004 | `key_decrypter_permissions` | Overly Permissive Decrypter Access | HIGH | Check for excessive decrypter permissions on keys |
| KMS-005 | `key_cross_project_access` | Cross-Project Key Access | MEDIUM | Check for keys accessible by external project service accounts |
| KMS-006 | `asymmetric_key_signer_public` | Asymmetric Signing Key Public Access | HIGH | Check for asymmetric signing keys with broad access |
| KMS-007 | `key_import_material` | Imported Key Material | MEDIUM | Check for keys with imported (externally generated) key material |
| KMS-008 | `key_vpc_sc_missing` | VPC Service Controls Missing | HIGH | Check if project with KMS keys is protected by VPC Service Controls |
| KMS-009 | `key_destroy_no_protection` | Key Destruction Not Protected | MEDIUM | Check for keys without destruction protection (short scheduled destruction period) |

### `logging_monitoring_security.py`

- Purpose: GCP Logging and Monitoring Security Tests
- Script path: `logging_monitoring_security.py`
- Coverage summary: 10 checks (CRITICAL:1, HIGH:5, MEDIUM:4)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| LOG-001 | `admin_activity_log_exemptions` | Admin Activity Log Exemptions | HIGH | Check for members exempted from Admin Activity audit logs |
| LOG-002 | `data_access_log_exemptions` | Data Access Log Exemptions | HIGH | Check for members exempted from Data Access audit logs |
| LOG-003 | `log_exclusion_filters` | Log Exclusion Filters | HIGH | Check for log exclusion filters that may hide malicious activity |
| LOG-004 | `log_bucket_public_access` | Log Bucket Public Access | CRITICAL | Check for log buckets with public or overly permissive access |
| LOG-005 | `vpc_flow_logs_disabled` | VPC Flow Logs Disabled | MEDIUM | Check for subnets without VPC Flow Logs enabled |
| LOG-006 | `dns_logging_disabled` | DNS Logging Disabled | MEDIUM | Check if Cloud DNS logging is disabled |
| LOG-007 | `log_bucket_unlocked` | Log Bucket Not Locked | HIGH | Check for log buckets that are not locked against deletion |
| LOG-008 | `sink_to_external_project` | Sink to External Project | HIGH | Check for log sinks exporting to external/unknown projects |
| LOG-009 | `log_router_iam_overly_permissive` | Log Router IAM Overly Permissive | MEDIUM | Check for overly permissive logging configuration access |
| LOG-010 | `data_access_logs_not_enabled` | Data Access Logs Not Enabled | MEDIUM | Check if Data Access logs are enabled for sensitive services |

### `network_security.py`

- Purpose: GCP Network Security Tests
- Script path: `network_security.py`
- Coverage summary: 12 checks (CRITICAL:3, HIGH:4, MEDIUM:5)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| NET-001 | `firewall_allow_all` | Firewall Allow All Traffic | CRITICAL | Check for firewall rules allowing all traffic from 0.0.0.0/0 |
| NET-002 | `firewall_ssh_open` | SSH Open to Internet | HIGH | Check for firewall rules allowing SSH (22) from 0.0.0.0/0 |
| NET-003 | `firewall_rdp_open` | RDP Open to Internet | CRITICAL | Check for firewall rules allowing RDP (3389) from 0.0.0.0/0 |
| NET-004 | `firewall_database_open` | Database Ports Open to Internet | CRITICAL | Check for firewall rules allowing database ports (MySQL, PostgreSQL, MongoDB, Redis) from 0.0.0.0/0 |
| NET-005 | `firewall_admin_ports_open` | Admin/Management Ports Open | HIGH | Check for firewall rules allowing admin ports (Kubernetes API, Docker, Elasticsearch, Memcached) from 0.0.0.0/0 |
| NET-006 | `ssl_policy_weak_tls` | Weak TLS Configuration | HIGH | Check for SSL policies or proxies with weak TLS versions (1.0/1.1) |
| NET-007 | `load_balancer_http_enabled` | HTTP Enabled on HTTPS Load Balancer | MEDIUM | Check for load balancers accepting unencrypted HTTP traffic |
| NET-008 | `backend_service_no_iap` | Backend Service Without IAP | MEDIUM | Check for internet-facing backend services without Identity-Aware Proxy protection |
| NET-009 | `backend_no_cloud_armor` | Backend Without Cloud Armor | MEDIUM | Check for internet-facing backends without Cloud Armor WAF protection |
| NET-010 | `vpc_peering_external` | VPC Peering to External Projects | HIGH | Check for VPC peering connections to projects outside the organization |
| NET-011 | `firewall_egress_unrestricted` | Unrestricted Egress to Internet | MEDIUM | Check for firewall rules allowing all egress to 0.0.0.0/0 |
| NET-012 | `firewall_high_priority_allow` | High Priority Allow Rules | MEDIUM | Check for high priority (0-100) allow rules that may override security policies |

### `pubsub_security.py`

- Purpose: GCP Pub/Sub Security Tests
- Script path: `pubsub_security.py`
- Coverage summary: 10 checks (CRITICAL:2, HIGH:6, MEDIUM:2)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| PS-001 | `topic_public_access` | Topic Public Access | CRITICAL | Check for topics allowing allUsers or allAuthenticatedUsers |
| PS-002 | `subscription_public_access` | Subscription Public Access | CRITICAL | Check for subscriptions allowing public access |
| PS-003 | `subscription_push_auth_missing` | Push Subscription No Authentication | HIGH | Check for push subscriptions without OIDC authentication |
| PS-004 | `subscription_push_http` | Push Endpoint Using HTTP | HIGH | Check for push subscriptions using HTTP instead of HTTPS |
| PS-005 | `topic_external_project_access` | Topic Cross-Project Access | HIGH | Check for topics accessible by external project service accounts |
| PS-006 | `subscription_external_project_access` | Subscription Cross-Project Access | HIGH | Check for subscriptions accessible by external project service accounts |
| PS-007 | `push_endpoint_external_domain` | Push Endpoint External Domain | HIGH | Check for push endpoints pointing to non-GCP external domains |
| PS-008 | `topic_overly_permissive_iam` | Topic Overly Permissive IAM | HIGH | Check for topics with domain-wide or overly permissive IAM bindings |
| PS-009 | `subscription_no_expiration` | Subscription No Expiration | MEDIUM | Check for subscriptions with expiration disabled and external access |
| PS-010 | `bigquery_subscription_no_table_restriction` | BigQuery Subscription Unrestricted | MEDIUM | Check for BigQuery subscriptions writing to tables without restrictions |

### `scc_security.py`

- Purpose: GCP Security Command Center (SCC) Security Tests
- Script path: `scc_security.py`
- Coverage summary: 10 checks (CRITICAL:6, HIGH:4)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| SCC-001 | `scc_critical_findings` | Active Critical Findings | CRITICAL | List active critical severity findings from SCC |
| SCC-002 | `scc_high_findings` | Active High Findings | HIGH | List active high severity findings from SCC |
| SCC-003 | `scc_vulnerability_findings` | Active Vulnerability Findings | CRITICAL | List active vulnerability class findings (CVEs, software vulnerabilities) |
| SCC-004 | `scc_public_resource_findings` | Public Resource Exposure | CRITICAL | List findings related to publicly exposed resources |
| SCC-005 | `scc_iam_findings` | IAM Misconfiguration Findings | HIGH | List IAM-related findings including overprivileged accounts and toxic combinations |
| SCC-006 | `scc_cryptomining_malware` | Cryptomining and Malware Findings | CRITICAL | List active cryptomining or malware detection findings |
| SCC-007 | `scc_data_exfiltration_findings` | Data Exfiltration Findings | CRITICAL | List findings related to potential data exfiltration or unusual data access |
| SCC-008 | `scc_service_account_key_findings` | Service Account Key Findings | CRITICAL | List findings related to exposed or leaked service account keys |
| SCC-009 | `scc_network_findings` | Network Security Findings | HIGH | List network-related security findings (open ports, firewall issues) |
| SCC-010 | `scc_attack_path_findings` | Attack Path Findings | HIGH | List attack path simulation findings showing exploitable paths |

### `secret_manager_security.py`

- Purpose: GCP Secret Manager Security Tests
- Script path: `secret_manager_security.py`
- Coverage summary: 10 checks (CRITICAL:2, HIGH:5, MEDIUM:3)

| Test ID | Key | Name | Severity | Description |
|---|---|---|---|---|
| SM-001 | `secret_public_access` | Secret Public Access | CRITICAL | Check for secrets allowing allUsers or allAuthenticatedUsers |
| SM-002 | `secret_broad_access` | Broad Secret Access | HIGH | Check for secrets with domain-wide or group-based accessor permissions |
| SM-003 | `secret_external_project_access` | External Project Access | HIGH | Check for secrets accessible by service accounts from other projects |
| SM-004 | `secret_default_sa_access` | Default Service Account Access | HIGH | Check for secrets accessible by compute/app engine default service accounts |
| SM-005 | `secret_editor_owner_access` | Editor/Owner Secret Access | MEDIUM | Check for secrets with project editor/owner having accessor role |
| SM-006 | `secret_public_manager_access` | Public Secret Management | CRITICAL | Check for secrets where allUsers or allAuthenticatedUsers can manage versions |
| SM-007 | `secret_accessor_and_version_manager` | Combined Accessor and Manager | HIGH | Check for principals with both secret accessor and version manager roles |
| SM-008 | `secret_latest_alias_enabled` | Latest Version Alias Accessible | MEDIUM | Check for secrets where latest alias can be accessed by broad principals |
| SM-009 | `secret_no_iam_conditions` | Secret Access Without Conditions | MEDIUM | Check for sensitive secrets with accessor bindings lacking IAM conditions |
| SM-010 | `secret_service_account_key_access` | SA Key with Secret Access | HIGH | Check for service accounts with user-managed keys that can access secrets |

### `Self-scans.py`

- Purpose: N/A
- Script path: `Self-scans.py`
- Coverage summary: This script does not define a `TESTS` catalog. It is utility/orchestration logic.

### `summarize_findings.py`

- Purpose: GCP Security Findings Summary Tool
- Script path: `summarize_findings.py`
- Coverage summary: This script does not define a `TESTS` catalog. It is utility/orchestration logic.

## Notes

- The consolidated scanners are the root `*_security.py` scripts and are the primary source of security checks.
- Legacy split checks also exist under `cloudFunction/` and `secretManager/`, but they are not root-level scripts.
- Findings CSV outputs are written under `findings/` when scanner scripts are run with `--csv`.
