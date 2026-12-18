---
subcategory: ""
page_title: "cohesity_source_mssql_cluster Resource"
description: "Registers a Windows failover cluster for MSSQL discovery."
---

# cohesity_source_mssql_cluster

For a SQL Failover Cluster Instance (FCI), supply the WSFC management name
and `instance_name`. Cohesity discovers the FCI listener and the provider
registers only that listener, not the management address or any sibling FCI.
Install the Cohesity agent on the Windows nodes beforehand. This resource
uses the provider's API key, verifies HTTPS with the normal trust store and
`ca_certificate_pem` if supplied, and does not force agent takeover.

- `endpoint` (Required) — WSFC management DNS name. Changing it replaces the registration.
- `instance_name` (Optional) — Exact, case-insensitive FCI instance name.
  Changing it replaces the registration. Omit only for existing deployments
  that use the whole-WSFC registration workflow.
- `registration_endpoint` (Read-only) — The registered endpoint, which is
  the selected FCI listener when `instance_name` is set.
- `id` (Read-only) — Cohesity source registration ID.

Import an existing Windows cluster registered for SQL by its numeric ID:

```shell
terraform import cohesity_source_mssql_cluster.dev 100
```

Removing the resource unregisters the source; use `prevent_destroy` if its
protection should not be interrupted by Terraform.
