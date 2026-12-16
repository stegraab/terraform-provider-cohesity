---
subcategory: ""
page_title: "cohesity_source_mssql_cluster Resource"
description: "Registers a Windows failover cluster for MSSQL discovery."
---

# cohesity_source_mssql_cluster

Register the **WSFC management name** once, not each Windows node or each SQL
listener. Install the Cohesity agent on the Windows nodes beforehand. This
resource does not force agent takeover or install an agent. It uses the
provider's API key and validates HTTPS using the normal trust store and
`ca_certificate_pem`, if supplied.

- `endpoint` (Required) — WSFC management DNS name. Changing it replaces the registration.
- `id` (Read-only) — Cohesity source registration ID.

Import an existing Windows cluster registered for SQL by its numeric ID:

```shell
terraform import cohesity_source_mssql_cluster.dev 100
```

Removing the resource unregisters the source; use `prevent_destroy` if its
protection should not be interrupted by Terraform.
