---
subcategory: ""
page_title: "cohesity_mssql_instance Data Source"
description: "Finds a SQL instance under a Cohesity Windows cluster registration."
---

# cohesity_mssql_instance

Look up one SQL instance by its discovered name within one Windows cluster
or FCI listener registration. Missing or ambiguous matches fail rather than falling back to
the whole cluster or an individual database. If the instance has not appeared
yet, Terraform retries for up to two minutes. API errors and ambiguous names
fail immediately.

- `source_registration_id` (Required) — Cohesity Windows cluster or FCI listener registration ID.
- `name` (Required) — Exact instance name as shown in Cohesity (case insensitive).
- `object_id` (Read-only) — Numeric ID of the SQL instance.
- `id` (Read-only) — SQL instance ID as a string.
