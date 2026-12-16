---
subcategory: ""
page_title: "cohesity_mssql_protection_group Resource"
description: "Manages native Cohesity protection for one MSSQL instance."
---

# cohesity_mssql_protection_group

Configure native Cohesity backups for one SQL instance. Pass the instance ID
from `cohesity_mssql_instance`, not a Windows source or database ID. Selecting
the instance lets Cohesity discover and auto-protect databases underneath it.
Provide a policy with SQL log backup schedules and retention if point-in-time
recovery is required. No object store is involved.

- `name` (Required) — Protection group name.
- `policy_id` (Required) — Existing protection policy ID.
- `storage_domain_id` (Required) — Target Cohesity storage domain ID. Changing it replaces the group.
- `source_registration_id` (Required) — Windows cluster registration containing the SQL instance.
- `instance_object_id` (Required) — Cohesity SQL instance object ID. Changing it replaces the group.
- `paused` (Optional) — Prevent new scheduled runs. Defaults to `false`.
- `id` (Read-only) — Cohesity protection group ID.

On destroy, Terraform deletes the protection group with `deleteSnapshots=false`.
Existing snapshots remain subject to retention. This resource does not grant
access to the protection group or perform a restore.

If the group targets a different object in Cohesity, Terraform stops instead
of adopting the new target or replacing the group. Reconcile the target
explicitly before retrying.

To adopt an existing group, supply its expected registration and instance IDs:

```shell
terraform import cohesity_mssql_protection_group.hatest 100/101/cluster:123
```
