variable "sql_policy_id" {
  type = string
}

variable "storage_domain_id" {
  type = number
}

resource "cohesity_source_mssql_cluster" "dev" {
  endpoint = "widdbscl01.ds.dev.se-bod.stegra.tech"
}

data "cohesity_mssql_instance" "hatest" {
  source_registration_id = cohesity_source_mssql_cluster.dev.id
  name                   = "HATEST"
}

resource "cohesity_mssql_protection_group" "hatest" {
  name                   = "dev-mssql-hatest"
  policy_id              = var.sql_policy_id
  storage_domain_id      = var.storage_domain_id
  source_registration_id = cohesity_source_mssql_cluster.dev.id
  instance_object_id     = data.cohesity_mssql_instance.hatest.object_id
  paused                 = true
}
