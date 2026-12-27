variable "name" { type = string }
variable "vpc_id" { type = string }
variable "subnet_ids" { type = list(string) }
variable "client_sg_id" { type = string }
variable "deletion_protection" { type = bool }

locals {
  user = "aperture"
}

resource "aws_db_subnet_group" "this" {
  name       = var.name
  subnet_ids = var.subnet_ids
}

resource "aws_security_group" "this" {
  name        = "${var.name}-database"
  description = "PostgreSQL from the cluster nodes"
  vpc_id      = var.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "nodes" {
  security_group_id            = aws_security_group.this.id
  referenced_security_group_id = var.client_sg_id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_db_parameter_group" "this" {
  name   = var.name
  family = "postgres17"
  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "aws_db_instance" "this" {
  identifier     = var.name
  engine         = "postgres"
  engine_version = "17"
  instance_class = "db.t4g.small"
  db_name        = "aperture"

  # The administrator's password lives in Secrets Manager and never in the
  # Terraform state. The gateway logs in with IAM and has no password.
  username                            = "postgres"
  manage_master_user_password         = true
  iam_database_authentication_enabled = true

  allocated_storage     = 20
  max_allocated_storage = 100
  storage_encrypted     = true

  multi_az                  = true
  publicly_accessible       = false
  db_subnet_group_name      = aws_db_subnet_group.this.name
  parameter_group_name      = aws_db_parameter_group.this.name
  vpc_security_group_ids    = [aws_security_group.this.id]
  backup_retention_period   = 14
  deletion_protection       = var.deletion_protection
  skip_final_snapshot       = !var.deletion_protection
  final_snapshot_identifier = "${var.name}-final"
}

output "endpoint" { value = aws_db_instance.this.endpoint }
output "resource_id" { value = aws_db_instance.this.resource_id }
output "name" { value = aws_db_instance.this.db_name }
output "user" { value = local.user }
output "admin_secret_arn" { value = aws_db_instance.this.master_user_secret[0].secret_arn }
