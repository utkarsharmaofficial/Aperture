variable "name" { type = string }
variable "oidc_provider_arn" { type = string }
variable "oidc_provider" { type = string }
variable "service_account" {
  description = "<namespace>:<name>"
  type        = string
}
variable "kms_key_arn" { type = string }
variable "database_resource_id" { type = string }
variable "database_user" { type = string }

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

resource "aws_iam_role" "this" {
  name = var.name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = var.oidc_provider_arn }
      # Exactly one service account may use the role.
      Condition = { StringEquals = {
        "${var.oidc_provider}:sub" = "system:serviceaccount:${var.service_account}"
        "${var.oidc_provider}:aud" = "sts.amazonaws.com"
      } }
    }]
  })
}

resource "aws_iam_role_policy" "this" {
  name = "gateway"
  role = aws_iam_role.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = var.kms_key_arn
        # The key works only for requests that name an upstream server.
        Condition = { "ForAnyValue:StringEquals" = { "kms:EncryptionContextKeys" = ["aperture:server"] } }
      },
      {
        Effect = "Allow"
        Action = "rds-db:connect"
        Resource = join(":", [
          "arn", data.aws_partition.current.partition, "rds-db", data.aws_region.current.region,
          data.aws_caller_identity.current.account_id, "dbuser", "${var.database_resource_id}/${var.database_user}",
        ])
      },
    ]
  })
}

output "role_arn" { value = aws_iam_role.this.arn }
