variable "name" { type = string }

# The default key policy leaves access to IAM. Only the gateway's role gets it.
resource "aws_kms_key" "credentials" {
  description             = "${var.name}: wraps the data keys of upstream credentials"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "credentials" {
  name          = "alias/${var.name}-credentials"
  target_key_id = aws_kms_key.credentials.key_id
}

output "key_arn" { value = aws_kms_key.credentials.arn }
