# Runs without an AWS account: every provider call is mocked.
mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-south-1" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
}

run "database_is_private_and_encrypted" {
  command = plan
  module {
    source = "./modules/database"
  }
  variables {
    name                = "t"
    vpc_id              = "vpc-1"
    subnet_ids          = ["subnet-1", "subnet-2"]
    client_sg_id        = "sg-1"
    deletion_protection = true
  }
  assert {
    condition     = !aws_db_instance.this.publicly_accessible && aws_db_instance.this.storage_encrypted
    error_message = "The database must be private and encrypted."
  }
  assert {
    condition     = aws_db_instance.this.iam_database_authentication_enabled && aws_db_instance.this.manage_master_user_password
    error_message = "No database password may be managed by hand."
  }
  assert {
    condition     = !aws_db_instance.this.skip_final_snapshot
    error_message = "A protected database needs a final snapshot."
  }
}

run "role_is_limited_to_one_service_account" {
  command = plan
  module {
    source = "./modules/irsa"
  }
  variables {
    name                 = "t"
    oidc_provider_arn    = "arn:aws:iam::123456789012:oidc-provider/oidc.example"
    oidc_provider        = "oidc.example"
    service_account      = "aperture:aperture-gateway"
    kms_key_arn          = "arn:aws:kms:ap-south-1:123456789012:key/k"
    database_resource_id = "db-ABC"
    database_user        = "aperture"
  }
  assert {
    condition     = jsondecode(aws_iam_role.this.assume_role_policy).Statement[0].Condition.StringEquals["oidc.example:sub"] == "system:serviceaccount:aperture:aperture-gateway"
    error_message = "Only the gateway's service account may assume the role."
  }
  assert {
    condition     = alltrue([for s in jsondecode(aws_iam_role_policy.this.policy).Statement : !strcontains(jsonencode(s.Resource), "*") && !strcontains(jsonencode(s.Action), "*")])
    error_message = "The policy must not contain wildcards."
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.this.policy).Statement[1].Resource == "arn:aws:rds-db:ap-south-1:123456789012:dbuser:db-ABC/aperture"
    error_message = "Wrong database user ARN."
  }
}
