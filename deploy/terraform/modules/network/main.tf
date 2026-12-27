variable "name" { type = string }

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  cidr  = "10.40.0.0/16"
  zones = slice(data.aws_availability_zones.available.names, 0, 3)
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "6.9.0"

  name            = var.name
  cidr            = local.cidr
  azs             = local.zones
  private_subnets = [for i in range(3) : cidrsubnet(local.cidr, 4, i)]
  public_subnets  = [for i in range(3) : cidrsubnet(local.cidr, 8, 240 + i)]

  enable_nat_gateway     = true
  one_nat_gateway_per_az = true

  # The load balancer controller finds its subnets by these tags.
  public_subnet_tags  = { "kubernetes.io/role/elb" = 1 }
  private_subnet_tags = { "kubernetes.io/role/internal-elb" = 1 }
}

output "vpc_id" { value = module.vpc.vpc_id }
output "private_subnet_ids" { value = module.vpc.private_subnets }
