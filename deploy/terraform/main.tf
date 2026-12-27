module "network" {
  source = "./modules/network"
  name   = var.name
}

module "cluster" {
  source             = "./modules/cluster"
  name               = var.name
  kubernetes_version = var.kubernetes_version
  vpc_id             = module.network.vpc_id
  subnet_ids         = module.network.private_subnet_ids
  api_access_cidrs   = var.api_access_cidrs
}

module "kms" {
  source = "./modules/kms"
  name   = var.name
}

module "database" {
  source              = "./modules/database"
  name                = var.name
  vpc_id              = module.network.vpc_id
  subnet_ids          = module.network.private_subnet_ids
  client_sg_id        = module.cluster.node_security_group_id
  deletion_protection = var.deletion_protection
}

module "irsa" {
  source               = "./modules/irsa"
  name                 = "${var.name}-gateway"
  oidc_provider_arn    = module.cluster.oidc_provider_arn
  oidc_provider        = module.cluster.oidc_provider
  service_account      = "${var.namespace}:${var.release}-gateway"
  kms_key_arn          = module.kms.key_arn
  database_resource_id = module.database.resource_id
  database_user        = module.database.user
}

module "dns" {
  source        = "./modules/dns"
  domain        = var.domain
  zone_name     = var.zone_name
  load_balancer = var.load_balancer
}
