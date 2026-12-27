output "helm_values" {
  description = "Values for the Helm chart. Add the issuer."
  value = yamlencode({
    publicUrl = "https://${var.domain}"
    kmsKeyId  = module.kms.key_arn
    awsRegion = var.region
    database = {
      url     = "postgres://${module.database.user}@${module.database.endpoint}/${module.database.name}?sslmode=verify-full&sslrootcert=/etc/ssl/rds-global-bundle.pem"
      iamAuth = true
    }
    gateway = { serviceAccount = { annotations = { "eks.amazonaws.com/role-arn" = module.irsa.role_arn } } }
    ingress = {
      enabled = true
      annotations = {
        "alb.ingress.kubernetes.io/scheme"           = "internet-facing"
        "alb.ingress.kubernetes.io/target-type"      = "ip"
        "alb.ingress.kubernetes.io/listen-ports"     = "[{\"HTTPS\":443}]"
        "alb.ingress.kubernetes.io/certificate-arn"  = module.dns.certificate_arn
        "alb.ingress.kubernetes.io/healthcheck-path" = "/readyz"
        # Tool calls may stream for up to five minutes.
        "alb.ingress.kubernetes.io/load-balancer-attributes" = "idle_timeout.timeout_seconds=360"
      }
    }
  })
}

output "cluster_name" {
  value = module.cluster.name
}

output "database_admin_secret_arn" {
  description = "Secrets Manager secret of the database administrator. It is needed once, to create the gateway's user."
  value       = module.database.admin_secret_arn
}
