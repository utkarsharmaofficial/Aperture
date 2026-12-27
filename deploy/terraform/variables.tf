variable "region" {
  description = "AWS region."
  type        = string
}

variable "name" {
  description = "Prefix for all resources."
  type        = string
  default     = "aperture"
}

variable "domain" {
  description = "Host name of the gateway, such as mcp.example.com."
  type        = string
}

variable "zone_name" {
  description = "Existing public Route53 zone that contains the domain."
  type        = string
}

variable "load_balancer" {
  description = "DNS name and zone ID of the ingress load balancer. Leave it out on the first apply, because the load balancer does not exist yet."
  type        = object({ dns_name = string, zone_id = string })
  default     = null
}

variable "kubernetes_version" {
  description = "EKS version. Check which versions AWS currently supports."
  type        = string
  default     = "1.35"
}

variable "api_access_cidrs" {
  description = "Networks that may reach the Kubernetes API from outside the VPC. Empty keeps the API private."
  type        = list(string)
  default     = []
}

variable "namespace" {
  description = "Kubernetes namespace of the Helm release."
  type        = string
  default     = "aperture"
}

variable "release" {
  description = "Name of the Helm release. The gateway's service account is <release>-gateway."
  type        = string
  default     = "aperture"
}

variable "deletion_protection" {
  description = "Protect the database from deletion."
  type        = bool
  default     = true
}
