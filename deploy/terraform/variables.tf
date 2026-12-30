variable "name_prefix" {
  description = "Resource name prefix (e.g. aegis-sre-prod)."
  type        = string
  default     = "aegis-sre"
}

variable "environment" {
  description = "Deployment environment label."
  type        = string
  default     = "prod"
}

variable "eks_oidc_provider_arn" {
  description = "IAM ARN of the EKS cluster OIDC provider for IRSA."
  type        = string
}

variable "eks_oidc_provider_url" {
  description = "OIDC issuer URL without https:// scheme."
  type        = string
}

variable "kubernetes_namespace" {
  description = "Kubernetes namespace running AegisSRE."
  type        = string
  default     = "aegis-sre"
}

variable "kubernetes_service_account" {
  description = "Kubernetes ServiceAccount bound to the IRSA role."
  type        = string
  default     = "aegis-sre"
}

variable "audit_retention_days" {
  description = "Retention period in days for immutable WORM audit logs in S3."
  type        = number
  default     = 365
}

variable "tags" {
  description = "Common tags applied to all AWS resources."
  type        = map(string)
  default = {
    ManagedBy = "terraform"
    Project   = "aegis-sre"
  }
}
