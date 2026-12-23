variable "name" {
  description = "Prefix for every resource name."
  type        = string
  default     = "baseline"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "availability_zones" {
  description = "Must belong to var.region."
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b"]
}

variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "enable_nat" {
  type    = bool
  default = false
}

variable "alert_emails" {
  type    = list(string)
  default = []
}

variable "log_retention_days" {
  type    = number
  default = 365
}

variable "trusted_principal_arns" {
  description = "Who may assume the MFA-gated roles. Defaults to the account root (i.e. IAM policies in this account decide)."
  type        = list(string)
  default     = []
}

variable "lab_mode" {
  description = "true lets terraform destroy remove non-empty log buckets. Use only in throwaway lab accounts."
  type        = bool
  default     = false
}
