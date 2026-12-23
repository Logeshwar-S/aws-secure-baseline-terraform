variable "name" {
  type = string
}

variable "region" {
  type = string
}

variable "log_retention_days" {
  type    = number
  default = 365
}

variable "alert_emails" {
  description = "Email addresses subscribed to the security alert SNS topic."
  type        = list(string)
  default     = []
}

variable "log_admin_role_arns" {
  description = "Role ARNs (wildcards allowed) still permitted to delete audit logs. Everyone else is denied."
  type        = list(string)
}

variable "force_destroy" {
  description = "Allow terraform destroy to delete non-empty log buckets. Keep false outside labs."
  type        = bool
  default     = false
}
