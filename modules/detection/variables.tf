variable "name" {
  type = string
}

variable "region" {
  type = string
}

variable "alerts_topic_arn" {
  type = string
}

variable "log_bucket_name" {
  type = string
}

variable "log_bucket_arn" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "guardduty_alert_min_severity" {
  description = "Minimum GuardDuty severity (1-10) that triggers an alert. 7 = High."
  type        = number
  default     = 7
}
