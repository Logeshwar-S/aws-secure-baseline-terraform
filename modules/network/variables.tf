variable "name" {
  type = string
}

variable "region" {
  type = string
}

variable "cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "availability_zones" {
  description = "Availability Zone names to deploy subnets into, e.g. [\"us-east-1a\", \"us-east-1b\"]."
  type        = list(string)
  validation {
    condition     = length(var.availability_zones) >= 1 && length(var.availability_zones) <= 4
    error_message = "Provide between 1 and 4 availability zones."
  }
}

variable "enable_nat" {
  description = "Create a NAT gateway for private subnet egress (costs ~USD 32/month)."
  type        = bool
  default     = false
}

variable "kms_key_arn" {
  type = string
}

variable "log_retention_days" {
  type    = number
  default = 365
}
