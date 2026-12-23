variable "name" {
  type = string
}

variable "trusted_principal_arns" {
  description = "Principals (users, an SSO role, or the account root) allowed to assume the human roles with MFA."
  type        = list(string)
}
