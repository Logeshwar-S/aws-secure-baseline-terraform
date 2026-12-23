output "vpc_id" {
  value = module.network.vpc_id
}

output "private_subnet_ids" {
  value = module.network.private_subnet_ids
}

output "audit_log_bucket" {
  value = module.logging.log_bucket_name
}

output "security_alerts_topic" {
  value = module.logging.alerts_topic_arn
}

output "security_audit_role_arn" {
  value = module.identity.security_audit_role_arn
}

output "admin_role_arn" {
  value = module.identity.admin_role_arn
}
