output "security_audit_role_arn" {
  value = aws_iam_role.security_audit.arn
}

output "admin_role_arn" {
  value = aws_iam_role.admin.arn
}

output "permission_boundary_arn" {
  value = aws_iam_policy.boundary.arn
}
