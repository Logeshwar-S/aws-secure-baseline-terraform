# Account-wide guardrails: password policy, S3 Block Public Access at the
# account level, EBS encryption and IMDSv2 by default, and MFA-gated roles
# for humans so nobody needs long-lived admin access keys.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
  max_password_age               = 90
}

resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}

resource "aws_ec2_instance_metadata_defaults" "imdsv2" {
  http_tokens                 = "required"
  http_put_response_hop_limit = 1
}

# ---------- MFA-gated roles ----------
data "aws_iam_policy_document" "assume_with_mfa" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = var.trusted_principal_arns
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["3600"]
    }
  }
}

resource "aws_iam_role" "security_audit" {
  name                 = "${var.name}-security-audit"
  description          = "Read-only security auditing. Requires MFA."
  assume_role_policy   = data.aws_iam_policy_document.assume_with_mfa.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "security_audit" {
  for_each   = toset(["SecurityAudit", "ReadOnlyAccess"])
  role       = aws_iam_role.security_audit.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/${each.value}"
}

# Permission boundary: even an admin role cannot disable the audit trail,
# GuardDuty, Config, or the log-deletion protections.
data "aws_iam_policy_document" "boundary" {
  #checkov:skip=CKV_AWS_1:a permission boundary is a ceiling, not a grant; the Allow * is intentional and paired with explicit Denies
  #checkov:skip=CKV_AWS_49:a permission boundary is a ceiling, not a grant; the Allow * is intentional and paired with explicit Denies
  #checkov:skip=CKV_AWS_356:a permission boundary is a ceiling, not a grant; the Allow * is intentional and paired with explicit Denies
  #checkov:skip=CKV_AWS_107:a permission boundary is a ceiling, not a grant; the Allow * is intentional and paired with explicit Denies
  #checkov:skip=CKV_AWS_108:a permission boundary is a ceiling, not a grant; the Allow * is intentional and paired with explicit Denies
  #checkov:skip=CKV_AWS_109:a permission boundary is a ceiling, not a grant; the Allow * is intentional and paired with explicit Denies
  #checkov:skip=CKV_AWS_110:a permission boundary is a ceiling, not a grant; the Allow * is intentional and paired with explicit Denies
  #checkov:skip=CKV_AWS_111:a permission boundary is a ceiling, not a grant; the Allow * is intentional and paired with explicit Denies
  statement {
    sid       = "AllowEverythingElse"
    actions   = ["*"]
    resources = ["*"]
  }
  statement {
    sid    = "ProtectSecurityTooling"
    effect = "Deny"
    actions = [
      "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail",
      "guardduty:DeleteDetector", "guardduty:UpdateDetector", "guardduty:DisassociateFromMasterAccount",
      "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder", "config:DeleteDeliveryChannel",
      "securityhub:DisableSecurityHub", "access-analyzer:DeleteAnalyzer",
      "s3:PutAccountPublicAccessBlock", "ec2:DisableEbsEncryptionByDefault",
      "kms:ScheduleKeyDeletion", "kms:DisableKey",
    ]
    resources = ["*"]
  }
  statement {
    sid       = "NoBoundaryEscape"
    effect    = "Deny"
    actions   = ["iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "boundary" {
  name        = "${var.name}-admin-boundary"
  description = "Permission boundary that protects security tooling from administrators"
  policy      = data.aws_iam_policy_document.boundary.json
}

resource "aws_iam_role" "admin" {
  name                 = "${var.name}-admin"
  description          = "Break-glass administrator. Requires MFA; bounded so it cannot blind security tooling."
  assume_role_policy   = data.aws_iam_policy_document.assume_with_mfa.json
  permissions_boundary = aws_iam_policy.boundary.arn
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AdministratorAccess"
}
