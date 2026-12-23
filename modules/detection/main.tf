# Threat detection and posture: GuardDuty, Security Hub (CIS + AWS FSBP),
# AWS Config with managed rules, IAM Access Analyzer, and an EventBridge rule
# that pages on high-severity GuardDuty findings.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

# ---------------- GuardDuty ----------------
resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:single-account baseline; in AWS Organizations enable via a delegated administrator instead
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "features" {
  for_each    = toset(["S3_DATA_EVENTS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS"])
  detector_id = aws_guardduty_detector.this.id
  name        = each.value
  status      = "ENABLED"
}

resource "aws_cloudwatch_event_rule" "guardduty_high" {
  name        = "${var.name}-guardduty-high-severity"
  description = "GuardDuty findings with severity >= ${var.guardduty_alert_min_severity}"
  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", var.guardduty_alert_min_severity] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_sns" {
  rule = aws_cloudwatch_event_rule.guardduty_high.name
  arn  = var.alerts_topic_arn
  input_transformer {
    input_paths = {
      severity = "$.detail.severity"
      type     = "$.detail.type"
      account  = "$.detail.accountId"
      region   = "$.detail.region"
      resource = "$.detail.resource.resourceType"
      id       = "$.detail.id"
    }
    input_template = "\"GuardDuty <severity> <type> on <resource> in <account>/<region>. Finding id: <id>\""
  }
}

# ---------------- Security Hub ----------------
resource "aws_securityhub_account" "this" {
  enable_default_standards = false
  auto_enable_controls     = true
}

resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:${local.partition}:securityhub:${var.region}::standards/cis-aws-foundations-benchmark/v/3.0.0"
  depends_on    = [aws_securityhub_account.this]
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:${local.partition}:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.this]
}

# ---------------- AWS Config ----------------
resource "aws_iam_role" "config" {
  name = "${var.name}-aws-config"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_iam_role_policy" "config_delivery" {
  name = "deliver-to-audit-bucket"
  role = aws_iam_role.config.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = "${var.log_bucket_arn}/config/AWSLogs/${local.account_id}/*"
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetBucketAcl"]
        Resource = var.log_bucket_arn
      },
      {
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = var.kms_key_arn
      }
    ]
  })
}

resource "aws_config_configuration_recorder" "this" {
  name     = "${var.name}-recorder"
  role_arn = aws_iam_role.config.arn
  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "this" {
  name           = "${var.name}-delivery"
  s3_bucket_name = var.log_bucket_name
  s3_key_prefix  = "config"
  s3_kms_key_arn = var.kms_key_arn
  sns_topic_arn  = var.alerts_topic_arn
  depends_on     = [aws_config_configuration_recorder.this]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.this]
}

locals {
  config_rules = {
    s3-bucket-public-read-prohibited           = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    s3-bucket-public-write-prohibited          = "S3_BUCKET_PUBLIC_WRITE_PROHIBITED"
    s3-bucket-ssl-requests-only                = "S3_BUCKET_SSL_REQUESTS_ONLY"
    restricted-ssh                             = "INCOMING_SSH_DISABLED"
    vpc-default-security-group-closed          = "VPC_DEFAULT_SECURITY_GROUP_CLOSED"
    ec2-imdsv2-check                           = "EC2_IMDSV2_CHECK"
    encrypted-volumes                          = "ENCRYPTED_VOLUMES"
    rds-instance-public-access-check           = "RDS_INSTANCE_PUBLIC_ACCESS_CHECK"
    rds-storage-encrypted                      = "RDS_STORAGE_ENCRYPTED"
    root-account-mfa-enabled                   = "ROOT_ACCOUNT_MFA_ENABLED"
    iam-root-access-key-check                  = "IAM_ROOT_ACCESS_KEY_CHECK"
    iam-user-mfa-enabled                       = "IAM_USER_MFA_ENABLED"
    iam-policy-no-statements-with-admin-access = "IAM_POLICY_NO_STATEMENTS_WITH_ADMIN_ACCESS"
    access-keys-rotated                        = "ACCESS_KEYS_ROTATED"
    cloudtrail-enabled                         = "CLOUD_TRAIL_ENABLED"
    cloud-trail-log-file-validation-enabled    = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED"
    guardduty-enabled-centralized              = "GUARDDUTY_ENABLED_CENTRALIZED"
    vpc-flow-logs-enabled                      = "VPC_FLOW_LOGS_ENABLED"
  }
}

resource "aws_config_config_rule" "managed" {
  for_each = local.config_rules
  name     = each.key
  source {
    owner             = "AWS"
    source_identifier = each.value
  }
  input_parameters = each.value == "ACCESS_KEYS_ROTATED" ? jsonencode({ maxAccessKeyAge = "90" }) : null
  depends_on       = [aws_config_configuration_recorder_status.this]
}

# ---------------- IAM Access Analyzer ----------------
resource "aws_accessanalyzer_analyzer" "external" {
  analyzer_name = "${var.name}-external-access"
  type          = "ACCOUNT"
}

resource "aws_accessanalyzer_analyzer" "unused" {
  analyzer_name = "${var.name}-unused-access"
  type          = "ACCOUNT_UNUSED_ACCESS"
  configuration {
    unused_access {
      unused_access_age = 90
    }
  }
}
