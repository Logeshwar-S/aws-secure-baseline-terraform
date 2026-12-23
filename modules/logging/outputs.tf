output "kms_key_arn" {
  value = aws_kms_key.logs.arn
}

output "log_bucket_name" {
  value = aws_s3_bucket.logs.id
}

output "log_bucket_arn" {
  value = aws_s3_bucket.logs.arn
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "trail_arn" {
  value = aws_cloudtrail.this.arn
}
