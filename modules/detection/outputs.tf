output "guardduty_detector_id" {
  value = aws_guardduty_detector.this.id
}

output "config_rule_names" {
  value = keys(aws_config_config_rule.managed)
}
