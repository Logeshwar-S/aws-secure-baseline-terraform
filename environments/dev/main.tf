terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # Recommended: remote state with locking. Create the bucket once, then uncomment.
  # backend "s3" {
  #   bucket       = "<your-tfstate-bucket>"
  #   key          = "secure-baseline/dev.tfstate"
  #   region       = "us-east-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project     = "secure-baseline"
      Environment = "dev"
      ManagedBy   = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_root = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
}

module "logging" {
  source              = "../../modules/logging"
  name                = var.name
  region              = var.region
  alert_emails        = var.alert_emails
  log_retention_days  = var.log_retention_days
  log_admin_role_arns = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${var.name}-log-admin"]
  force_destroy       = var.lab_mode
}

module "network" {
  source             = "../../modules/network"
  name               = var.name
  region             = var.region
  cidr               = var.vpc_cidr
  availability_zones = var.availability_zones
  enable_nat         = var.enable_nat
  kms_key_arn        = module.logging.kms_key_arn
}

module "detection" {
  source           = "../../modules/detection"
  name             = var.name
  region           = var.region
  alerts_topic_arn = module.logging.alerts_topic_arn
  log_bucket_name  = module.logging.log_bucket_name
  log_bucket_arn   = module.logging.log_bucket_arn
  kms_key_arn      = module.logging.kms_key_arn
}

module "identity" {
  source                 = "../../modules/identity"
  name                   = var.name
  trusted_principal_arns = length(var.trusted_principal_arns) > 0 ? var.trusted_principal_arns : [local.account_root]
}
