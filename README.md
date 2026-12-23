# AWS secure baseline (Terraform)

![iac-security](https://github.com/Logeshwar-S/aws-secure-baseline-terraform/actions/workflows/ci.yml/badge.svg)

Terraform modules that take a fresh AWS account to a hardened, auditable
baseline aligned with the **CIS AWS Foundations Benchmark** and **AWS
Foundational Security Best Practices**. Every push is gated by
`terraform validate`, **Checkov** and **Trivy**: the code passes 212 Checkov
checks, and each intentional exception is documented inline with its reason.

## What it builds

```mermaid
flowchart LR
  subgraph Identity["identity module"]
    PP[Password policy 14+ chars]
    BPA[Account S3 Block Public Access]
    EBS[EBS encryption + IMDSv2 by default]
    ROLES[MFA-gated admin & audit roles<br/>+ permission boundary]
  end
  subgraph Logging["logging module"]
    CT[Multi-region CloudTrail<br/>log validation, KMS]
    S3[(Audit log bucket<br/>KMS, versioned, TLS-only,<br/>deny-delete, lifecycle)]
    CWL[CloudWatch Logs]
    CIS[8 CIS 4.x metric alarms]
    SNS[[SNS security-alerts]]
  end
  subgraph Detection["detection module"]
    GD[GuardDuty + S3/EBS/RDS/Lambda]
    SH[Security Hub<br/>CIS 3.0 + FSBP]
    CFG[AWS Config + 18 rules]
    AA[IAM Access Analyzer<br/>external + unused]
  end
  subgraph Network["network module"]
    VPC[VPC: public / private / isolated]
    FL[Flow logs ALL traffic]
    EP[S3 gateway endpoint]
  end
  CT --> S3
  CT --> CWL --> CIS --> SNS
  GD -- "severity >= 7 (EventBridge)" --> SNS
  CFG --> S3
  FL --> CWL
```

| Module | Controls |
|---|---|
| `identity` | Strict password policy (CIS 1.8-1.9), account-level S3 Block Public Access (2.1.4), EBS default encryption (2.2.1), IMDSv2 required by default (5.6), MFA-only role assumption with a 1-hour MFA age, and a **permission boundary** that stops even the admin role from stopping CloudTrail, GuardDuty or Config, or deleting KMS keys |
| `logging` | Customer-managed KMS key with rotation; multi-region CloudTrail with log-file validation, S3 data events and CloudWatch delivery (3.1-3.5); log bucket with KMS, versioning, TLS-only, access logging, Glacier lifecycle and an explicit **Deny on log deletion** except for a named log-admin role; 8 metric-filter alarms (root usage, unauthorized API calls, console login without MFA, IAM/CloudTrail/KMS/S3-policy/security-group changes) |
| `detection` | GuardDuty with S3, EBS-malware, RDS and Lambda protection; EventBridge routing of High/Critical findings to SNS; Security Hub with CIS v3.0 and FSBP; AWS Config recorder and 18 managed rules; IAM Access Analyzer for external and unused access |
| `network` | 3-tier VPC across 2 AZs; isolated subnets with no internet route; closed default security group (5.4); no public IPs on launch; VPC flow logs for ALL traffic to encrypted CloudWatch Logs (3.7); S3 gateway endpoint |

## Deploy

> Use a dedicated sandbox account. GuardDuty, Security Hub and Config are
> billed per usage. A quiet lab account typically runs a few USD a month, and
> the optional NAT gateway (`enable_nat = true`) adds about USD 32/month.

```bash
cd environments/dev
cp terraform.tfvars.example terraform.tfvars   # set alert_emails etc.
terraform init
terraform plan -out tfplan
terraform apply tfplan
# confirm the SNS subscription email, then test an alarm:
aws guardduty create-sample-findings --detector-id $(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
```

Tear down with `terraform destroy`. Set `lab_mode = true` first if the log
buckets are not empty.

## Validate locally

```bash
terraform fmt -recursive -check
(cd environments/dev && terraform init -backend=false && terraform validate)
checkov -d . --framework terraform --compact
trivy config .
```

## Design decisions

- **Separation of duties for logs.** The log bucket denies `DeleteObject` to
  every principal except a dedicated `*-log-admin` role, so a compromised admin
  cannot erase their tracks. The permission boundary also blocks
  `cloudtrail:StopLogging`.
- **No long-lived human credentials.** Humans assume `*-admin` or
  `*-security-audit` roles with MFA. Sessions expire after one hour.
- **Defense in depth on S3.** Block Public Access is set at both account and
  bucket level, bucket policies require TLS, and Config continuously
  re-checks both.
- **Checkov exceptions are explicit.** Each `#checkov:skip` states why, for
  example that S3 access-log targets cannot use SSE-KMS, or that a KMS key
  policy's `Resource "*"` refers to the key itself.

## Next steps

- Organization-wide version: delegated admin for GuardDuty, Security Hub and
  Config, plus SCPs
- Cross-region replication of the audit bucket to a separate log-archive account
- Automated remediation: see
  [aws-guardduty-auto-remediation](https://github.com/Logeshwar-S/aws-guardduty-auto-remediation)

## License

MIT
