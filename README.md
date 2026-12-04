# AWS Threat Detection, Monitoring, Incident Response & Forensics

Terraform root module for a single AWS account in `us-east-1` by default. All root-level `.tf` files are evaluated together; the `week1.tf` file remains an organizational placeholder because Week 1 resources are split into focused files.

## Included architecture

- VPC with two public and two private subnets across at least two Availability Zones, plus a hardened default security group with no ingress or egress rules.
- Internet Gateway and public routing.
- Optional single-AZ NAT Gateway for private-subnet outbound connectivity.
- Central S3 log bucket for CloudTrail and AWS Config, plus dedicated S3 access-log and ALB access-log buckets.
- Multi-Region account-level CloudTrail management events, CloudWatch Logs metric filters/alarms, and SNS notifications.
- Athena workgroup and Glue table with partition projection for CloudTrail log paths.
- Optional AWS Config recorder and managed security rules.
- Optional GuardDuty, Security Hub, Detective, Inspector, and Macie.
- Week 3 incident-response lab resources: isolation security group, quarantine NACL (not associated automatically), IAM containment policy, simulation bucket, evidence bucket, and optional EC2 lab/workstation.
- Week 4 EventBridge/Lambda/SNS finding notification workflow and SSM human-approval Automation document.
- Optional sample web application stack: public ALB, private Amazon Linux 2023/Nginx EC2 targets, health checks, security-group-to-security-group access, and ALB access logging to the existing ELB logs bucket.

## Cost and safety defaults

The default configuration avoids optional usage-based services and compute:
- NAT Gateway is disabled by default. NAT Gateway hourly and data-processing charges apply when enabled.
- The sample ALB + application EC2 stack is disabled by default. ALB hours/LCUs, EC2, EBS, NAT, and data transfer can incur charges.
- Week 3 EC2 lab and forensic workstation are disabled by default.
- GuardDuty, Security Hub, Detective, Inspector, Macie, AWS Config, VPC Flow Logs, S3 server access logging, and S3 object-level CloudTrail data events are disabled by default.
- CloudTrail account-level multi-Region management events remain enabled.
- S3 log retention defaults to 30 days; CloudWatch log retention defaults to 7 days.
- S3 buckets remain private. The Week 3 “public S3” scenario is deliberately private by default; do not disable Public Access Block on a real bucket to demonstrate exposure.
- The quarantine NACL is created but is not associated with a subnet. Association can interrupt every resource in the selected subnet and must be an incident-approved action.
- The Week 3 IAM deny-all policy is created for an approved containment exercise but is not attached automatically.
- No automatic destructive containment is performed by the Week 4 workflow.

Free Tier eligibility and allowances depend on account age, plan, Region, service, and usage. These defaults reduce avoidable costs but do not guarantee a zero bill. Review AWS pricing and the Billing console before enabling features or applying changes.

## Optional feature flags

Set only features you intend to test in your local, uncommitted `terraform.tfvars`:

| Variable | Purpose |
|---|---|
| `enable_nat_gateway = true` | Private subnet outbound internet access; required for the sample application and Week 3 EC2 instances unless you separately build the required VPC endpoints |
| `enable_application_stack = true` | Deploy public ALB and private sample Nginx EC2 target |
| `alb_ingress_cidrs = ["YOUR_PUBLIC_IP/32"]` | Restrict ALB client ingress; required when the application stack is enabled |
| `alb_certificate_arn = "arn:..."` | Optional ACM certificate in the same Region; when supplied, HTTP redirects to HTTPS |
| `enable_cloudtrail_s3_data_events = true` | Billable S3 object-level CloudTrail data events for the application, Week 3 simulation, and forensic evidence buckets |
| `enable_aws_config = true` | AWS Config recorder, delivery channel, and Week 2 managed rules; required when Security Hub standards are enabled |
| `enable_week2_guardduty = true` | GuardDuty |
| `enable_week2_securityhub = true` | Security Hub standards and Week 4 finding event rules |
| `enable_week2_detective = true` | Detective |
| `enable_week2_inspector = true` | Inspector |
| `enable_week2_macie = true` | Macie |
| `enable_vpc_flow_logs = true` | VPC Flow Logs for the VPC created by this module |
| `enable_s3_server_access_logging = true` | S3 server access logging |
| `enable_week3_lab_ec2 = true` | Week 3 simulated compromised EC2 instance |
| `enable_week3_forensic_workstation = true` | Week 3 forensic workstation |

`week3_subnet_id` can be left empty to use the first private subnet created by this module. If supplied, it must identify a subnet in this module's VPC.

The sample ALB is HTTP-only when no ACM certificate ARN is supplied. Use an ACM certificate and the HTTPS listener for real deployments; do not send sensitive credentials or data over the HTTP-only lab listener.

## Notifications

Set `alert_email` in your local `terraform.tfvars` to create email subscriptions. AWS SNS sends a confirmation email; the subscription does not deliver notifications until the recipient confirms it.

## Deploy and validate

```bash
terraform fmt -recursive
terraform init
terraform validate
terraform plan
```

Review the entire plan, expected monthly cost, Region/account, CIDR ranges, and IAM changes before applying. Do not run `terraform apply` unless the team leader explicitly approves the reviewed plan. Before the first apply, inventory existing AWS resources to avoid Terraform attempting to recreate resources that already exist outside the state.

The S3 backend configuration is intentionally retained in `backend.tf`. Do not change its bucket, key, Region, profile, encryption, or state-lock settings as part of routine feature work.

## Operational limitations

- CloudTrail is an account-level trail, not an AWS Organizations trail.
- CloudTrail S3 data events cover only the sample application data bucket when enabled.
- The ALB/application stack is a lab example, not a production-ready application deployment. Add WAF, TLS certificate lifecycle, autoscaling, patching, deployment automation, and application-specific controls before production use.
- The sample private EC2 application and Week 3 EC2 instances require SSM endpoint connectivity. This configuration requires NAT when those instances are enabled; it does not currently create VPC endpoints. If you replace NAT with endpoints, implement the complete endpoint set, update the NAT validation, and validate endpoint security-group rules first.
- A single NAT Gateway in the first public subnet is a cost-conscious lab topology, not a highly available production egress design.
- The forensic evidence bucket uses versioning and SSE-S3; for regulated evidence retention, evaluate S3 Object Lock and a dedicated KMS key with an approved retention/legal-hold policy.
- Athena queries incur charges based on data scanned. Use partition filters (`region`, `year`, `month`, `day`) when querying CloudTrail data.
- ALB access logs are delivered to the existing ELB logs bucket. That bucket receives no ALB logs while the application stack is disabled.
