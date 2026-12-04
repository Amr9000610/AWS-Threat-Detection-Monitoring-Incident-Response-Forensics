# Change Log — Project Completion Pass

This is a separate working copy of the uploaded repository. The original archive is unchanged.

## Implemented

- Added an opt-in Application Load Balancer stack with a target group, health checks, HTTP listener, optional ACM-backed HTTPS listener, and ALB access logging to the existing ELB logs bucket.
- Added a sample Nginx application on private EC2 instances across the private subnets, with SSM instance profiles, IMDSv2, and encrypted gp3 root volumes.
- Restricted application ingress to the ALB security group; restricted ALB egress to the private subnet CIDRs and application port.
- Made the NAT Gateway optional to avoid a default hourly charge; the module requires it when its private EC2 workloads are enabled.
- Closed the VPC default security group and made Week 3 isolation egress explicitly empty.
- Corrected VPC Flow Logs to always target the VPC created by this root module, removed the unused external `vpc_id` input, and scoped its CloudWatch Logs permissions.
- Added source-account/source-ARN conditions to CloudTrail and VPC Flow Logs service-role trust policies.
- Required AWS Config when Security Hub standards are enabled and upgraded the CIS Foundations Benchmark subscription to v5.0.0.
- Added CloudWatch detections for root-account activity and CloudTrail configuration changes.
- Expanded optional CloudTrail S3 data-event coverage to the application, Week 3 simulation, and forensic evidence buckets.
- Added Athena/Glue partition projection for CloudTrail's region/year/month/day S3 layout.
- Added dependency ordering for Week 3 SSM instances and Week 4 EventBridge-to-Lambda permissions.
- Added validation for subnet/AZ list alignment, IPv4 CIDRs, retention settings, ALB ingress CIDRs, and project naming.
- Updated README deployment, cost, feature-flag, and operational guidance.

## Intentionally preserved

- `backend.tf` is byte-for-byte identical to the uploaded source.
- `s3_central.tf`, `s3_access_logs.tf`, and `elb_logs.tf` are unchanged.
- The existing S3 bucket names, lifecycle settings, encryption settings, and access-log design remain as uploaded.

## Validation limitations

Terraform CLI, OpenTofu, TFLint, and Checkov were not available in the editing environment. Static checks confirmed balanced HCL delimiters, no duplicate resource/data/output/variable declarations, no undeclared `var.*` references, and no undeclared assignments in `terraform.tfvars`. These checks are not a substitute for Terraform's parser, provider schema validation, or an AWS-backed plan.

Run the following locally before any apply:

```bash
terraform fmt -recursive
terraform init
terraform validate
terraform plan
```

Review the plan and expected charges. Do not apply until the plan is approved.
