# ============================================================
# WEEK 3 - Cloud Incident Response & Forensics
# Owner: Mostafa
# Reuses shared infrastructure, variables, and locals from Week 1 & Week 2.
# ============================================================

# ------------------------------------------------------------
# Data Sources & Locals
# ------------------------------------------------------------

data "aws_subnet" "week3_target" {
  count = (
    var.enable_week3_lab_ec2 ||
    var.enable_week3_forensic_workstation
  ) && var.week3_subnet_id != "" ? 1 : 0

  id = var.week3_subnet_id
}

data "aws_ami" "week3_al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023*-x86_64"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

locals {
  week3_vpc_id = aws_vpc.main.id

  week3_subnet_id = (
    var.week3_subnet_id != ""
    ? var.week3_subnet_id
    : aws_subnet.private[0].id
  )

  week3_evidence_bucket_name = "${var.project_name}-ir-evidence-${local.suffix}"
  week3_sim_s3_bucket_name   = "${var.project_name}-ir-sim-public-${local.suffix}"
}

# ------------------------------------------------------------
# 1. Network Containment Resources
# ------------------------------------------------------------

resource "aws_security_group" "week3_lab_ec2" {
  name                   = "${var.project_name}-ir-lab-ec2-sg"
  description            = "Lab SG for simulated compromised EC2 instance (SSM outbound only)"
  vpc_id                 = local.week3_vpc_id
  revoke_rules_on_delete = true

  egress {
    description = "Allow outbound HTTPS for AWS SSM Agent"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "${var.project_name}-ir-lab-ec2-sg"
    Environment = var.environment
    Week        = "week-3"
    Owner       = "mostafa"
    Purpose     = "ir-simulation"
  }
}

resource "aws_security_group" "week3_ir_isolation" {
  name                   = "${var.project_name}-ir-isolation-sg"
  description            = "Quarantine SG for compromised EC2 instances"
  vpc_id                 = local.week3_vpc_id
  revoke_rules_on_delete = true
  egress                 = []

  tags = {
    Name        = "${var.project_name}-ir-isolation-sg"
    Environment = var.environment
    Week        = "week-3"
    Owner       = "mostafa"
    Purpose     = "incident-response-containment"
  }
}

resource "aws_security_group" "week3_forensic_workstation" {
  name                   = "${var.project_name}-ir-forensic-workstation-sg"
  description            = "Restricted SG for forensic workstation"
  vpc_id                 = local.week3_vpc_id
  revoke_rules_on_delete = true

  egress {
    description = "Allow outbound HTTPS for SSM and S3 evidence preservation"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "${var.project_name}-ir-forensic-workstation-sg"
    Environment = var.environment
    Week        = "week-3"
    Owner       = "mostafa"
    Purpose     = "forensic-investigation"
  }
}

resource "aws_network_acl" "week3_quarantine" {
  vpc_id = local.week3_vpc_id

  tags = {
    Name        = "${var.project_name}-ir-quarantine-nacl"
    Environment = var.environment
    Week        = "week-3"
    Owner       = "mostafa"
    Purpose     = "emergency-subnet-isolation"
  }
}

resource "aws_network_acl_rule" "week3_quarantine_deny_ingress" {
  network_acl_id = aws_network_acl.week3_quarantine.id
  rule_number    = 100
  egress         = false
  protocol       = "-1"
  rule_action    = "deny"
  cidr_block     = "0.0.0.0/0"
}

resource "aws_network_acl_rule" "week3_quarantine_deny_egress" {
  network_acl_id = aws_network_acl.week3_quarantine.id
  rule_number    = 100
  egress         = true
  protocol       = "-1"
  rule_action    = "deny"
  cidr_block     = "0.0.0.0/0"
}

# ------------------------------------------------------------
# 2. Scenario 1: Compromised EC2 Simulation Lab Instance
# ------------------------------------------------------------

variable "enable_week3_lab_ec2" {
  description = "Opt in to creating the billable Week 3 EC2 lab instance."
  type        = bool
  default     = false
}

variable "enable_week3_forensic_workstation" {
  description = "Opt in to creating the billable forensic workstation EC2 instance."
  type        = bool
  default     = false
}

resource "aws_iam_role" "week3_lab_ec2" {
  count = var.enable_week3_lab_ec2 ? 1 : 0
  name  = "${var.project_name}-ir-lab-ec2-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "week3_lab_ec2_ssm" {
  count      = var.enable_week3_lab_ec2 ? 1 : 0
  role       = aws_iam_role.week3_lab_ec2[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "week3_lab_ec2" {
  count = var.enable_week3_lab_ec2 ? 1 : 0
  name  = "${var.project_name}-ir-lab-ec2-profile"
  role  = aws_iam_role.week3_lab_ec2[0].name
}

resource "aws_instance" "week3_lab_target" {
  count                       = var.enable_week3_lab_ec2 ? 1 : 0
  ami                         = data.aws_ami.week3_al2023.id
  instance_type               = "t3.micro"
  subnet_id                   = local.week3_subnet_id
  vpc_security_group_ids      = [aws_security_group.week3_lab_ec2.id]
  iam_instance_profile        = aws_iam_instance_profile.week3_lab_ec2[0].name
  associate_public_ip_address = false

  lifecycle {
    precondition {
      condition = var.week3_subnet_id == "" ? true : (
        data.aws_subnet.week3_target[0].vpc_id == local.week3_vpc_id &&
        !data.aws_subnet.week3_target[0].map_public_ip_on_launch
      )

      error_message = "week3_subnet_id must be a private subnet in the VPC created by this module."
    }
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 8
    encrypted             = true
    delete_on_termination = true
  }

  depends_on = [
    aws_iam_role_policy_attachment.week3_lab_ec2_ssm,
    aws_route.private_nat
  ]

  tags = {
    Name        = "${var.project_name}-ir-lab-ec2"
    Environment = var.environment
    Week        = "week-3"
    Owner       = "mostafa"
    Purpose     = "compromised-ec2-simulation"
  }
}

# ------------------------------------------------------------
# 3. Scenario 2: IAM Access Key Simulation
# ------------------------------------------------------------

resource "aws_iam_user" "week3_sim_user" {
  name = "${var.project_name}-ir-lab-user"
  path = "/ir-lab/"

  tags = {
    Name        = "${var.project_name}-ir-lab-user"
    Project     = var.project_name
    Environment = var.environment
    Week        = "week-3"
    Owner       = "mostafa"
    Purpose     = "exposed-keys-simulation"
  }
}

resource "aws_iam_user_policy" "week3_sim_user_minimal" {
  name = "${var.project_name}-ir-lab-user-minimal"
  user = aws_iam_user.week3_sim_user.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowMinimalLabReadOnly"
        Effect   = "Allow"
        Action   = ["sts:GetCallerIdentity", "s3:ListAllMyBuckets"]
        Resource = "*"
      }
    ]
  })
}

# This policy is created for emergency use only.
# It is NOT attached to the lab user.
resource "aws_iam_policy" "week3_ir_quarantine_deny" {
  name        = "${var.project_name}-ir-quarantine-deny-all"
  description = "Explicit Deny-All policy for compromised IAM identities"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "IncidentResponseDenyAll"
        Effect   = "Deny"
        Action   = "*"
        Resource = "*"
      }
    ]
  })

  tags = {
    Name        = "${var.project_name}-ir-quarantine-deny-all"
    Environment = var.environment
    Week        = "week-3"
    Owner       = "mostafa"
    Purpose     = "iam-containment"
  }
}

# ------------------------------------------------------------
# 4. Scenario 3: Public S3 Bucket Simulation
# ------------------------------------------------------------

resource "aws_s3_bucket" "week3_sim_public" {
  bucket        = local.week3_sim_s3_bucket_name
  force_destroy = false

  tags = {
    Name        = local.week3_sim_s3_bucket_name
    Environment = var.environment
    Week        = "week-3"
    Owner       = "mostafa"
    Purpose     = "public-s3-simulation"
  }
}

resource "aws_s3_bucket_public_access_block" "week3_sim_public" {
  bucket = aws_s3_bucket.week3_sim_public.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "week3_sim_public" {
  bucket = aws_s3_bucket.week3_sim_public.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_logging" "week3_sim_public" {
  count         = var.enable_s3_server_access_logging ? 1 : 0
  bucket        = aws_s3_bucket.week3_sim_public.id
  target_bucket = aws_s3_bucket.s3_access_logs.id
  target_prefix = "s3-access-ir-sim/"

  depends_on = [
    aws_s3_bucket_acl.s3_access_logs
  ]
}

# ------------------------------------------------------------
# 5. Forensics & Chain of Custody
# ------------------------------------------------------------

resource "aws_s3_bucket" "week3_forensic_evidence" {
  bucket        = local.week3_evidence_bucket_name
  force_destroy = false

  tags = {
    Name        = local.week3_evidence_bucket_name
    Environment = var.environment
    Week        = "week-3"
    Owner       = "mostafa"
    Purpose     = "forensic-evidence-preservation"
  }
}

resource "aws_s3_bucket_public_access_block" "week3_forensic_evidence" {
  bucket = aws_s3_bucket.week3_forensic_evidence.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "week3_forensic_evidence" {
  bucket = aws_s3_bucket.week3_forensic_evidence.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "week3_forensic_evidence" {
  bucket = aws_s3_bucket.week3_forensic_evidence.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_iam_role" "week3_forensic_investigator" {
  name = "${var.project_name}-ir-forensic-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_instance_profile" "week3_forensic_investigator" {
  name = "${var.project_name}-ir-forensic-profile"
  role = aws_iam_role.week3_forensic_investigator.name
}

resource "aws_iam_role_policy_attachment" "week3_forensic_investigator_ssm" {
  role       = aws_iam_role.week3_forensic_investigator.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "week3_forensic_investigator" {
  name = "${var.project_name}-ir-forensic-policy"
  role = aws_iam_role.week3_forensic_investigator.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "PreserveEvidenceToS3"
        Effect = "Allow"

        Action = [
          "s3:PutObject",
          "s3:GetObject"
        ]

        Resource = [
          "${aws_s3_bucket.week3_forensic_evidence.arn}/*"
        ]
      },
      {
        Sid      = "ListEvidenceBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = aws_s3_bucket.week3_forensic_evidence.arn
      },
      {
        Sid    = "CreateForensicSnapshots"
        Effect = "Allow"

        Action = [
          "ec2:CreateSnapshot",
          "ec2:CreateTags",
          "ec2:DescribeInstances",
          "ec2:DescribeVolumes",
          "ec2:DescribeSnapshots"
        ]

        Resource = "*"
      }
    ]
  })
}

# ------------------------------------------------------------
# 6. Forensic Workstation EC2 Instance
# ------------------------------------------------------------

resource "aws_instance" "week3_forensic_workstation" {
  count = var.enable_week3_forensic_workstation ? 1 : 0

  ami           = data.aws_ami.week3_al2023.id
  instance_type = "t3.medium"
  subnet_id     = local.week3_subnet_id

  vpc_security_group_ids = [
    aws_security_group.week3_forensic_workstation.id
  ]

  iam_instance_profile        = aws_iam_instance_profile.week3_forensic_investigator.name
  associate_public_ip_address = false

  depends_on = [
    aws_iam_role_policy_attachment.week3_forensic_investigator_ssm,
    aws_route.private_nat
  ]

  lifecycle {
    precondition {
      condition = var.week3_subnet_id == "" ? true : (
        data.aws_subnet.week3_target[0].vpc_id == local.week3_vpc_id &&
        !data.aws_subnet.week3_target[0].map_public_ip_on_launch
      )

      error_message = "week3_subnet_id must be a private subnet in the VPC created by this module."
    }
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 20
    encrypted             = true
    delete_on_termination = true
  }

  tags = {
    Name        = "${var.project_name}-forensic-workstation"
    Environment = var.environment
    Week        = "week-3"
    Owner       = "mostafa"
    Purpose     = "forensic-investigation"
  }
}

# ------------------------------------------------------------
# 7. Outputs
# ------------------------------------------------------------

output "week3_target_vpc_id" {
  description = "VPC ID where Week 3 resources are deployed."
  value       = local.week3_vpc_id
}

output "week3_lab_ec2_instance_id" {
  description = "Lab EC2 instance ID; null unless enabled."
  value       = var.enable_week3_lab_ec2 ? aws_instance.week3_lab_target[0].id : null
}

output "week3_forensic_workstation_instance_id" {
  description = "Forensic Workstation EC2 instance ID; null unless enabled."
  value = var.enable_week3_forensic_workstation ? (
    aws_instance.week3_forensic_workstation[0].id
  ) : null
}

output "week3_ir_isolation_sg_id" {
  description = "Security Group ID used to isolate compromised EC2 instances."
  value       = aws_security_group.week3_ir_isolation.id
}

output "week3_forensic_workstation_sg_id" {
  description = "Security Group ID for the forensic workstation."
  value       = aws_security_group.week3_forensic_workstation.id
}

output "week3_quarantine_nacl_id" {
  description = "Quarantine Network ACL ID for emergency subnet-level isolation."
  value       = aws_network_acl.week3_quarantine.id
}

output "week3_sim_iam_user_name" {
  description = "Lab IAM user name used for exposed access keys simulation."
  value       = aws_iam_user.week3_sim_user.name
}

output "week3_ir_quarantine_iam_policy_arn" {
  description = "ARN of the unattached Deny-All IAM policy."
  value       = aws_iam_policy.week3_ir_quarantine_deny.arn
}

output "week3_sim_public_s3_bucket_name" {
  description = "Lab S3 bucket name used for Public S3 simulation."
  value       = aws_s3_bucket.week3_sim_public.bucket
}

output "week3_forensic_evidence_bucket_name" {
  description = "S3 bucket name for preserving forensic evidence."
  value       = aws_s3_bucket.week3_forensic_evidence.bucket
}

output "week3_forensic_investigator_instance_profile" {
  description = "Instance profile attached to the forensic workstation."
  value       = aws_iam_instance_profile.week3_forensic_investigator.name
}

output "week3_forensic_investigator_role_arn" {
  description = "IAM Role ARN for forensic evidence collection and EBS snapshotting."
  value       = aws_iam_role.week3_forensic_investigator.arn
}

# ============================================================
# 8. PROJECT-SCOPED INCIDENT RESPONSE WITH HUMAN APPROVAL
# ============================================================

locals {
  week3_project_ec2_ids = concat(
    aws_instance.application[*].id,
    aws_instance.week3_lab_target[*].id
  )

  week3_project_bucket_names = [
    aws_s3_bucket.central_logs.bucket,
    aws_s3_bucket.s3_access_logs.bucket,
    aws_s3_bucket.application_data.bucket,
    aws_s3_bucket.week3_sim_public.bucket,
    aws_s3_bucket.week3_forensic_evidence.bucket
  ]
}

# ------------------------------------------------------------
# DynamoDB Incident Table
# ------------------------------------------------------------

resource "aws_dynamodb_table" "week3_incidents" {
  name         = "${var.project_name}-ir-incidents"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "incident_id"

  attribute {
    name = "incident_id"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  server_side_encryption {
    enabled = true
  }

  tags = {
    Name        = "${var.project_name}-ir-incidents"
    Environment = var.environment
    Week        = "week-3"
    Purpose     = "incident-approval-audit"
  }
}

# ------------------------------------------------------------
# SNS Approval Notifications
# ------------------------------------------------------------

resource "aws_sns_topic" "week3_incident_approval" {
  name = "${var.project_name}-ir-approval-required"
}

resource "aws_sns_topic_subscription" "week3_incident_approval_email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.week3_incident_approval.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ------------------------------------------------------------
# Detection Lambda Role
# ------------------------------------------------------------

resource "aws_iam_role" "week3_ir_detection" {
  name = "${var.project_name}-ir-detection-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "week3_ir_detection_logs" {
  role       = aws_iam_role.week3_ir_detection.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "week3_ir_detection" {
  name = "${var.project_name}-ir-detection-readonly"
  role = aws_iam_role.week3_ir_detection.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadEC2NetworkAndInstanceMetadata"
        Effect = "Allow"

        Action = [
          "ec2:DescribeNetworkInterfaces",
          "ec2:DescribeInstances"
        ]

        Resource = "*"
      },
      {
        Sid    = "ReadTaggedIAMUserAndKeyMetadata"
        Effect = "Allow"

        Action = [
          "iam:GetUser",
          "iam:ListUserTags",
          "iam:ListAccessKeys"
        ]

        Resource = "arn:${local.partition}:iam::${local.account_id}:user/*"
      },
      {
        Sid      = "ReadAccessKeyLastUsedMetadata"
        Effect   = "Allow"
        Action   = ["iam:GetAccessKeyLastUsed"]
        Resource = "*"
      },
      {
        Sid    = "CreateAndUpdateIncidentRecords"
        Effect = "Allow"

        Action = [
          "dynamodb:PutItem",
          "dynamodb:UpdateItem"
        ]

        Resource = aws_dynamodb_table.week3_incidents.arn
      },
      {
        Sid      = "PublishIncidentNotifications"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.week3_incident_approval.arn
      }
    ]
  })
}

# ------------------------------------------------------------
# Containment Lambda Role
# ------------------------------------------------------------

resource "aws_iam_role" "week3_ir_containment" {
  name = "${var.project_name}-ir-containment-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "week3_ir_containment_logs" {
  role       = aws_iam_role.week3_ir_containment.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "week3_ir_containment" {
  name = "${var.project_name}-ir-containment-after-approval"
  role = aws_iam_role.week3_ir_containment.id

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [
      {
        Sid    = "ReadEC2ForPreflightAndSnapshots"
        Effect = "Allow"

        Action = [
          "ec2:DescribeInstances",
          "ec2:DescribeVolumes",
          "ec2:DescribeNetworkInterfaces"
        ]

        Resource = "*"
      },
      {
        Sid    = "SnapshotProjectEC2Volumes"
        Effect = "Allow"

        Action = [
          "ec2:CreateSnapshot",
          "ec2:CreateTags"
        ]

        Resource = "*"
      },
      {
        Sid    = "IsolateENIsInProjectVPC"
        Effect = "Allow"

        Action = [
          "ec2:ModifyNetworkInterfaceAttribute"
        ]

        Resource = "arn:${local.partition}:ec2:${var.aws_region}:${local.account_id}:network-interface/*"

        Condition = {
          StringEquals = {
            "ec2:Vpc" = aws_vpc.main.arn
          }
        }
      },
      {
        Sid    = "ReadOnlyLabIAMUserMetadata"
        Effect = "Allow"

        Action = [
          "iam:ListUserTags",
          "iam:ListAccessKeys"
        ]

        Resource = aws_iam_user.week3_sim_user.arn
      },
      {
        Sid    = "DeactivateOnlyLabUserAccessKeys"
        Effect = "Allow"

        Action = [
          "iam:UpdateAccessKey"
        ]

        Resource = aws_iam_user.week3_sim_user.arn
      },
      {
        Sid    = "ContainOnlyProjectS3Buckets"
        Effect = "Allow"

        Action = [
          "s3:GetBucketPublicAccessBlock",
          "s3:PutBucketPublicAccessBlock"
        ]

        Resource = [
          aws_s3_bucket.central_logs.arn,
          aws_s3_bucket.s3_access_logs.arn,
          aws_s3_bucket.application_data.arn,
          aws_s3_bucket.week3_sim_public.arn,
          aws_s3_bucket.week3_forensic_evidence.arn
        ]
      },
      {
        Sid    = "ReadAndUpdateIncidentAudit"
        Effect = "Allow"

        Action = [
          "dynamodb:GetItem",
          "dynamodb:UpdateItem"
        ]

        Resource = aws_dynamodb_table.week3_incidents.arn
      }
    ]
  })
}

# ------------------------------------------------------------
# Lambda Package
# ------------------------------------------------------------

data "archive_file" "week3_ir_lambda" {
  type        = "zip"
  output_path = "${path.module}/.terraform/week3-ir-lambda.zip"

  source {
    filename = "handler.py"

    content = <<-PYTHON
import base64
import boto3
import gzip
import hashlib
import json
import os
import secrets
import time

from botocore.exceptions import ClientError


REGION = os.environ["AWS_REGION"]
ACCOUNT_ID = os.environ["ACCOUNT_ID"]

PROJECT_VPC_ID = os.environ["PROJECT_VPC_ID"]
PROJECT_NAME = os.environ["PROJECT_NAME"]
ENVIRONMENT = os.environ["ENVIRONMENT"]

IAM_LAB_USER_NAME = os.environ["IAM_LAB_USER_NAME"]

EC2_ALLOWLIST = set(json.loads(os.environ["PROJECT_EC2_IDS"]))
BUCKET_ALLOWLIST = set(json.loads(os.environ["PROJECT_BUCKETS"]))

TABLE = boto3.resource("dynamodb").Table(
    os.environ["INCIDENT_TABLE"]
)

SNS = boto3.client("sns")
EC2 = boto3.client("ec2")
S3 = boto3.client("s3")
IAM = boto3.client("iam")


# ============================================================
# API RESPONSE
# ============================================================

def api_response(code, body):
    return {
        "statusCode": code,
        "headers": {
            "content-type": "application/json",
            "cache-control": "no-store"
        },
        "body": json.dumps(body, default=str)
    }


def html_response(code, html):
    return {
        "statusCode": code,
        "headers": {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store, no-cache, must-revalidate",
            "pragma": "no-cache",
            "x-content-type-options": "nosniff",
            "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        },
        "body": html
    }


# ============================================================
# INCIDENT CREATION
# ============================================================

def open_incident(kind, resource_id, reason, details, dedupe):

    now = int(time.time())

    incident_id = hashlib.sha256(
        dedupe.encode()
    ).hexdigest()[:32]

    approval_token = secrets.token_urlsafe(32)
    approval_token_hash = hashlib.sha256(
        approval_token.encode("utf-8")
    ).hexdigest()
    approval_token_expires = now + 86400

    item = {
        "incident_id": incident_id,
        "status": "PENDING_APPROVAL",
        "resource_type": kind,
        "resource_id": resource_id,
        "reason": reason,
        "details": details,
        "created_at": now,
        "last_seen": now,
        "event_count": 1,
        "approval_token_hash": approval_token_hash,
        "approval_token_expires": approval_token_expires,
        "expires_at": now + 2592000
    }

    try:

        TABLE.put_item(
            Item=item,
            ConditionExpression="attribute_not_exists(incident_id)"
        )

    except TABLE.meta.client.exceptions.ConditionalCheckFailedException:

        try:

            TABLE.update_item(
                Key={"incident_id": incident_id},
                UpdateExpression=(
                    "SET last_seen=:t, "
                    "approval_token_hash=:token_hash, "
                    "approval_token_expires=:token_expires "
                    "ADD event_count :one"
                ),
                ConditionExpression="#s = :pending",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":t": now,
                    ":one": 1,
                    ":pending": "PENDING_APPROVAL",
                    ":token_hash": approval_token_hash,
                    ":token_expires": approval_token_expires
                }
            )

        except ClientError as exc:
            print("Existing incident update skipped:", str(exc))
            return incident_id

        SNS.publish(
            TopicArn=os.environ["APPROVAL_TOPIC_ARN"],
            Subject="AWS incident requires approval",
            Message=(
                f"Incident: {incident_id}\n"
                f"Type: {kind}\n"
                f"Resource: {resource_id}\n"
                f"Reason: {reason}\n"
                f"Details: {json.dumps(details, default=str)}\n\n"
                "No containment has been performed.\n"
                f"Review and approve/reject (valid for 24 hours):\n"
                f"{os.environ['APPROVAL_BASE_URL']}/incidents/{incident_id}?token={approval_token}"
            )
        )

        print("Existing pending incident notification retried:", incident_id)
        return incident_id

    SNS.publish(
        TopicArn=os.environ["APPROVAL_TOPIC_ARN"],
        Subject="AWS incident requires approval",
        Message=(
            f"Incident: {incident_id}\n"
            f"Type: {kind}\n"
            f"Resource: {resource_id}\n"
            f"Reason: {reason}\n"
            f"Details: {json.dumps(details, default=str)}\n\n"
            "No containment has been performed.\n"
            f"Review and approve/reject (valid for 24 hours):\n"
            f"{os.environ['APPROVAL_BASE_URL']}/incidents/{incident_id}?token={approval_token}"
        )
    )

    print("New incident created:", incident_id)

    return incident_id


# ============================================================
# PROJECT VALIDATION
# ============================================================

def project_instance(instance):

    return (
        instance.get("VpcId") == PROJECT_VPC_ID
        and instance.get("InstanceId") in EC2_ALLOWLIST
    )


# ============================================================
# VPC FLOW LOGS DETECTION
# ============================================================

def detect_flow_logs(event):

    try:

        compressed_data = base64.b64decode(
            event["awslogs"]["data"]
        )

        decoded = gzip.decompress(
            compressed_data
        ).decode("utf-8")

        envelope = json.loads(decoded)

    except Exception as exc:

        print("Flow Logs payload decoding failed:", str(exc))
        return

    if envelope.get("messageType") != "DATA_MESSAGE":
        print("Ignoring non-data CloudWatch Logs message")
        return

    log_events = envelope.get("logEvents", [])

    print("Flow Logs batch received:", len(log_events))

    for log_event in log_events:

        line = log_event.get("message", "").strip()

        if not line:
            continue

        parts = line.split()

        if len(parts) < 14:
            print("Skipping invalid Flow Log record")
            continue

        try:

            (
                version,
                account,
                eni,
                src,
                dst,
                sport,
                dport,
                proto,
                packets,
                octets,
                start,
                end,
                action,
                status
            ) = parts[:14]

            if account != ACCOUNT_ID:
                continue

            if action != "REJECT" or status != "OK":
                continue

            nics = EC2.describe_network_interfaces(
                NetworkInterfaceIds=[eni]
            ).get("NetworkInterfaces", [])

            if not nics:
                continue

            nic = nics[0]

            if nic.get("VpcId") != PROJECT_VPC_ID:
                continue

            instance_id = (
                nic.get("Attachment") or {}
            ).get("InstanceId")

            if not instance_id:
                continue

            if instance_id not in EC2_ALLOWLIST:
                continue

            reservations = EC2.describe_instances(
                InstanceIds=[instance_id]
            ).get("Reservations", [])

            instances = [
                instance
                for reservation in reservations
                for instance in reservation.get("Instances", [])
            ]

            if not instances:
                continue

            instance = instances[0]

            if not project_instance(instance):
                continue

            bucket = int(start) // 300

            open_incident(
                kind="EC2",
                resource_id=instance_id,
                reason=(
                    "Rejected network traffic observed. "
                    "REJECT alone is not proof of compromise."
                ),
                details={
                    "eni": eni,
                    "source_ip": src,
                    "destination_ip": dst,
                    "source_port": sport,
                    "destination_port": dport,
                    "protocol": proto,
                    "packets": packets,
                    "bytes": octets,
                    "action": action,
                    "flow_start": start,
                    "flow_end": end,
                    "vpc_id": PROJECT_VPC_ID
                },
                dedupe=f"EC2|{instance_id}|{bucket}"
            )

        except Exception as exc:

            print(
                "Flow record skipped:",
                line,
                str(exc)
            )


# ============================================================
# AWS CONFIG - S3 DETECTION
# ============================================================

def detect_config(event):

    detail = event.get("detail", {})

    bucket = detail.get("resourceId")

    resource_type = detail.get("resourceType")

    compliance = (
        detail.get("newEvaluationResult") or {}
    ).get("complianceType")

    if resource_type != "AWS::S3::Bucket":
        return

    if compliance != "NON_COMPLIANT":
        return

    if bucket not in BUCKET_ALLOWLIST:
        print("Ignoring bucket outside project allowlist:", bucket)
        return

    open_incident(
        kind="S3",
        resource_id=bucket,
        reason="AWS Config reported a project bucket NON_COMPLIANT.",
        details={
            "config_rule": detail.get("configRuleName"),
            "compliance": compliance
        },
        dedupe=(
            "S3|"
            + bucket
            + "|"
            + str(detail.get("configRuleName"))
        )
    )


# ============================================================
# IAM ACCESS KEY DETECTION
# ============================================================

def detect_iam(event):

    detail = event.get("detail", {})

    request_parameters = (
        detail.get("requestParameters") or {}
    )

    response_elements = (
        detail.get("responseElements") or {}
    )

    user_identity = (
        detail.get("userIdentity") or {}
    )

    name = (
        request_parameters.get("userName")
        or user_identity.get("userName")
    )

    access_key = (
        response_elements.get("accessKey") or {}
    )

    access_key_id = (
        access_key.get("accessKeyId")
        or request_parameters.get("accessKeyId")
    )

    event_name = detail.get("eventName", "Unknown")

    if not name or not access_key_id:

        print(
            "IAM event lacks username or access key ID:",
            event_name
        )

        return

    # Explicitly limit this lab scenario to the Terraform-managed lab user.
    if name != IAM_LAB_USER_NAME:

        print("Ignoring IAM user outside lab allowlist:", name)
        return

    try:

        tags = {
            tag["Key"]: tag["Value"]
            for tag in IAM.list_user_tags(
                UserName=name
            ).get("Tags", [])
        }

        if (
            tags.get("Project") != PROJECT_NAME
            or tags.get("Environment") != ENVIRONMENT
        ):

            print(
                "Ignoring IAM user outside project tag scope:",
                name
            )

            return

        try:

            key_meta = IAM.get_access_key_last_used(
                AccessKeyId=access_key_id
            ).get("AccessKeyLastUsed", {})

        except ClientError:

            key_meta = {}

        open_incident(
            kind="IAM_ACCESS_KEY",
            resource_id=name + ":" + access_key_id,
            reason=(
                "CloudTrail recorded an IAM access-key lifecycle "
                "operation. This is an investigation signal, "
                "not proof of key leakage."
            ),
            details={
                "user_name": name,
                "access_key_id": access_key_id,
                "event_name": event_name,
                "source_ip": detail.get("sourceIPAddress"),
                "event_time": detail.get("eventTime"),
                "last_used": key_meta
            },
            dedupe=(
                "IAMKEY|"
                + name
                + "|"
                + access_key_id
                + "|"
                + event_name
                + "|"
                + str(detail.get("eventTime"))
            )
        )

    except Exception as exc:

        print("IAM detection failed:", name, str(exc))


# ============================================================
# DETECTION LAMBDA HANDLER
# ============================================================

def detection_handler(event, context):

    print(
        "Detection event received:",
        json.dumps(event, default=str)[:4000]
    )

    if "awslogs" in event:

        detect_flow_logs(event)

    elif event.get("source") == "aws.config":

        detect_config(event)

    elif event.get("source") == "aws.iam":

        detect_iam(event)

    else:

        print("Unsupported detection event")

    return {
        "status": "processed"
    }


# ============================================================
# EC2 FORENSIC SNAPSHOTS
# ============================================================

def snapshot_instance(instance_id):

    reservations = EC2.describe_instances(
        InstanceIds=[instance_id]
    ).get("Reservations", [])

    instances = [
        instance
        for reservation in reservations
        for instance in reservation.get("Instances", [])
    ]

    if not instances or not project_instance(instances[0]):

        raise ValueError(
            "EC2 is not in the Terraform-managed project allowlist"
        )

    created = []

    for mapping in instances[0].get("BlockDeviceMappings", []):

        volume_id = (
            mapping.get("Ebs") or {}
        ).get("VolumeId")

        if not volume_id:
            continue

        snapshot = EC2.create_snapshot(
            VolumeId=volume_id,
            Description=f"IR evidence snapshot for {instance_id}",
            TagSpecifications=[
                {
                    "ResourceType": "snapshot",
                    "Tags": [
                        {
                            "Key": "Name",
                            "Value": PROJECT_NAME + "-ir-evidence-" + instance_id
                        },
                        {
                            "Key": "Project",
                            "Value": PROJECT_NAME
                        },
                        {
                            "Key": "Environment",
                            "Value": ENVIRONMENT
                        },
                        {
                            "Key": "IncidentResponse",
                            "Value": "true"
                        },
                        {
                            "Key": "SourceInstanceId",
                            "Value": instance_id
                        }
                    ]
                }
            ]
        )

        created.append({
            "volume_id": volume_id,
            "snapshot_id": snapshot["SnapshotId"]
        })

    return created


# ============================================================
# EC2 CONTAINMENT
# ============================================================

def contain_ec2(instance_id):

    if instance_id not in EC2_ALLOWLIST:

        raise ValueError(
            "EC2 ID is outside the project allowlist"
        )

    reservations = EC2.describe_instances(
        InstanceIds=[instance_id]
    ).get("Reservations", [])

    instances = [
        instance
        for reservation in reservations
        for instance in reservation.get("Instances", [])
    ]

    if not instances or not project_instance(instances[0]):

        raise ValueError(
            "EC2 VPC/allowlist preflight failed"
        )

    nics = EC2.describe_network_interfaces(
        Filters=[
            {
                "Name": "attachment.instance-id",
                "Values": [instance_id]
            }
        ]
    ).get("NetworkInterfaces", [])

    if not nics:

        raise ValueError(
            "No attached network interfaces found"
        )

    if any(
        nic.get("VpcId") != PROJECT_VPC_ID
        for nic in nics
    ):

        raise ValueError(
            "An ENI is outside the project VPC"
        )

    # Snapshot all attached EBS volumes before isolation.
    snapshots = snapshot_instance(instance_id)

    previous_groups = []

    for nic in nics:

        previous_groups.append({
            "eni": nic["NetworkInterfaceId"],
            "previous_security_groups": [
                group["GroupId"]
                for group in nic.get("Groups", [])
            ]
        })

    for nic in nics:

        EC2.modify_network_interface_attribute(
            NetworkInterfaceId=nic["NetworkInterfaceId"],
            Groups=[
                os.environ["ISOLATION_SG_ID"]
            ]
        )

    return {
        "instance_id": instance_id,
        "snapshots": snapshots,
        "isolated_interfaces": previous_groups,
        "isolation_security_group": os.environ["ISOLATION_SG_ID"]
    }


# ============================================================
# S3 CONTAINMENT
# ============================================================

def contain_s3(bucket):

    if bucket not in BUCKET_ALLOWLIST:

        raise ValueError(
            "Bucket is outside the project allowlist"
        )

    S3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        }
    )

    verification = S3.get_public_access_block(
        Bucket=bucket
    )["PublicAccessBlockConfiguration"]

    required_flags = [
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets"
    ]

    if not all(
        verification.get(flag) is True
        for flag in required_flags
    ):

        raise RuntimeError(
            "S3 Public Access Block verification failed"
        )

    return {
        "bucket": bucket,
        "public_access_block": verification
    }


# ============================================================
# IAM ACCESS KEY CONTAINMENT
# ============================================================

def contain_iam(resource_id):

    user_name, key_id = resource_id.split(":", 1)

    # Explicit user allowlist.
    if user_name != IAM_LAB_USER_NAME:

        raise ValueError(
            "IAM user is outside the explicit lab allowlist"
        )

    tags = {
        tag["Key"]: tag["Value"]
        for tag in IAM.list_user_tags(
            UserName=user_name
        ).get("Tags", [])
    }

    if (
        tags.get("Project") != PROJECT_NAME
        or tags.get("Environment") != ENVIRONMENT
    ):

        raise ValueError(
            "IAM user lacks required Project/Environment tags"
        )

    try:

        IAM.update_access_key(
            UserName=user_name,
            AccessKeyId=key_id,
            Status="Inactive"
        )

    except ClientError as exc:

        error_code = exc.response.get(
            "Error", {}
        ).get("Code")

        if error_code in (
            "NoSuchEntity",
            "NoSuchEntityException"
        ):

            return {
                "user_name": user_name,
                "access_key_id": key_id,
                "status": "ALREADY_ABSENT"
            }

        raise

    keys = IAM.list_access_keys(
        UserName=user_name
    ).get("AccessKeyMetadata", [])

    key_state = next(
        (
            key
            for key in keys
            if key["AccessKeyId"] == key_id
        ),
        None
    )

    return {
        "user_name": user_name,
        "access_key_id": key_id,
        "status": (
            key_state.get("Status")
            if key_state
            else "NOT_FOUND"
        )
    }


# ============================================================
# EMAIL APPROVAL PAGE + ONE-TIME TOKEN DECISION HANDLER
# ============================================================

def approval_page(incident_id, record, token):
    safe_id = incident_id.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    safe_type = str(record.get("resource_type", "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    safe_resource = str(record.get("resource_id", "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    safe_reason = str(record.get("reason", "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    safe_details = json.dumps(record.get("details", {}), indent=2, default=str)
    safe_details = safe_details.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Incident approval</title>
<style>
body{{font-family:Arial,sans-serif;background:#f4f6f8;color:#17202a;margin:0;padding:24px}}
main{{max-width:680px;margin:32px auto;background:#fff;padding:28px;border-radius:12px;box-shadow:0 4px 20px #0001}}
h1{{margin-top:0}} .meta{{padding:12px;background:#f4f6f8;border-radius:8px;margin:12px 0;overflow-wrap:anywhere}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f8f9fa;padding:12px;border-radius:8px}}
button{{border:0;border-radius:8px;padding:12px 20px;font-weight:bold;cursor:pointer;margin:8px 8px 0 0}}
.approve{{background:#147d45;color:white}} .reject{{background:#b42318;color:white}}
#status{{margin-top:18px;font-weight:bold;white-space:pre-wrap}}
.warning{{color:#8a4b08;background:#fff4e5;padding:12px;border-radius:8px}}
</style>
</head>
<body><main>
<h1>Incident requires your decision</h1>
<p class="warning">Opening this page does not execute containment. A decision is only submitted when you press one of the buttons below. This private link can be used by anyone who possesses it and expires after 24 hours.</p>
<div class="meta"><b>Incident:</b> {safe_id}</div>
<div class="meta"><b>Resource type:</b> {safe_type}</div>
<div class="meta"><b>Resource:</b> {safe_resource}</div>
<div class="meta"><b>Reason:</b> {safe_reason}</div>
<h3>Details</h3><pre>{safe_details}</pre>
<h3>Choose an action</h3>
<button class="approve" id="approve">Approve containment</button>
<button class="reject" id="reject">Reject incident</button>
<div id="status" role="status"></div>
</main>
<script>
const token = {json.dumps(token)};
const incidentId = {json.dumps(incident_id)};
async function decide(decision) {{
  if (!window.confirm(decision === "APPROVE"
      ? "Approve containment? This can disable access keys or isolate project resources."
      : "Reject this incident? No containment will be performed.")) return;

  const status = document.getElementById("status");
  const approveButton = document.getElementById("approve");
  const rejectButton = document.getElementById("reject");
  approveButton.disabled = true;
  rejectButton.disabled = true;
  status.textContent = "Submitting decision...";

  try {{
    const response = await fetch(window.location.pathname + "/decision", {{
      method: "POST",
      headers: {{"Content-Type": "application/json"}},
      body: JSON.stringify({{ decision: decision, token: token }})
    }});

    const raw = await response.text();
    let result;
    try {{
      result = raw ? JSON.parse(raw) : {{}};
    }} catch (_) {{
      result = {{ error: raw || "The server returned an empty response." }};
    }}

    if (!response.ok) {{
      throw new Error("HTTP " + response.status + ": " +
        (result.error || result.message || raw || "Decision could not be processed."));
    }}

    if (result.status === "CONTAINED") {{
      status.textContent = "SUCCESS — Containment completed.";
    }} else if (result.status === "REJECTED") {{
      status.textContent = "Decision recorded — incident rejected. No containment performed.";
    }} else {{
      status.textContent = "Decision response: " + (result.status || raw || "OK");
    }}
  }} catch (error) {{
    status.textContent = "ERROR — " + (error && error.message ? error.message : String(error));
    approveButton.disabled = false;
    rejectButton.disabled = false;
  }}
}}
document.getElementById("approve").addEventListener("click", () => decide("APPROVE"));
document.getElementById("reject").addEventListener("click", () => decide("REJECT"));
</script>
</body></html>"""


def approval_handler(event, context):
    method = (
        (event.get("httpMethod") or
         (event.get("requestContext") or {}).get("http", {}).get("method") or "")
        .upper()
    )
    path = event.get("pathParameters") or {}
    incident_id = path.get("incident_id")

    if not incident_id:
        return api_response(400, {"error": "Missing incident_id"})

    record = TABLE.get_item(
        Key={"incident_id": incident_id},
        ConsistentRead=True
    ).get("Item")

    if not record:
        return api_response(404, {"error": "Incident not found or expired"})

    if record.get("status") != "PENDING_APPROVAL":
        return api_response(409, {"error": "Incident already decided"})

    if method == "GET":
        token = (event.get("queryStringParameters") or {}).get("token", "")
        supplied_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expected_hash = record.get("approval_token_hash", "")
        if (
            not token
            or not expected_hash
            or not secrets.compare_digest(supplied_hash, expected_hash)
            or int(record.get("approval_token_expires", 0)) < int(time.time())
        ):
            return html_response(403, "<h1>Approval link invalid or expired</h1>")
        return html_response(200, approval_page(incident_id, record, token))

    if method != "POST":
        return api_response(405, {"error": "Method not allowed"})

    try:
        body = json.loads(event.get("body") or "{}")
    except Exception:
        return api_response(400, {"error": "Body must be valid JSON"})

    decision = str(body.get("decision", "")).upper()
    token = str(body.get("token", ""))

    if decision not in ("APPROVE", "REJECT") or not token:
        return api_response(400, {"error": "Provide decision APPROVE or REJECT and token"})

    supplied_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    expected_hash = record.get("approval_token_hash", "")

    if (
        not expected_hash
        or not secrets.compare_digest(supplied_hash, expected_hash)
        or int(record.get("approval_token_expires", 0)) < int(time.time())
    ):
        return api_response(403, {"error": "Approval token invalid or expired"})

    approver = "email-token-holder"
    status = "REJECTED" if decision == "REJECT" else "CONTAINMENT_IN_PROGRESS"

    try:
        TABLE.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression=(
                "SET #s=:s, decision_time=:t, decision_by=:u, decision=:d "
                "REMOVE approval_token_hash, approval_token_expires"
            ),
            ConditionExpression=(
                "#s=:pending AND approval_token_hash=:token_hash "
                "AND approval_token_expires >= :now"
            ),
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":s": status,
                ":t": int(time.time()),
                ":u": approver,
                ":d": decision,
                ":pending": "PENDING_APPROVAL",
                ":token_hash": supplied_hash,
                ":now": int(time.time())
            }
        )
    except TABLE.meta.client.exceptions.ConditionalCheckFailedException:
        return api_response(409, {"error": "Incident already decided or approval link already used"})

    if decision == "REJECT":
        return api_response(200, {
            "incident_id": incident_id,
            "status": "REJECTED",
            "containment": "NOT_EXECUTED"
        })

    try:
        kind = record["resource_type"]
        resource = record["resource_id"]

        if kind == "EC2":
            result = contain_ec2(resource)
        elif kind == "S3":
            result = contain_s3(resource)
        elif kind == "IAM_ACCESS_KEY":
            result = contain_iam(resource)
        else:
            raise ValueError("Unsupported resource type")

        TABLE.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET #s=:s, containment_result=:r, completed_at=:t",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":s": "CONTAINED",
                ":r": result,
                ":t": int(time.time())
            }
        )
        return api_response(200, {
            "incident_id": incident_id,
            "status": "CONTAINED",
            "result": result
        })

    except Exception as exc:
        print("Containment failed:", incident_id, str(exc))
        TABLE.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET #s=:s, containment_error=:e, completed_at=:t",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":s": "CONTAINMENT_FAILED",
                ":e": str(exc),
                ":t": int(time.time())
            }
        )
        return api_response(500, {
            "incident_id": incident_id,
            "status": "CONTAINMENT_FAILED",
            "error": str(exc)
        })

PYTHON
  }
}

# ------------------------------------------------------------
# Detection Lambda
# ------------------------------------------------------------

resource "aws_lambda_function" "week3_ir_detection" {
  function_name    = "${var.project_name}-ir-detection"
  role             = aws_iam_role.week3_ir_detection.arn
  handler          = "handler.detection_handler"
  runtime          = "python3.12"
  timeout          = 60
  memory_size      = 256
  filename         = data.archive_file.week3_ir_lambda.output_path
  source_code_hash = data.archive_file.week3_ir_lambda.output_base64sha256

  environment {
    variables = {
      INCIDENT_TABLE     = aws_dynamodb_table.week3_incidents.name
      PROJECT_VPC_ID     = aws_vpc.main.id
      PROJECT_EC2_IDS    = jsonencode(local.week3_project_ec2_ids)
      PROJECT_BUCKETS    = jsonencode(local.week3_project_bucket_names)
      APPROVAL_TOPIC_ARN = aws_sns_topic.week3_incident_approval.arn
      ACCOUNT_ID         = local.account_id
      PROJECT_NAME       = var.project_name
      ENVIRONMENT        = var.environment
      IAM_LAB_USER_NAME  = aws_iam_user.week3_sim_user.name
      APPROVAL_BASE_URL  = aws_api_gateway_stage.week3_ir_approval.invoke_url
    }
  }

  depends_on = [
    aws_iam_role_policy_attachment.week3_ir_detection_logs,
    aws_iam_role_policy.week3_ir_detection
  ]
}

# ------------------------------------------------------------
# Containment Lambda
# ------------------------------------------------------------

resource "aws_lambda_function" "week3_ir_containment" {
  function_name    = "${var.project_name}-ir-containment"
  role             = aws_iam_role.week3_ir_containment.arn
  handler          = "handler.approval_handler"
  runtime          = "python3.12"
  timeout          = 180
  memory_size      = 256
  filename         = data.archive_file.week3_ir_lambda.output_path
  source_code_hash = data.archive_file.week3_ir_lambda.output_base64sha256

  environment {
    variables = {
      INCIDENT_TABLE    = aws_dynamodb_table.week3_incidents.name
      PROJECT_VPC_ID    = aws_vpc.main.id
      PROJECT_EC2_IDS   = jsonencode(local.week3_project_ec2_ids)
      PROJECT_BUCKETS   = jsonencode(local.week3_project_bucket_names)
      ISOLATION_SG_ID   = aws_security_group.week3_ir_isolation.id
      ACCOUNT_ID        = local.account_id
      PROJECT_NAME      = var.project_name
      ENVIRONMENT       = var.environment
      IAM_LAB_USER_NAME = aws_iam_user.week3_sim_user.name
    }
  }

  depends_on = [
    aws_iam_role_policy_attachment.week3_ir_containment_logs,
    aws_iam_role_policy.week3_ir_containment
  ]
}

# ------------------------------------------------------------
# VPC Flow Logs -> Detection Only
# ------------------------------------------------------------

resource "aws_lambda_permission" "week3_flow_logs" {
  count         = var.enable_vpc_flow_logs ? 1 : 0
  statement_id  = "AllowVPCFlowLogsInvokeDetection"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.week3_ir_detection.function_name
  principal     = "logs.${var.aws_region}.amazonaws.com"
  source_arn    = "${aws_cloudwatch_log_group.vpc_flow[0].arn}:*"
}

resource "aws_cloudwatch_log_subscription_filter" "week3_flow_logs" {
  count           = var.enable_vpc_flow_logs ? 1 : 0
  name            = "${var.project_name}-ir-rejected-flow-records"
  log_group_name  = aws_cloudwatch_log_group.vpc_flow[0].name
  filter_pattern  = "REJECT"
  destination_arn = aws_lambda_function.week3_ir_detection.arn

  depends_on = [
    aws_lambda_permission.week3_flow_logs
  ]
}

# ------------------------------------------------------------
# AWS Config -> S3 Detection Only
# ------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "week3_s3_noncompliant" {
  count       = var.enable_aws_config ? 1 : 0
  name        = "${var.project_name}-ir-s3-noncompliant"
  description = "Detect non-compliant project S3 buckets."

  event_pattern = jsonencode({
    source        = ["aws.config"]
    "detail-type" = ["Config Rules Compliance Change"]

    detail = {
      resourceType = ["AWS::S3::Bucket"]

      newEvaluationResult = {
        complianceType = ["NON_COMPLIANT"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "week3_s3_noncompliant" {
  count     = var.enable_aws_config ? 1 : 0
  rule      = aws_cloudwatch_event_rule.week3_s3_noncompliant[0].name
  target_id = "week3-ir-detection"
  arn       = aws_lambda_function.week3_ir_detection.arn
}

resource "aws_lambda_permission" "week3_config_events" {
  count         = var.enable_aws_config ? 1 : 0
  statement_id  = "AllowConfigEventBridgeInvokeDetection"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.week3_ir_detection.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.week3_s3_noncompliant[0].arn
}

# ------------------------------------------------------------
# IAM Access Key Events -> Detection Only
# ------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "week3_iam_access_key_events" {
  name        = "${var.project_name}-ir-iam-access-key-events"
  description = "Detect IAM access key lifecycle events."

  event_pattern = jsonencode({
    source        = ["aws.iam"]
    "detail-type" = ["AWS API Call via CloudTrail"]

    detail = {
      eventSource = ["iam.amazonaws.com"]

      eventName = [
        "CreateAccessKey",
        "UpdateAccessKey",
        "DeleteAccessKey"
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "week3_iam_access_key_events" {
  rule      = aws_cloudwatch_event_rule.week3_iam_access_key_events.name
  target_id = "week3-ir-detection"
  arn       = aws_lambda_function.week3_ir_detection.arn
}

resource "aws_lambda_permission" "week3_iam_access_key_events" {
  statement_id  = "AllowIamKeyEventsInvokeDetection"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.week3_ir_detection.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.week3_iam_access_key_events.arn
}

# ------------------------------------------------------------
# Email Token Approval API
# ------------------------------------------------------------

resource "aws_api_gateway_rest_api" "week3_ir_approval" {
  name        = "${var.project_name}-ir-approval-api"
  description = "Token-protected email approval API; decisions are single-use."

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_api_gateway_resource" "week3_incidents" {
  rest_api_id = aws_api_gateway_rest_api.week3_ir_approval.id
  parent_id   = aws_api_gateway_rest_api.week3_ir_approval.root_resource_id
  path_part   = "incidents"
}

resource "aws_api_gateway_resource" "week3_incident_id" {
  rest_api_id = aws_api_gateway_rest_api.week3_ir_approval.id
  parent_id   = aws_api_gateway_resource.week3_incidents.id
  path_part   = "{incident_id}"
}

resource "aws_api_gateway_resource" "week3_decision" {
  rest_api_id = aws_api_gateway_rest_api.week3_ir_approval.id
  parent_id   = aws_api_gateway_resource.week3_incident_id.id
  path_part   = "decision"
}

resource "aws_api_gateway_method" "week3_incident_get" {
  rest_api_id   = aws_api_gateway_rest_api.week3_ir_approval.id
  resource_id   = aws_api_gateway_resource.week3_incident_id.id
  http_method   = "GET"
  authorization = "NONE"
}

resource "aws_api_gateway_integration" "week3_incident_get" {
  rest_api_id             = aws_api_gateway_rest_api.week3_ir_approval.id
  resource_id             = aws_api_gateway_resource.week3_incident_id.id
  http_method             = aws_api_gateway_method.week3_incident_get.http_method
  integration_http_method = "POST"
  type                    = "AWS_PROXY"
  uri                     = aws_lambda_function.week3_ir_containment.invoke_arn
}

resource "aws_api_gateway_method" "week3_decision" {
  rest_api_id   = aws_api_gateway_rest_api.week3_ir_approval.id
  resource_id   = aws_api_gateway_resource.week3_decision.id
  http_method   = "POST"
  authorization = "NONE"
}

resource "aws_api_gateway_integration" "week3_decision" {
  rest_api_id             = aws_api_gateway_rest_api.week3_ir_approval.id
  resource_id             = aws_api_gateway_resource.week3_decision.id
  http_method             = aws_api_gateway_method.week3_decision.http_method
  integration_http_method = "POST"
  type                    = "AWS_PROXY"
  uri                     = aws_lambda_function.week3_ir_containment.invoke_arn
}

resource "aws_lambda_permission" "week3_api_gateway" {
  statement_id  = "AllowEmailApprovalApiInvokeContainment"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.week3_ir_containment.function_name
  principal     = "apigateway.amazonaws.com"

  source_arn = "${aws_api_gateway_rest_api.week3_ir_approval.execution_arn}/*/*/incidents/*"
}

resource "aws_api_gateway_deployment" "week3_ir_approval" {
  rest_api_id = aws_api_gateway_rest_api.week3_ir_approval.id

  triggers = {
    redeployment = sha1(jsonencode([
      aws_api_gateway_resource.week3_incidents.id,
      aws_api_gateway_resource.week3_incident_id.id,
      aws_api_gateway_resource.week3_decision.id,
      aws_api_gateway_method.week3_incident_get.id,
      aws_api_gateway_integration.week3_incident_get.id,
      aws_api_gateway_method.week3_decision.id,
      aws_api_gateway_integration.week3_decision.id
    ]))
  }

  lifecycle {
    create_before_destroy = true
  }

  depends_on = [
    aws_api_gateway_method.week3_incident_get,
    aws_api_gateway_integration.week3_incident_get,
    aws_api_gateway_method.week3_decision,
    aws_api_gateway_integration.week3_decision,
    aws_lambda_permission.week3_api_gateway
  ]
}

resource "aws_api_gateway_stage" "week3_ir_approval" {
  deployment_id = aws_api_gateway_deployment.week3_ir_approval.id
  rest_api_id   = aws_api_gateway_rest_api.week3_ir_approval.id
  stage_name    = "prod"
}

# ------------------------------------------------------------
# Final Outputs
# ------------------------------------------------------------

output "week3_incident_table_name" {
  description = "DynamoDB table storing incident state, decisions and execution audit."
  value       = aws_dynamodb_table.week3_incidents.name
}

output "week3_approval_api_url" {
  description = "Base URL for token-protected email incident approval pages."
  value       = "${aws_api_gateway_stage.week3_ir_approval.invoke_url}/incidents/{incident_id}"
}

output "week3_approval_topic_arn" {
  description = "SNS topic for incident notifications."
  value       = aws_sns_topic.week3_incident_approval.arn
}