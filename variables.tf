
variable "aws_region" {
  description = "AWS Region for Week 1 resources."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Lowercase project prefix."
  type        = string
  default     = "aws-threat-detection"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]*[a-z0-9]$", var.project_name)) && length(var.project_name) <= 25
    error_message = "project_name must use lowercase letters, numbers, and internal hyphens, start and end with a letter or number, and be no longer than 25 characters."
  }
}

variable "environment" {
  description = "Environment tag."
  type        = string
  default     = "lab"
}

variable "week3_subnet_id" {
  description = "Optional custom subnet ID for Week 3 EC2 instances."
  type        = string
  default     = ""

  validation {
    condition = (
      var.week3_subnet_id == "" ||
      can(regex("^subnet-[0-9a-f]+$", var.week3_subnet_id))
    )
    error_message = "week3_subnet_id must be empty or a valid subnet ID."
  }
}

variable "alert_emails" {
  description = "List of notification email recipients. Empty list disables email subscriptions."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for email in var.alert_emails :
      can(regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$", email))
    ])
    error_message = "Every alert_emails entry must be a valid email address."
  }
}

variable "log_retention_days" {
  description = "S3 log retention days."
  type        = number
  default     = 30

  validation {
    condition     = var.log_retention_days >= 1 && floor(var.log_retention_days) == var.log_retention_days
    error_message = "log_retention_days must be a positive whole number."
  }
}

variable "cloudwatch_retention_days" {
  description = "CloudWatch log retention days."
  type        = number
  default     = 7

  validation {
    condition = contains(
      [1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653],
      var.cloudwatch_retention_days
    )
    error_message = "cloudwatch_retention_days must be a supported CloudWatch Logs retention value."
  }
}

variable "enable_vpc_flow_logs" {
  description = "Enable VPC Flow Logs for the VPC created by this module."
  type        = bool
  default     = false
}

variable "enable_s3_server_access_logging" {
  description = "Enable S3 server access logging."
  type        = bool
  default     = false
}

variable "enable_cloudtrail_s3_data_events" {
  description = "Enable billable S3 object-level CloudTrail data events for the application, Week 3 simulation, and forensic evidence buckets."
  type        = bool
  default     = false
}

variable "enable_aws_config" {
  description = "Enable AWS Config recorder and delivery channel; usage may incur charges."
  type        = bool
  default     = false
}

variable "enable_week2_guardduty" {
  description = "Enable Amazon GuardDuty; usage may incur charges."
  type        = bool
  default     = false
}

variable "enable_week2_securityhub" {
  description = "Enable AWS Security Hub standards; requires AWS Config for configuration-based controls and may incur charges."
  type        = bool
  default     = false

  validation {
    condition     = !var.enable_week2_securityhub || var.enable_aws_config
    error_message = "Enable AWS Config (enable_aws_config = true) when enabling Security Hub standards."
  }
}

variable "enable_week2_detective" {
  description = "Enable Amazon Detective; usage may incur charges."
  type        = bool
  default     = false
}

variable "enable_week2_inspector" {
  description = "Enable Amazon Inspector; usage may incur charges."
  type        = bool
  default     = false
}

variable "enable_week2_macie" {
  description = "Enable Amazon Macie; usage may incur charges."
  type        = bool
  default     = false
}

variable "elb_logs_prefix" {
  description = "ELB log prefix."
  type        = string
  default     = "alb"
}

variable "vpc_cidr" {
  description = "CIDR block for the main VPC"
  type        = string
  default     = "10.0.0.0/16"

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr))
    error_message = "vpc_cidr must be a valid IPv4 CIDR block."
  }
}

variable "availability_zones" {
  description = "Availability Zones for public and private subnets"
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b"]

  validation {
    condition = (
      length(var.availability_zones) >= 2 &&
      length(distinct(var.availability_zones)) == length(var.availability_zones) &&
      length(var.public_subnet_cidrs) == length(var.availability_zones) &&
      length(var.private_subnet_cidrs) == length(var.availability_zones)
    )
    error_message = "Provide at least two distinct Availability Zones and matching public/private subnet CIDR lists."
  }
}

variable "public_subnet_cidrs" {
  description = "CIDR blocks for public subnets"
  type        = list(string)
  default     = ["10.0.1.0/24", "10.0.2.0/24"]

  validation {
    condition     = alltrue([for cidr in var.public_subnet_cidrs : can(cidrnetmask(cidr))])
    error_message = "Every public_subnet_cidrs value must be a valid IPv4 CIDR block."
  }
}

variable "private_subnet_cidrs" {
  description = "CIDR blocks for private subnets"
  type        = list(string)
  default     = ["10.0.11.0/24", "10.0.12.0/24"]

  validation {
    condition     = alltrue([for cidr in var.private_subnet_cidrs : can(cidrnetmask(cidr))])
    error_message = "Every private_subnet_cidrs value must be a valid IPv4 CIDR block."
  }
}
variable "quarantine_subnet_cidr" {
  description = "Dedicated CIDR block for the isolated incident response quarantine subnet."
  type        = string
  default     = "10.0.21.0/24"

  validation {
    condition     = can(cidrnetmask(var.quarantine_subnet_cidr))
    error_message = "quarantine_subnet_cidr must be a valid IPv4 CIDR block."
  }
}
variable "enable_application_stack" {
  description = "Create a public Application Load Balancer and a private sample web EC2 target. This incurs AWS charges."
  type        = bool
  default     = false
}

variable "alb_ingress_cidrs" {
  description = "CIDR ranges allowed to reach the public ALB on HTTP/HTTPS. Required when the application stack is enabled."
  type        = list(string)
  default     = []

  validation {
    condition = (
      (!var.enable_application_stack || length(var.alb_ingress_cidrs) > 0) &&
      alltrue([for cidr in var.alb_ingress_cidrs : can(cidrnetmask(cidr))])
    )
    error_message = "Set valid trusted client CIDRs in alb_ingress_cidrs before enabling the application stack."
  }
}

variable "alb_certificate_arn" {
  description = "Optional ACM certificate ARN in the same Region. When set, HTTP redirects to HTTPS and an HTTPS listener is created."
  type        = string
  default     = ""

  validation {
    condition     = var.alb_certificate_arn == "" || can(regex("^arn:[^:]+:acm:[^:]+:[0-9]{12}:certificate/.+$", var.alb_certificate_arn))
    error_message = "alb_certificate_arn must be empty or a valid ACM certificate ARN."
  }
}

variable "application_instance_type" {
  description = "EC2 instance type for the optional sample web application."
  type        = string
  default     = "t3.micro"
}

variable "enable_nat_gateway" {
  description = "Create one NAT Gateway for private subnet outbound access. NAT Gateway hourly and data processing charges apply."
  type        = bool
  default     = false

  validation {
    condition = (
      (!var.enable_application_stack && !var.enable_week3_lab_ec2 && !var.enable_week3_forensic_workstation) ||
      var.enable_nat_gateway
    )
    error_message = "Enable the NAT Gateway when deploying the sample application or Week 3 EC2 instances. The current module does not create the alternative VPC endpoints."
  }
}
