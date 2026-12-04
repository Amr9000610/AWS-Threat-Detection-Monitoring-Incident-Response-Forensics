
# ============================================================
# CLOUDWATCH LOG GROUPS
# ============================================================

resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/aws/cloudtrail/${var.project_name}"
  retention_in_days = var.cloudwatch_retention_days
}

resource "aws_cloudwatch_log_group" "vpc_flow" {
  count             = var.enable_vpc_flow_logs ? 1 : 0
  name              = "/aws/vpc/flowlogs/${var.project_name}"
  retention_in_days = var.cloudwatch_retention_days
}


# ============================================================
# METRIC FILTERS - SECURITY MONITORING
# ============================================================

# 1. Detect failed console sign-in attempts.
resource "aws_cloudwatch_log_metric_filter" "console_login_failures" {
  name           = "${var.project_name}-console-login-failures"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventName = ConsoleLogin) && ($.errorMessage = \"Failed authentication\") }"

  metric_transformation {
    name      = "ConsoleLoginFailures"
    namespace = "${var.project_name}/Security"
    value     = "1"
  }
}

# 2. Detect unauthorized API calls.
resource "aws_cloudwatch_log_metric_filter" "unauthorized_api_calls" {
  name           = "${var.project_name}-unauthorized-api-calls"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.errorCode = *UnauthorizedOperation) || ($.errorCode = AccessDenied*) }"

  metric_transformation {
    name      = "UnauthorizedApiCalls"
    namespace = "${var.project_name}/Security"
    value     = "1"
  }
}

# 3. Detect IAM security changes.
resource "aws_cloudwatch_log_metric_filter" "iam_changes" {
  name           = "${var.project_name}-iam-changes"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventSource = iam.amazonaws.com) && (($.eventName = CreateAccessKey) || ($.eventName = CreateLoginProfile) || ($.eventName = CreatePolicy) || ($.eventName = CreateRole) || ($.eventName = AttachRolePolicy) || ($.eventName = PutRolePolicy) || ($.eventName = AddUserToGroup) || ($.eventName = UpdateAssumeRolePolicy) || ($.eventName = DeleteAccessKey)) }"

  metric_transformation {
    name      = "IamSecurityChanges"
    namespace = "${var.project_name}/Security"
    value     = "1"
  }
}

# 4. Detect root account usage.
resource "aws_cloudwatch_log_metric_filter" "root_account_usage" {
  name           = "${var.project_name}-root-account-usage"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ $.userIdentity.type = \"Root\" && $.eventType != \"AwsServiceEvent\" }"

  metric_transformation {
    name      = "RootAccountUsage"
    namespace = "${var.project_name}/Security"
    value     = "1"
  }
}

# 5. Detect CloudTrail configuration changes.
resource "aws_cloudwatch_log_metric_filter" "cloudtrail_changes" {
  name           = "${var.project_name}-cloudtrail-changes"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventSource = cloudtrail.amazonaws.com) && (($.eventName = StopLogging) || ($.eventName = DeleteTrail) || ($.eventName = UpdateTrail)) }"

  metric_transformation {
    name      = "CloudTrailConfigurationChanges"
    namespace = "${var.project_name}/Security"
    value     = "1"
  }
}


# ============================================================
# S3 SECURITY METRIC FILTERS
# ============================================================

# 6. Detect changes to S3 bucket policies.
resource "aws_cloudwatch_log_metric_filter" "s3_bucket_policy_changes" {
  name           = "${var.project_name}-s3-bucket-policy-changes"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventSource = s3.amazonaws.com) && ($.eventName = PutBucketPolicy) }"

  metric_transformation {
    name      = "S3BucketPolicyChanges"
    namespace = "${var.project_name}/Security"
    value     = "1"
  }
}

# 7. Detect changes to S3 bucket ACLs.
resource "aws_cloudwatch_log_metric_filter" "s3_bucket_acl_changes" {
  name           = "${var.project_name}-s3-bucket-acl-changes"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventSource = s3.amazonaws.com) && ($.eventName = PutBucketAcl) }"

  metric_transformation {
    name      = "S3BucketAclChanges"
    namespace = "${var.project_name}/Security"
    value     = "1"
  }
}

# 8. Detect deletion of S3 Public Access Block.
resource "aws_cloudwatch_log_metric_filter" "s3_public_access_block_changes" {
  name           = "${var.project_name}-s3-public-access-block-changes"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventSource = s3.amazonaws.com) && ($.eventName = DeletePublicAccessBlock) }"

  metric_transformation {
    name      = "S3PublicAccessBlockChanges"
    namespace = "${var.project_name}/Security"
    value     = "1"
  }
}

# 9. Detect deletion of S3 bucket encryption configuration.
resource "aws_cloudwatch_log_metric_filter" "s3_encryption_changes" {
  name           = "${var.project_name}-s3-encryption-changes"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventSource = s3.amazonaws.com) && ($.eventName = DeleteBucketEncryption) }"

  metric_transformation {
    name      = "S3EncryptionChanges"
    namespace = "${var.project_name}/Security"
    value     = "1"
  }
}


# ============================================================
# CLOUDWATCH METRIC ALARMS
# ============================================================

# 1. Failed console sign-in alarm.
resource "aws_cloudwatch_metric_alarm" "console_login_failures" {
  alarm_name          = "${var.project_name}-console-login-failures"
  alarm_description   = "One or more failed AWS Management Console sign-in attempts."
  namespace           = "${var.project_name}/Security"
  metric_name         = "ConsoleLoginFailures"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

# 2. Unauthorized API calls alarm.
resource "aws_cloudwatch_metric_alarm" "unauthorized_api_calls" {
  alarm_name          = "${var.project_name}-unauthorized-api-calls"
  alarm_description   = "One or more AWS API calls were denied."
  namespace           = "${var.project_name}/Security"
  metric_name         = "UnauthorizedApiCalls"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

# 3. IAM security changes alarm.
resource "aws_cloudwatch_metric_alarm" "iam_changes" {
  alarm_name          = "${var.project_name}-iam-security-changes"
  alarm_description   = "A monitored IAM security configuration change occurred."
  namespace           = "${var.project_name}/Security"
  metric_name         = "IamSecurityChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

# 4. Root account usage alarm.
resource "aws_cloudwatch_metric_alarm" "root_account_usage" {
  alarm_name          = "${var.project_name}-root-account-usage"
  alarm_description   = "Root account activity detected. Investigate immediately."
  namespace           = "${var.project_name}/Security"
  metric_name         = "RootAccountUsage"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

# 5. CloudTrail configuration changes alarm.
resource "aws_cloudwatch_metric_alarm" "cloudtrail_changes" {
  alarm_name          = "${var.project_name}-cloudtrail-configuration-changes"
  alarm_description   = "CloudTrail logging configuration was changed."
  namespace           = "${var.project_name}/Security"
  metric_name         = "CloudTrailConfigurationChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}


# ============================================================
# S3 SECURITY METRIC ALARMS
# ============================================================

# 6. S3 bucket policy changes alarm.
resource "aws_cloudwatch_metric_alarm" "s3_bucket_policy_changes" {
  alarm_name          = "${var.project_name}-s3-bucket-policy-changes"
  alarm_description   = "An S3 bucket policy was modified. Review the change for unintended public or unauthorized access."
  namespace           = "${var.project_name}/Security"
  metric_name         = "S3BucketPolicyChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

# 7. S3 bucket ACL changes alarm.
resource "aws_cloudwatch_metric_alarm" "s3_bucket_acl_changes" {
  alarm_name          = "${var.project_name}-s3-bucket-acl-changes"
  alarm_description   = "An S3 bucket ACL was modified. Review the change for public or unauthorized access."
  namespace           = "${var.project_name}/Security"
  metric_name         = "S3BucketAclChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

# 8. S3 Public Access Block deletion alarm.
resource "aws_cloudwatch_metric_alarm" "s3_public_access_block_changes" {
  alarm_name          = "${var.project_name}-s3-public-access-block-changes"
  alarm_description   = "S3 Public Access Block was deleted. Investigate immediately."
  namespace           = "${var.project_name}/Security"
  metric_name         = "S3PublicAccessBlockChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

# 9. S3 bucket encryption deletion alarm.
resource "aws_cloudwatch_metric_alarm" "s3_encryption_changes" {
  alarm_name          = "${var.project_name}-s3-encryption-changes"
  alarm_description   = "S3 bucket encryption configuration was deleted. Investigate immediately."
  namespace           = "${var.project_name}/Security"
  metric_name         = "S3EncryptionChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}
