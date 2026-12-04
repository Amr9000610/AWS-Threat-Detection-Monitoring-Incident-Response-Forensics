output "aws_account_id" {
  description = "AWS account ID."
  value       = data.aws_caller_identity.current.account_id
}
output "central_logs_bucket_name" {
  description = "Central log bucket."
  value       = aws_s3_bucket.central_logs.bucket
}
output "cloudtrail_name" {
  value = aws_cloudtrail.account_trail.name
}
output "cloudtrail_cloudwatch_log_group" {
  value = aws_cloudwatch_log_group.cloudtrail.name
}
output "vpc_flow_log_id" {
  value = try(aws_flow_log.vpc[0].id, null)
}
output "vpc_flow_cloudwatch_log_group" {
  value = try(aws_cloudwatch_log_group.vpc_flow[0].name, null)
}
output "config_recorder_name" {
  value = try(aws_config_configuration_recorder.main[0].name, null)
}
output "s3_access_logs_bucket_name" {
  value = aws_s3_bucket.s3_access_logs.bucket
}
output "sample_application_bucket_name" {
  value = aws_s3_bucket.application_data.bucket
}
output "elb_logs_bucket_name" {
  value = aws_s3_bucket.elb_logs.bucket
}
output "athena_database_name" {
  value = aws_athena_database.logs.name
}
output "athena_workgroup_name" {
  value = aws_athena_workgroup.security.name
}
output "cloudtrail_glue_database_name" {
  value = aws_glue_catalog_database.cloudtrail.name
}
output "cloudtrail_glue_table_name" {
  value = aws_glue_catalog_table.cloudtrail.name
}
output "security_alerts_sns_topic_arn" {
  description = "SNS topic ARN."
  value       = aws_sns_topic.security_alerts.arn
}

output "application_alb_dns_name" {
  description = "Public DNS name of the optional application ALB; null unless enabled."
  value       = try(aws_lb.application[0].dns_name, null)
}

output "application_alb_arn" {
  description = "ARN of the optional application ALB; null unless enabled."
  value       = try(aws_lb.application[0].arn, null)
}

output "application_target_group_arn" {
  description = "Target group ARN for the sample application; null unless enabled."
  value       = try(aws_lb_target_group.application[0].arn, null)
}

output "application_instance_ids" {
  description = "Private sample application EC2 instance IDs; empty unless enabled."
  value       = aws_instance.application[*].id
}

output "default_security_group_id" {
  description = "ID of the hardened VPC default security group."
  value       = aws_default_security_group.main.id
}

output "application_alb_security_group_id" {
  description = "ALB security group ID; null unless the application stack is enabled."
  value       = try(aws_security_group.alb[0].id, null)
}
