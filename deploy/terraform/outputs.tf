output "irsa_role_arn" {
  description = "IAM Role ARN to annotate on the Kubernetes ServiceAccount."
  value       = aws_iam_role.aegis_irsa.arn
}

output "audit_bucket_name" {
  description = "WORM S3 bucket receiving immutable audit log exports."
  value       = aws_s3_bucket.audit_archive.bucket
}

output "escalation_topic_arn" {
  description = "SNS topic ARN for high-severity SRE escalations."
  value       = aws_sns_topic.escalations.arn
}
