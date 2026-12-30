# Reference AWS foundation for running AegisSRE in production EKS:
# - KMS CMK with rotation encrypting audit archives and SNS escalation alerts
# - S3 Object Lock (WORM) bucket for immutable SHA-256 audit ledger export
# - SNS FIFO/standard topic for high-severity human escalation
# - Least-privilege IAM Role for Service Accounts (IRSA)

resource "aws_kms_key" "aegis" {
  description             = "${var.name_prefix} encryption key for audit archives and escalation alerts"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags                    = var.tags
}

resource "aws_s3_bucket" "audit_archive" {
  bucket_prefix       = "${var.name_prefix}-audit-"
  object_lock_enabled = true
  force_destroy       = false
  tags                = var.tags
}

resource "aws_s3_bucket_public_access_block" "audit_archive" {
  bucket                  = aws_s3_bucket.audit_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.aegis.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.audit_retention_days
    }
  }
}

resource "aws_sns_topic" "escalations" {
  name              = "${var.name_prefix}-escalations-${var.environment}"
  kms_master_key_id = aws_kms_key.aegis.id
  tags              = var.tags
}

data "aws_iam_policy_document" "irsa_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_provider_url}:sub"
      values   = ["system:serviceaccount:${var.kubernetes_namespace}:${var.kubernetes_service_account}"]
    }
  }
}

resource "aws_iam_role" "aegis_irsa" {
  name               = "${var.name_prefix}-irsa-${var.environment}"
  assume_role_policy = data.aws_iam_policy_document.irsa_assume.json
  tags               = var.tags
}

data "aws_iam_policy_document" "aegis_least_privilege" {
  statement {
    sid       = "WriteImmutableAuditArchive"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit_archive.arn}/audit/*"]
  }

  statement {
    sid       = "PublishEscalationAlerts"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.escalations.arn]
  }

  statement {
    sid       = "EncryptAuditAndAlerts"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.aegis.arn]
  }
}

resource "aws_iam_role_policy" "aegis_least_privilege" {
  name   = "${var.name_prefix}-least-privilege"
  role   = aws_iam_role.aegis_irsa.id
  policy = data.aws_iam_policy_document.aegis_least_privilege.json
}
