# Written for CloudDoctor's tests. Not copied from any real account.
resource "aws_iam_role_policy" "app" {
  name = "app"
  role = aws_iam_role.app.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "arn:aws:s3:::example-bucket/*"
      },
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = aws_s3_bucket.data.arn
      },
    ]
  })
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = <<-EOF
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]}
  EOF
}

data "aws_iam_policy_document" "public_read" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-bucket/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}

resource "aws_s3_bucket_policy" "data" {
  bucket = "example-bucket"
  policy = data.aws_iam_policy_document.public_read.json
}

resource "aws_sqs_queue_policy" "jobs" {
  queue_url = "https://example.invalid/jobs"
  policy    = file("${path.module}/jobs.json")
}
