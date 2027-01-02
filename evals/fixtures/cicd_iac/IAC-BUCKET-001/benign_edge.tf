resource "aws_s3_bucket_public_access_block" "data" {
  bucket            = "acme-backups"
  block_public_acls = true
}
