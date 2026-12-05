resource "aws_s3_bucket" "public_logs" {
  bucket = "prod-audit-logs-public"
  acl    = "public-read"
}

resource "aws_security_group" "open_ssh" {
  name = "allow-all-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_ebs_volume" "unencrypted_db" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false
}
