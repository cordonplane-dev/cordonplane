data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "public" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
  filter {
    name   = "default-for-az"
    values = ["true"]
  }
}

data "aws_ami" "ubuntu" {
  owners      = ["099720109477"]
  most_recent = true

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
  filter {
    name   = "state"
    values = ["available"]
  }
}

resource "aws_security_group" "vm" {
  name_prefix = "cordonplane-"
  description = "Caddy and restricted operator SSH"
  vpc_id      = data.aws_vpc.default.id
}

resource "aws_vpc_security_group_ingress_rule" "caddy" {
  for_each          = toset(["80", "443"])
  security_group_id = aws_security_group.vm.id
  ip_protocol       = "tcp"
  from_port         = tonumber(each.key)
  to_port           = tonumber(each.key)
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.vm.id
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = var.ssh_allowed_cidr
}

resource "aws_vpc_security_group_egress_rule" "outbound" {
  security_group_id = aws_security_group.vm.id
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_kms_key" "vault" {
  count                   = var.kms_key_creation ? 1 : 0
  description             = "CordonPlane vault wrapping key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_iam_role" "vm" {
  count       = var.kms_key_creation ? 1 : 0
  name_prefix = "cordonplane-"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"

    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "vault" {
  count = var.kms_key_creation ? 1 : 0
  role  = aws_iam_role.vm[0].id

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Encrypt", "kms:Decrypt"]
      Resource = aws_kms_key.vault[0].arn

      Condition = {
        StringEquals = {
          "kms:EncryptionContext:format"        = "cordonplane/v2"
          "kms:EncryptionContext:resource_type" = ["provider", "siem"]
        }
      }
    }]
  })
}

resource "aws_iam_instance_profile" "vm" {
  count       = var.kms_key_creation ? 1 : 0
  name_prefix = "cordonplane-"
  role        = aws_iam_role.vm[0].name
}

resource "aws_instance" "vm" {
  ami                         = data.aws_ami.ubuntu.id
  instance_type               = var.instance_type
  subnet_id                   = sort(data.aws_subnets.public.ids)[0]
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.vm.id]
  key_name                    = var.key_name
  iam_instance_profile        = var.kms_key_creation ? aws_iam_instance_profile.vm[0].name : null
  user_data_replace_on_change = true

  user_data = templatefile("${path.module}/bootstrap.sh.tftpl", {
    domain   = var.domain_name
    repo_url = var.repo_url
    repo_ref = var.repo_ref
  })

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 30
    encrypted   = true
  }

  tags       = { Name = "cordonplane" }
  depends_on = [aws_vpc_security_group_egress_rule.outbound]
}
