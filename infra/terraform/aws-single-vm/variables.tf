variable "region" {
  type    = string
  default = "us-east-1"
}

variable "instance_type" {
  type    = string
  default = "t3.small"
}

variable "domain_name" {
  type        = string
  description = "Public DNS name for Caddy, without scheme or path."
  validation {
    condition     = length(var.domain_name) <= 253 && can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}$", var.domain_name))
    error_message = "Provide a lowercase DNS hostname."
  }
}

variable "ssh_allowed_cidr" {
  type        = string
  description = "Operator IPv4 CIDR. Prefer a single address (/32)."
  validation {
    condition     = can(cidrnetmask(var.ssh_allowed_cidr)) && can(regex("/([1-9]|[12][0-9]|3[0-2])$", var.ssh_allowed_cidr))
    error_message = "Use a restricted IPv4 network with prefix length 1 through 32."
  }
}

variable "key_name" {
  type        = string
  description = "Existing EC2 key pair name in the selected region."
}

variable "repo_url" {
  type    = string
  default = "https://github.com/cordonplane-dev/cordonplane.git"
  validation {
    condition     = can(regex("^https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+$", var.repo_url))
    error_message = "Supply a credential-free HTTPS Git URL."
  }
}

variable "repo_ref" {
  type    = string
  default = "v1.1.0"
  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._/-]*$", var.repo_ref))
    error_message = "Provide a trusted ref or commit SHA."
  }
}

variable "kms_key_creation" {
  type    = bool
  default = false
}
