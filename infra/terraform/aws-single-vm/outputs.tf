output "instance_public_ip" {
  value = aws_instance.vm.public_ip
}

output "instance_id" {
  value = aws_instance.vm.id
}

output "security_group_id" {
  value = aws_security_group.vm.id
}

output "kms_key_id" {
  value = var.kms_key_creation ? aws_kms_key.vault[0].key_id : null
}
