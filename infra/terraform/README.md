# CordonPlane on one AWS VM

The [module](aws-single-vm/) prepares a single Ubuntu 24.04 amd64 EC2 host in the first sorted default subnet of the region's default VPC. It installs Docker Engine and the Compose plugin, checks out a reviewed revision and creates a systemd unit for [production Compose](../../deploy/docker-compose.prod.yml). [Caddy](../../deploy/Caddyfile) serves the console and proxies `/api/*` to the gateway. DNS, Neon PostgreSQL, Upstash Redis, backups and runtime secrets stay outside Terraform.

## Review on an authorized infrastructure runner

Use Terraform 1.6 or newer within 1.x, an existing regional EC2 key pair, a default VPC with a public default subnet and internet gateway, and an operator identity authorized to manage the declared resources. Optional KMS mode also needs IAM role, policy, instance profile and PassRole permissions. Protect state and plan files with encryption, locking and restricted access. The example uses local state unless you configure a backend.

```sh
cd infra/terraform/aws-single-vm
cp terraform.tfvars.example terraform.tfvars
# Edit the copy before planning.
terraform init
terraform validate
terraform plan -out=review.tfplan
```

Replace the sample domain, key pair name and documentation-only SSH CIDR with your actual DNS name, EC2 key pair name and operator IPv4 address with /32. Use a compatible x86 instance. The default `repo_ref` is the published `v1.2.0` tag. To pin a specific commit, use a reviewed SHA. Keep credentials out of URLs, variables and cloud-init. The checkout must be readable anonymously. For a private repository, use a trusted readable mirror or complete the fetch on the host with separately managed, short-lived read access. Verify the checkout before starting anything as root.

Review the plan and authorize provisioning separately. The [CI workflow](../../.github/workflows/terraform-ci.yml) runs formatting, backend-free initialization and validation only. It has no cloud credentials. It cannot verify subnet routing, checkout access, bootstrap success, available memory or TLS issuance.

## Hand off secrets after provisioning

1. Retrieve `instance_public_ip`, `instance_id`, `security_group_id` and, if enabled, `kms_key_id` from Terraform outputs. Point the domain A record to the IP. Remove incorrect AAAA records. Verify the host key before connecting as `ubuntu`.
2. On the **remote VM**, check `sudo cloud-init status --wait` and `sudo git -C /opt/cordonplane rev-parse HEAD`. Resolve any checkout failure before continuing. The bootstrap deliberately leaves the service disabled pending handoff.
3. Apply migrations separately through `0008_vault_keys` using the owner connection. Follow the [deployment settings](../../docs/DEPLOYMENT.md#runtime-settings). Deliver the gateway's private .env file via secure transfer or a secret manager to `/etc/cordonplane/gateway.env`, owned by root with mode 0600 in the mode-0700 directory. Keep it outside the checkout. Use restricted credentials for both runtime database URLs. Include the Upstash TLS URI, independent signing and wrapping keys, and reviewed production overrides. Do not copy development credentials or expose secrets in command history.
4. On the VM run `sudo systemctl enable --now cordonplane.service`. Check `sudo systemctl status cordonplane.service` and the [HTTPS smoke checks](../../docs/DEPLOYMENT.md#post-deploy-smoke-checks). The first start builds images. Allow extra disk and memory for builds. Restart the unit after changing the file.

## Security and lifecycle

- Only TCP 80 and 443 are public. TCP 22 uses the required operator CIDR. No application ports are published directly. Keep default VPC routing and network ACLs under review. Outbound access is unrestricted. Production Compose opts into private upstreams for the sandbox, so restrict egress separately.
- The 30 GiB gp3 root disk is encrypted. IMDSv2 is required with hop limit one. Keep SSH keys private, patch the host and restrict Docker access to trusted administrators. A single host has no failover. A new AMI or modified bootstrap can replace the VM, losing local volumes, certificates and secret files. Plan backup, restore and DNS changes before replacement. The auto-assigned IPv4 address may change after stop/start.
- `kms_key_creation=true` creates a rotating symmetric customer-managed key plus an EC2 role limited to Encrypt and Decrypt on that key for the v2 provider and SIEM contexts. The [gateway KMS client](../../gateway/app/core/keys.py) reads explicit signing credentials from settings. It does not fetch instance profile credentials. The default is local wrapping. For AWS mode arrange secure credential delivery and renewal and follow the [rotation runbook](../../docs/RUNBOOK.md#rotate-secrets). Never place credentials in Terraform.
- Before teardown, migrate every dependent envelope and retain backup decryption access. Disabling KMS creation or destroying the stack schedules key deletion with a 30-day window. Pending deletion makes a key unavailable. Retain the key under separate management if still needed. From the same module and state review `terraform plan -destroy` and run `terraform destroy` only after explicit approval. External services and DNS remain your responsibility.

## Verify the release revision

Before deploying, compare `repo_ref` with the full reviewed main commit in the [release checklist](../../docs/RELEASE.md). Record the Terraform CI run URL and head SHA. Verify that formatting, initialization with the backend disabled and validation all passed. These checks do not provision infrastructure or exercise the running gateway.

On the host, run `git rev-parse HEAD` in the checkout before starting services. Stop if the result differs from the reviewed SHA. Use the [deployment checks](../../deploy/README.md) to verify the running revision.

## Cost example

Illustrative Linux On-Demand estimate for 730 hours in us-east-1, before credits and tax. Check the [AWS calculator](https://calculator.aws/) for the selected region and date.

| Item | Calculation | USD |
| --- | --- | ---: |
| [t3.small](https://comparecloudservices.com/providers/aws/services/amazon-ec2/pricing/t3-small) | 730 ? $0.0208 | 15.18 |
| [gp3 storage](https://aws.amazon.com/ebs/pricing/) | 30 ? $0.08 per GB-month | 2.40 |
| [Public IPv4](https://aws.amazon.com/vpc/pricing/) | 730 ? $0.005 | 3.65 |
| Base estimate | One VM and disk | **21.23** |

[Optional KMS](https://aws.amazon.com/kms/pricing/) starts at $1 per key-month plus applicable requests and rotation charges. CPU surplus credits, transfer, snapshots, DNS, managed databases and external providers can add charges. Stopping compute does not remove storage costs. The default t3.small has only 2 GiB RAM. Size up if the build or NLP workload exhausts memory.
