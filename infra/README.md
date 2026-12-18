# Deploying SecOps Assistant to AWS

```
 GitHub push ──► CI (pytest) ──► Deploy workflow ──OIDC──► AWS
                                   build image ► ECR ► new ECS task definition ► Fargate
 Internet ► Application Load Balancer ► ECS Fargate (FastAPI) ► RDS PostgreSQL (private)
            secrets in Secrets Manager · logs in CloudWatch · budget alert by email
```

| Piece | AWS service | Why |
|---|---|---|
| Image registry | ECR (scan on push) | stores the Docker image |
| App | ECS Fargate | runs the container, no servers to patch |
| Entry point | Application Load Balancer | health checks, optional HTTPS |
| Database | RDS PostgreSQL 16, encrypted, not publicly accessible | only the app's security group can reach port 5432 |
| Secrets | Secrets Manager | JWT key, DB URL, optional Groq/AbuseIPDB keys, never in the image or repo |
| Deploy auth | IAM OIDC role | GitHub gets short-lived credentials, scoped to this repo's `main` branch |
| Logs | CloudWatch Logs | `/ecs/secops`, 14 days |
| Cost guard | AWS Budgets | email at 80% actual and 100% forecast |

## Cost: read this first
This is **not free**. Roughly **USD 50-70 per month while running** (Fargate task, RDS, load balancer, public IPv4 addresses and a few secrets; prices vary by region). Set `budget_alert_email`, and run `terraform destroy` when you are done showing it off. To pause only the app, set `desired_count = 0` and apply; the database and load balancer keep billing.

## One-time setup
1. **AWS account.** Create an IAM Identity Center user or an IAM user with admin rights for this setup. Do not use the root user. Enable MFA.
2. **Install tools** (Codespaces terminal):
   ```bash
   # Terraform
   wget -O- https://apt.releases.hashicorp.com/gpg | sudo gpg --dearmor -o /usr/share/keyrings/hashicorp-archive-keyring.gpg
   echo "deb [signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/hashicorp.list
   sudo apt update && sudo apt install -y terraform
   # AWS CLI
   curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o awscliv2.zip && unzip -q awscliv2.zip && sudo ./aws/install
   ```
3. **Log in to AWS** from the terminal: `aws configure` (access key of the admin user) or `aws configure sso`. Check with `aws sts get-caller-identity`.

## Create the infrastructure
```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars   # set budget_alert_email; optionally groq_api_key
terraform init
terraform plan                                  # read what it will create
terraform apply                                 # type yes; takes ~10 minutes (the database is slow)
```
Terraform prints `app_url`, `github_actions_role_arn` and more. The ECS service will report failing tasks for now: there is no image in ECR yet. That is expected.

## Connect GitHub and deploy
1. GitHub repo, **Settings, Secrets and variables, Actions, Variables tab, New repository variable**:
   - `AWS_ROLE_ARN` = the `github_actions_role_arn` output
   - `AWS_REGION` = `ap-south-1` (or your region)
2. **Actions tab, "Deploy to AWS", Run workflow.** It builds the image, pushes it to ECR, registers a new task definition and waits for the service to become healthy.
3. Open the `app_url` output in a browser, sign up and click **Load demo data**.

From now on every push to `main` runs tests, and if they pass, deploys automatically.

## Check on it
```bash
aws logs tail /ecs/secops --follow --region ap-south-1
aws ecs describe-services --cluster secops --services secops --region ap-south-1 \
  --query 'services[0].{running:runningCount,desired:desiredCount,events:events[0:3].message}'
```

## Tear it all down
```bash
cd infra/terraform && terraform destroy
```

## Security notes and limits
* **HTTP only until you add a certificate.** Logins and tokens cross the internet unencrypted over plain HTTP, so use this for a demo only. For HTTPS: register a domain, request an ACM certificate in the same region, validate it by DNS, put its ARN in `certificate_arn`, apply, and point a CNAME at the load balancer.
* **Default VPC, public subnets.** Tasks get public IPs because the default VPC has no NAT gateway (about USD 30/month extra). The security groups still only let the load balancer reach the app and only the app reach the database. A production setup would use a custom VPC with private subnets.
* **Terraform state holds secrets** (the generated DB and JWT secrets). `.gitignore` keeps it out of git. For a team, use an encrypted S3 backend.
* **No WAF or rate limiting yet.** The load balancer is open to the internet; consider AWS WAF and app-level rate limits before real use.
* **Tables are created at app startup** (`create_all`). Add Alembic migrations before changing the schema on live data.
* **Not tested against a real AWS account here.** The files pass syntax checks only. If `terraform plan` or the deploy workflow reports an error, paste it to fix it.
