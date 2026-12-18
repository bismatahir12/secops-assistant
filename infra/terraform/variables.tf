variable "aws_region" {
  description = "AWS region. ap-south-1 (Mumbai) is the closest always-enabled region to Pakistan."
  type        = string
  default     = "ap-south-1"
}

variable "project" {
  description = "Name prefix for all resources. The deploy workflow assumes the default, 'secops'."
  type        = string
  default     = "secops"
}

variable "github_repo" {
  description = "GitHub repository allowed to deploy (owner/name)."
  type        = string
  default     = "bismatahir12/secops-assistant"
}

variable "create_github_oidc_provider" {
  description = "Set to false if this AWS account already has the GitHub OIDC provider."
  type        = bool
  default     = true
}

variable "certificate_arn" {
  description = "Optional ACM certificate ARN. When set, the load balancer serves HTTPS and redirects HTTP to it."
  type        = string
  default     = ""
}

variable "groq_api_key" {
  description = "Optional Groq API key. Stored in Secrets Manager. Empty = offline rule-based analyst."
  type        = string
  default     = ""
  sensitive   = true
}

variable "abuseipdb_api_key" {
  description = "Optional AbuseIPDB key for live IP reputation."
  type        = string
  default     = ""
  sensitive   = true
}

variable "task_cpu" {
  type    = number
  default = 512
}

variable "task_memory" {
  type    = number
  default = 1024
}

variable "desired_count" {
  description = "Number of running app tasks. Set to 0 to pause the app (the database keeps costing money)."
  type        = number
  default     = 1
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.micro"
}

variable "db_backup_retention_days" {
  description = "Free-tier accounts only allow 1. Raise it for real use."
  type        = number
  default     = 1
}

variable "db_deletion_protection" {
  type    = bool
  default = false
}

variable "budget_alert_email" {
  description = "Email for monthly cost alerts. Strongly recommended. Empty = no budget created."
  type        = string
  default     = ""
}

variable "monthly_budget_usd" {
  type    = number
  default = 60
}
