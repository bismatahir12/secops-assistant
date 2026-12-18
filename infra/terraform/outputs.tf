output "app_url" {
  description = "Open this in a browser once the first deploy has finished."
  value       = "${local.https ? "https" : "http"}://${aws_lb.app.dns_name}"
}

output "github_actions_role_arn" {
  description = "Save as the AWS_ROLE_ARN variable in GitHub (Settings > Secrets and variables > Actions > Variables)."
  value       = aws_iam_role.github_deploy.arn
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "ecs_cluster" {
  value = aws_ecs_cluster.main.name
}

output "ecs_service" {
  value = aws_ecs_service.app.name
}

output "database_endpoint" {
  value = aws_db_instance.db.address
}
