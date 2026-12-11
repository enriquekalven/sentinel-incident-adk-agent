output "runtime_service_account_email" {
  description = "Least-privilege runtime service account email for ADK / Agents CLI deployment."
  value       = google_service_account.sentinel_runtime.email
}

output "artifact_registry_repo" {
  description = "Artifact Registry repository path."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.sentinel_images.repository_id}"
}

output "model_armor_template_name" {
  description = "Full resource name of the provisioned Model Armor guardrail template."
  value       = google_model_armor_template.sentinel_guardrail.name
}

output "ticketing_secret_id" {
  description = "Secret Manager ID for ticketing API authentication."
  value       = google_secret_manager_secret.ticketing_token.secret_id
}
