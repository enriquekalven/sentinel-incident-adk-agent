locals {
  required_apis = toset([
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudtrace.googleapis.com",
    "discoveryengine.googleapis.com",
    "dlp.googleapis.com",
    "logging.googleapis.com",
    "modelarmor.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
  ])

  least_privilege_roles = toset([
    "roles/aiplatform.user",
    "roles/cloudtrace.agent",
    "roles/discoveryengine.viewer",
    "roles/dlp.user",
    "roles/logging.logWriter",
    "roles/modelarmor.user",
    "roles/secretmanager.secretAccessor",
  ])
}

resource "google_project_service" "enabled_apis" {
  for_each           = local.required_apis
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "sentinel_runtime" {
  account_id   = "sentinel-adk-runtime"
  display_name = "Sentinel Incident ADK Agent Runtime Service Account"
  description  = "Least-privilege runtime identity for Vertex AI Agent Engine / Cloud Run."
  depends_on   = [google_project_service.enabled_apis]
}

resource "google_project_iam_member" "sentinel_runtime_roles" {
  for_each = local.least_privilege_roles
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.sentinel_runtime.email}"
}

resource "google_artifact_registry_repository" "sentinel_images" {
  location      = var.region
  repository_id = "sentinel-adk-agents"
  description   = "Container registry for Sentinel Incident Response ADK Agent builds."
  format        = "DOCKER"
  depends_on    = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret" "ticketing_token" {
  secret_id = "sentinel-ticketing-token"
  labels = {
    app = "sentinel-incident-adk-agent"
    env = var.environment
  }
  replication {
    auto {}
  }
  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret" "pagerduty_token" {
  secret_id = "sentinel-pagerduty-token"
  labels = {
    app = "sentinel-incident-adk-agent"
    env = var.environment
  }
  replication {
    auto {}
  }
  depends_on = [google_project_service.enabled_apis]
}

resource "google_model_armor_template" "sentinel_guardrail" {
  location    = var.region
  template_id = "sentinel-incident-guardrail"

  filter_config {
    pi_and_jailbreak_filter_settings {
      filter_enforcement = "ENABLED"
      confidence_level   = "MEDIUM_AND_ABOVE"
    }
    malicious_uri_filter_settings {
      filter_enforcement = "ENABLED"
    }
    sdp_settings {
      basic_config {
        filter_enforcement = "ENABLED"
      }
    }
  }

  depends_on = [google_project_service.enabled_apis]
}
