variable "project_id" {
  description = "Google Cloud Project ID where Sentinel Incident Agent resources are provisioned."
  type        = string
}

variable "region" {
  description = "Primary Google Cloud region for Vertex AI Agent Engine, Model Armor, and Artifact Registry."
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "prod"
}
