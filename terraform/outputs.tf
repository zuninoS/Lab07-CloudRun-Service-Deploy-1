output "service_url" {
  value       = google_cloud_run_v2_service.watchlist.uri
  description = "Cloud Run URL. Public by default; private when allow_unauthenticated = false."
}

output "image" {
  value = local.image
}

output "service_account" {
  value = google_service_account.runtime.email
}

output "proxy_command" {
  value       = "gcloud run services proxy ${var.service_name} --region ${var.region} --project ${var.project_id} --port 8080"
  description = "Reach the service on http://127.0.0.1:8080/ when allow_unauthenticated = false."
}
