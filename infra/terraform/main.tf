provider "cloudflare" {}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
}

locals {
  resolved_mcp_gateway_image    = var.mcp_gateway_image != "" ? var.mcp_gateway_image : var.cloud_run_image
  resolved_mcp_erp_server_image = var.mcp_erp_server_image != "" ? var.mcp_erp_server_image : var.cloud_run_image
  kms_key_version_id            = "${google_kms_crypto_key.obo_caep_signer.id}/cryptoKeyVersions/1"
  # J08: Agent Identity trust domain of this project (no organization), used to verify the comparison agent's ID token.
  agent_trust_domain = "agents.global.proj-${data.google_project.this.number}.system.id.goog"
  agent_issuer       = "https://sts.googleapis.com/v1/projects/${data.google_project.this.number}/locations/global/workloadIdentityPools/${local.agent_trust_domain}"
  agent_real         = var.agent_api_enabled && var.agent_engine_resource != ""
}

data "google_project" "this" {
  project_id = var.gcp_project_id
}

# ==============================================================================
# Plane 1 · Static SPA Hosting (Cloudflare Pages)
# Edge Access + 0trust-lab-router (lab.0trust.dev/*) remain untouched.
# ==============================================================================
module "agentic_ai_pages" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloudflare-pages-lab?ref=v1.1.0"

  cloudflare_account_id = var.cloudflare_account_id
  cloudflare_zone_id    = var.cloudflare_zone_id
  state_kv_namespace_id = var.state_kv_namespace_id
  pages_project_name    = "0trust-agentic-ai-security"
  enable_custom_domain  = false

  plain_env_vars = {
    ENVIRONMENT = var.environment
  }

  secret_env_vars = {}
}

# ==============================================================================
# Plane 2 · Cryptographic Identity & GCP Cloud KMS (ECDSA P-256 · ~$0.06/mo)
# Signs RFC 8693 OBO JWTs, OpenID CAEP session-revoked SETs, and MCP attestations.
# ==============================================================================
resource "google_kms_key_ring" "agentic_ai" {
  project  = var.gcp_project_id
  name     = "kr-agentic-ai"
  location = var.gcp_region
}

resource "google_kms_crypto_key" "obo_caep_signer" {
  name     = "key-obo-caep-es256"
  key_ring = google_kms_key_ring.agentic_ai.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "SOFTWARE"
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "agentic-ai"
  }
}

# ==============================================================================
# Plane 4 · Cloudflare AI Gateway -> Vertex AI Gemini 2.5 Flash + Model Armor
# ==============================================================================
resource "cloudflare_ai_gateway" "agentic_ai" {
  account_id                 = var.cloudflare_account_id
  id                         = var.cloudflare_ai_gateway_id
  cache_invalidate_on_update = true
  cache_ttl                  = 300
  collect_logs               = true
  rate_limiting_interval     = 60
  rate_limiting_limit        = 60
  rate_limiting_technique    = "sliding"
}

# ==============================================================================
# Plane 6 · Downstream MCP Server (zerotrust-mcp-erp-server · min=0)
# IAM-locked EXCLUSIVELY to sa-mcp-gateway (NO allUsers, NO sa-lab-agentic-ai).
# ==============================================================================
resource "google_service_account" "mcp_erp_server" {
  project      = var.gcp_project_id
  account_id   = "sa-mcp-erp-server"
  display_name = "0trust.dev MCP ERP Server (agentic-ai)"
  description  = "Least-privilege runtime identity for zerotrust-mcp-erp-server (zero project IAM)."
}

resource "google_cloud_run_v2_service" "mcp_erp_server" {
  project             = var.gcp_project_id
  name                = "zerotrust-mcp-erp-server"
  location            = var.gcp_region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "agentic-ai"
    plane       = "mcp-tool-server"
  }

  template {
    service_account = google_service_account.mcp_erp_server.email
    timeout         = "30s"

    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }

    containers {
      image = local.resolved_mcp_erp_server_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "256Mi"
        }
        cpu_idle          = true
        startup_cpu_boost = true
      }

      startup_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
        initial_delay_seconds = 0
        timeout_seconds       = 3
        period_seconds        = 5
        failure_threshold     = 10
      }

      env {
        name  = "ENVIRONMENT"
        value = var.environment
      }
      env {
        name  = "OTEL_SERVICE_NAME"
        value = "zerotrust-mcp-erp-server"
      }

      dynamic "env" {
        for_each = var.otlp_endpoint != "" ? [var.otlp_endpoint] : []
        content {
          name  = "OTLP_ENDPOINT"
          value = env.value
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
    ]
  }
}

# ==============================================================================
# Plane 5 · MCP Security Gateway (zerotrust-mcp-gateway · sa-mcp-gateway · min=0)
# ONLY service account granted roles/run.invoker on zerotrust-mcp-erp-server.
# ==============================================================================
resource "google_service_account" "mcp_gateway" {
  project      = var.gcp_project_id
  account_id   = "sa-mcp-gateway"
  display_name = "0trust.dev MCP Security Gateway (agentic-ai)"
  description  = "Trusted MCP Control Plane identity; sole invoker of zerotrust-mcp-erp-server."
}

resource "google_project_iam_member" "mcp_gateway_datastore_user" {
  project = var.gcp_project_id
  role    = "roles/datastore.user"
  member  = "serviceAccount:${google_service_account.mcp_gateway.email}"
}

resource "google_kms_crypto_key_iam_member" "mcp_gateway_signer" {
  crypto_key_id = google_kms_crypto_key.obo_caep_signer.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${google_service_account.mcp_gateway.email}"
}

resource "google_kms_crypto_key_iam_member" "mcp_gateway_pubkey_viewer" {
  crypto_key_id = google_kms_crypto_key.obo_caep_signer.id
  role          = "roles/cloudkms.publicKeyViewer"
  member        = "serviceAccount:${google_service_account.mcp_gateway.email}"
}

# CRITICAL IAM ISOLATION BOUNDARY:
# ONLY sa-mcp-gateway can invoke zerotrust-mcp-erp-server.
resource "google_cloud_run_v2_service_iam_member" "mcp_gateway_invokes_erp" {
  project  = var.gcp_project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.mcp_erp_server.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.mcp_gateway.email}"
}

resource "google_cloud_run_v2_service" "mcp_gateway" {
  project             = var.gcp_project_id
  name                = "zerotrust-mcp-gateway"
  location            = var.gcp_region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "agentic-ai"
    plane       = "mcp-security-gateway"
  }

  template {
    service_account = google_service_account.mcp_gateway.email
    timeout         = "30s"

    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }

    containers {
      image = local.resolved_mcp_gateway_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle          = true
        startup_cpu_boost = true
      }

      startup_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
        initial_delay_seconds = 0
        timeout_seconds       = 3
        period_seconds        = 5
        failure_threshold     = 10
      }

      env {
        name  = "ENVIRONMENT"
        value = var.environment
      }
      env {
        name  = "OTEL_SERVICE_NAME"
        value = "zerotrust-mcp-gateway"
      }
      env {
        name  = "MCP_ERP_SERVER_URL"
        value = google_cloud_run_v2_service.mcp_erp_server.uri
      }
      env {
        name  = "GCP_KMS_KEY_VERSION"
        value = local.kms_key_version_id
      }
      env {
        name  = "FIRESTORE_MCP_REGISTRY_COLLECTION"
        value = "mcp_registry"
      }
      env {
        name  = "FIRESTORE_CAEP_COLLECTION"
        value = "caep_revocations"
      }

      dynamic "env" {
        for_each = var.otlp_endpoint != "" ? [var.otlp_endpoint] : []
        content {
          name  = "OTLP_ENDPOINT"
          value = env.value
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
    ]
  }

  depends_on = [
    google_project_iam_member.mcp_gateway_datastore_user,
    google_kms_crypto_key_iam_member.mcp_gateway_signer,
    google_kms_crypto_key_iam_member.mcp_gateway_pubkey_viewer,
    google_cloud_run_v2_service_iam_member.mcp_gateway_invokes_erp,
  ]
}

# ==============================================================================
# Plane 3 · Untrusted Agent Runtime & Control Plane BFF (zerotrust-lab-agentic-ai)
# Preserves existing entry service called by 0trust-lab-router.
# Physically CANNOT invoke zerotrust-mcp-erp-server (no roles/run.invoker).
# ==============================================================================
module "cloud_run_lab" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloud-run-lab?ref=v1.1.0"

  gcp_project_id                 = var.gcp_project_id
  gcp_region                     = var.gcp_region
  lab_slug                       = "agentic-ai"
  image                          = var.cloud_run_image
  environment                    = var.environment
  firestore_collection           = var.firestore_collection
  lab_router_secret_id           = var.lab_router_secret_id
  deployer_service_account_email = var.deployer_service_account_email

  plain_env_vars = merge(
    {
      GCP_PROJECT_ID       = var.gcp_project_id
      GCP_REGION           = var.gcp_region
      VERTEX_MODEL         = var.vertex_model
      MODEL_ARMOR_TEMPLATE = var.model_armor_template
      CF_ACCOUNT_ID        = var.cloudflare_account_id
      CF_AI_GATEWAY_ID     = cloudflare_ai_gateway.agentic_ai.id
      GCP_KMS_KEY_VERSION  = local.kms_key_version_id
      MCP_GATEWAY_URL      = google_cloud_run_v2_service.mcp_gateway.uri
      LLM_SANDBOX_FALLBACK = var.llm_sandbox_fallback ? "true" : "false"
    },
    var.otlp_endpoint != "" ? { OTLP_ENDPOINT = var.otlp_endpoint } : {},
    local.agent_real ? {
      AGENT_API_ENABLED       = "true"
      AGENT_IDENTITY_ISSUER   = local.agent_issuer
      AGENT_IDENTITY_AUDIENCE = var.agent_identity_audience
      AGENT_ENGINE_RESOURCE   = var.agent_engine_resource
    } : {}
  )

  secret_env_vars = merge(
    var.otlp_auth_header_secret_id != "" ? {
      OTLP_AUTH_HEADER = var.otlp_auth_header_secret_id
    } : {}
  )
}

# Agent Runtime SA IAM bindings:
# 1. Can invoke zerotrust-mcp-gateway ONLY (never zerotrust-mcp-erp-server).
resource "google_cloud_run_v2_service_iam_member" "agent_runtime_invokes_gateway" {
  project  = var.gcp_project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.mcp_gateway.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

# 2. Keyless GCP Cloud KMS signing for RFC 8693 OBO JWTs & CAEP SETs.
resource "google_kms_crypto_key_iam_member" "agent_runtime_kms_signer" {
  crypto_key_id = google_kms_crypto_key.obo_caep_signer.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

# 3. Keyless GCP Vertex AI (Gemini 2.5 Flash) & Model Armor access.
resource "google_project_iam_member" "agent_runtime_vertex_ai" {
  project = var.gcp_project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

resource "google_project_iam_member" "agent_runtime_model_armor" {
  project = var.gcp_project_id
  role    = "roles/modelarmor.user"
  member  = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

# ==============================================================================
# Firestore Native TTL Policies for mcp_registry & caep_revocations (1h TTL)
# ==============================================================================
resource "google_firestore_field" "mcp_registry_ttl" {
  project    = var.gcp_project_id
  database   = "(default)"
  collection = "mcp_registry"
  field      = "expireAt"

  ttl_config {}
}

resource "google_firestore_field" "caep_revocations_ttl" {
  project    = var.gcp_project_id
  database   = "(default)"
  collection = "caep_revocations"
  field      = "expireAt"

  ttl_config {}
}

# ==============================================================================
# Scoped Deployer IAM for GitHub Actions CI/CD (zerotrust-mcp-gateway & erp)
# ==============================================================================
resource "google_service_account_iam_member" "deployer_act_as_mcp_gateway" {
  count              = var.deployer_service_account_email != "" ? 1 : 0
  service_account_id = google_service_account.mcp_gateway.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${var.deployer_service_account_email}"
}

resource "google_service_account_iam_member" "deployer_act_as_mcp_erp" {
  count              = var.deployer_service_account_email != "" ? 1 : 0
  service_account_id = google_service_account.mcp_erp_server.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${var.deployer_service_account_email}"
}

resource "google_cloud_run_v2_service_iam_member" "deployer_run_developer_mcp_gateway" {
  count    = var.deployer_service_account_email != "" ? 1 : 0
  project  = var.gcp_project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.mcp_gateway.name
  role     = "roles/run.developer"
  member   = "serviceAccount:${var.deployer_service_account_email}"
}

resource "google_cloud_run_v2_service_iam_member" "deployer_run_developer_mcp_erp" {
  count    = var.deployer_service_account_email != "" ? 1 : 0
  project  = var.gcp_project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.mcp_erp_server.name
  role     = "roles/run.developer"
  member   = "serviceAccount:${var.deployer_service_account_email}"
}

# J08: lets the BFF call the comparison agent on Agent Runtime (aiplatform :query). Only when the agent API is on.
resource "google_project_iam_member" "runtime_comparison_agent_caller" {
  count = local.agent_real ? 1 : 0

  project = var.gcp_project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}
