terraform {
  backend "gcs" {
    bucket = "0trust-dev-tfstate"
    prefix = "flagships/agentic-ai"
  }
}
