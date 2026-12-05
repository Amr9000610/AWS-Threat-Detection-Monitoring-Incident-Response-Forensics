provider "aws" {
  region  = var.aws_region
  profile = "depi-team-5"

  default_tags {
    tags = {
      Project   = "aws-threat-detection"
      ManagedBy = "terraform"
      Stack     = "project"
    }
  }
}