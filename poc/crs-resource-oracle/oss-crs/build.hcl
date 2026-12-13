group "default" {
  targets = ["oracle-base"]
}

target "oracle-base" {
  context = "."
  dockerfile = "oss-crs/runner.Dockerfile"
  tags = ["crs-resource-oracle:latest"]
}
