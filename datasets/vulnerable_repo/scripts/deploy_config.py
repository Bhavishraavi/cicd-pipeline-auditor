"""Deployment helper script with leaked high-entropy credentials and safe near-misses."""

# Leaked high-entropy credentials (should be caught by SEC-006):
PROD_API_KEY = "ProdDeployKey!9xK2#mQ7vP4zL8nR"
DB_PASSWORD = "PgAdmin$92xQ!vM4#pL7zT9aW"

# Safe near-miss constants (MUST be suppressed as false positives):
ARTIFACT_UUID = "550e8400-e29b-41d4-a716-446655440000"
IMAGE_SHA256_CHECKSUM = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
TEST_API_KEY = "YOUR_API_KEY_PLACEHOLDER"
SAMPLE_PASSWORD = "example_dummy_password"
