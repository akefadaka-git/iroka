#!/usr/bin/env ruby
# Validate the committed OpenAPI YAML and assert runtime/contract invariants.
require "yaml"

document = YAML.safe_load_file("api/openapi/iroka-cognitive-v1.yaml", aliases: false)
fail "OpenAPI version must be 3.1.0" unless document.dig("openapi") == "3.1.0"

assist = document.dig("paths", "/v1/assist", "post") or fail "POST /v1/assist is missing"
request_schema = assist.dig("requestBody", "content", "application/json", "schema") or fail "JSON request schema is missing"
fail "Unknown request fields must be rejected" unless request_schema["additionalProperties"] == false
properties = request_schema.fetch("properties")
required = %w[api_version capability resource risk classification prompt provider_preference]
fail "Request required fields differ from the runtime DTO" unless request_schema.fetch("required").sort == required.sort
fail "Caller-supplied consent must not be exposed" if properties.key?("consent")
fail "Risk enum differs from runtime adapter" unless properties.dig("risk", "enum") == %w[low medium high critical]
fail "Classification enum differs from runtime adapter" unless properties.dig("classification", "enum") == %w[public internal confidential restricted]
fail "Only local_only routing is supported" unless properties.dig("provider_preference", "enum") == ["local_only"]

prompt = properties.fetch("prompt")
fail "Prompt code-point limit must be 8192" unless prompt["maxLength"] == 8192
fail "Prompt UTF-8 byte limit must be 24576" unless prompt["x-maxUtf8Bytes"] == 24576
fail "Capability UTF-8 byte limit mismatch" unless properties.dig("capability", "x-maxUtf8Bytes") == 512
fail "Resource UTF-8 byte limit mismatch" unless properties.dig("resource", "x-maxUtf8Bytes") == 2048

error_schema = document.dig("components", "schemas", "ErrorResponse") or fail "ErrorResponse schema is missing"
fail "ErrorResponse required fields mismatch" unless error_schema["required"].sort == %w[api_version error].sort
error_codes = error_schema.dig("properties", "error", "properties", "code", "enum")
expected_codes = %w[INVALID_REQUEST INVALID_CREDENTIAL GOVERNANCE_DENIED APPROVAL_REQUIRED CONSENT_REQUIRED CLASSIFICATION_POLICY_DENIED REQUEST_TOO_LARGE RATE_LIMITED SERVICE_UNAVAILABLE]
fail "Error code enum differs from HTTP runtime" unless error_codes.sort == expected_codes.sort

%w[400 401 403 413 429 503].each do |status|
  response = assist.dig("responses", status) or fail "HTTP #{status} response is missing"
  ref = response.dig("content", "application/json", "schema", "$ref")
  fail "HTTP #{status} must use ErrorResponse" unless ref == "#/components/schemas/ErrorResponse"
end

response_schema = assist.dig("responses", "200", "content", "application/json", "schema") or fail "200 response schema is missing"
response_required = %w[api_version request_id correlation_id provider_id model_id content citations origin requires_human_review]
fail "Response required fields differ from runtime DTO" unless response_schema.fetch("required").sort == response_required.sort
puts "OpenAPI 3.1 schema conformance passed: request, Unicode limits, local-only policy, response, and error envelopes."
