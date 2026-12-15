// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/)
// Copyright 2026 Datadog, Inc.

package unit

import (
	"strings"
	"testing"

	"github.com/DataDog/pathrunner/pkg/exploits/lambda_passrole_esm"
	"github.com/DataDog/pathrunner/pkg/payloads"
	_ "github.com/DataDog/pathrunner/pkg/payloads/lambda"
)

func TestExfilS3DynamoDBPayloadRegistration(t *testing.T) {
	p, err := payloads.GetPayloadForService("exfil/s3-dynamodb", payloads.TagServiceLambda)
	if err != nil {
		t.Fatalf("failed to get exfil/s3-dynamodb payload: %v", err)
	}
	if p.GetName() != "exfil/s3-dynamodb" {
		t.Errorf("expected name 'exfil/s3-dynamodb', got '%s'", p.GetName())
	}
	if p.GetDescription() == "" {
		t.Error("expected non-empty description")
	}
}

func TestExfilS3DynamoDBPayloadAvailableToLambda002(t *testing.T) {
	// The lambda-002 module queries payloads by its service/language tags at
	// runtime; the to-bucket payload must appear in that list.
	found := false
	for _, info := range lambda_passrole_esm.NewModule().ListPayloads() {
		if info.Name == "exfil/s3-dynamodb" {
			found = true
			break
		}
	}
	if !found {
		t.Error("exfil/s3-dynamodb not listed as available payload for lambda-002")
	}
}

func TestExfilS3DynamoDBPayloadValidation(t *testing.T) {
	p, _ := payloads.GetPayloadForService("exfil/s3-dynamodb", payloads.TagServiceLambda)

	if err := p.Validate(map[string]string{}); err == nil {
		t.Error("expected validation error when TARGET_BUCKET and EXFIL_TABLE are missing")
	}
	if err := p.Validate(map[string]string{"TARGET_BUCKET": "bucket"}); err == nil {
		t.Error("expected validation error when EXFIL_TABLE is missing")
	}
	if err := p.Validate(map[string]string{"EXFIL_TABLE": "table"}); err == nil {
		t.Error("expected validation error when TARGET_BUCKET is missing")
	}
	if err := p.Validate(map[string]string{"TARGET_BUCKET": "s3://bucket"}); err == nil {
		t.Error("expected validation error for s3:// URI in TARGET_BUCKET")
	}
	if err := p.Validate(map[string]string{
		"TARGET_BUCKET": "pl-prod-lambda-002-to-bucket-123-flag",
		"EXFIL_TABLE":   "pl-prod-lambda-002-to-bucket-exfil-table",
	}); err != nil {
		t.Errorf("expected valid options to pass, got %v", err)
	}
}

func TestExfilS3DynamoDBPayloadOptions(t *testing.T) {
	p, _ := payloads.GetPayloadForService("exfil/s3-dynamodb", payloads.TagServiceLambda)
	opts := p.GetOptions()

	required := map[string]bool{}
	defaults := map[string]string{}
	for _, o := range opts {
		required[o.Name] = o.Required
		defaults[o.Name] = o.Default
	}
	if !required["TARGET_BUCKET"] {
		t.Error("TARGET_BUCKET should be required")
	}
	if !required["EXFIL_TABLE"] {
		t.Error("EXFIL_TABLE should be required")
	}
	if defaults["TARGET_KEY"] != "flag.txt" {
		t.Errorf("expected TARGET_KEY default 'flag.txt', got '%s'", defaults["TARGET_KEY"])
	}
	if defaults["EXFIL_PK"] != "exfil" {
		t.Errorf("expected EXFIL_PK default 'exfil', got '%s'", defaults["EXFIL_PK"])
	}
}

func TestExfilS3DynamoDBPayloadCodeGeneration(t *testing.T) {
	p, _ := payloads.GetPayloadForService("exfil/s3-dynamodb", payloads.TagServiceLambda)
	code, err := p.GenerateCode(map[string]string{})
	if err != nil {
		t.Fatalf("code generation failed: %v", err)
	}

	// Reads options from the environment, never hardcoded values.
	for _, env := range []string{"TARGET_BUCKET", "TARGET_KEY", "EXFIL_TABLE", "EXFIL_PK"} {
		if !strings.Contains(code, env) {
			t.Errorf("generated code should read %s from the environment", env)
		}
	}
	if strings.Contains(code, "flag-bucket-name-placeholder") {
		t.Error("generated code must not hardcode resource names")
	}

	// Writes the exact item shape the lab and testsuite expect.
	if !strings.Contains(code, "'pk': {'S': pk}") {
		t.Error("generated code should write the pk partition key")
	}
	if !strings.Contains(code, "'value': {'S': data}") {
		t.Error("generated code should write the value attribute")
	}
	if !strings.Contains(code, "get_object(Bucket=bucket, Key=key)") {
		t.Error("generated code should read the S3 object")
	}
	if !strings.Contains(code, "put_item(") {
		t.Error("generated code should write to DynamoDB")
	}

	// The payload only needs S3 read + DynamoDB write — no IAM calls.
	if strings.Contains(code, "iam") {
		t.Error("payload must not require IAM permissions")
	}
}

func TestExfilS3DynamoDBPayloadIsVerifiable(t *testing.T) {
	// The lambda-002 trigger-and-verify loop polls Verifiable payloads; the
	// exfil payload should participate so the module can confirm the write.
	p, err := payloads.GetPayloadForService("exfil/s3-dynamodb", payloads.TagServiceLambda)
	if err != nil {
		t.Fatalf("failed to get payload: %v", err)
	}
	if _, ok := p.(payloads.Verifiable); !ok {
		t.Error("exfil/s3-dynamodb should implement payloads.Verifiable")
	}
}

func TestExfilS3DynamoDBPayloadProcessResult(t *testing.T) {
	p, _ := payloads.GetPayloadForService("exfil/s3-dynamodb", payloads.TagServiceLambda)
	out, err := p.ProcessResult("module result")
	if err != nil {
		t.Fatalf("ProcessResult failed: %v", err)
	}
	if out != "module result" {
		t.Errorf("expected pass-through, got '%s'", out)
	}
}
