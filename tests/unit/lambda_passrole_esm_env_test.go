// Unless otherwise stated, all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/)
// Copyright 2026 Datadog, Inc.

package unit

import (
	"testing"

	"github.com/DataDog/pathrunner/pkg/exploits/lambda_passrole_esm"
	"github.com/DataDog/pathrunner/pkg/payloads"
	_ "github.com/DataDog/pathrunner/pkg/payloads/lambda"
)

// TestBuildPayloadEnvVarsExfilS3DynamoDB guards the Phase 3 bug: the old
// hardcoded allowlist dropped the exfil/s3-dynamodb payload's options, so
// TARGET_BUCKET arrived empty inside the Lambda ("Invalid bucket name \"\"").
func TestBuildPayloadEnvVarsExfilS3DynamoDB(t *testing.T) {
	p, err := payloads.GetPayloadForService("exfil/s3-dynamodb", payloads.TagServiceLambda)
	if err != nil {
		t.Fatalf("failed to get payload: %v", err)
	}

	options := map[string]string{
		"TARGET_BUCKET": "pl-prod-lambda-002-to-bucket-697683661464-ds8u47",
		"EXFIL_TABLE":   "pl-prod-lambda-002-to-bucket-exfil-table",
		"REGION":        "us-west-2", // module option, not a payload option
		"TABLE_NAME":    "trigger-table",
	}

	env := lambda_passrole_esm.BuildPayloadEnvVars(p, options)

	for _, want := range []string{"TARGET_BUCKET", "EXFIL_TABLE"} {
		if _, ok := env[want]; !ok {
			t.Errorf("expected %s to propagate to the Lambda environment", want)
		}
	}
	if env["TARGET_BUCKET"] != options["TARGET_BUCKET"] {
		t.Errorf("TARGET_BUCKET mismatch: got %q, want %q", env["TARGET_BUCKET"], options["TARGET_BUCKET"])
	}
	// Optional payload options propagate when set; when unset the payload's
	// Python-side defaults apply (os.environ.get('TARGET_KEY', 'flag.txt')).
	options["TARGET_KEY"] = "secret.txt"
	options["EXFIL_PK"] = "custom-pk"
	env = lambda_passrole_esm.BuildPayloadEnvVars(p, options)
	if env["TARGET_KEY"] != "secret.txt" || env["EXFIL_PK"] != "custom-pk" {
		t.Errorf("expected explicitly-set optional payload options to propagate, got %q / %q",
			env["TARGET_KEY"], env["EXFIL_PK"])
	}
	// Module options must not leak into the function environment.
	for _, leak := range []string{"REGION", "TABLE_NAME", "EVENT_SOURCE_ARN"} {
		if _, ok := env[leak]; ok {
			t.Errorf("module option %s must not propagate as a payload env var", leak)
		}
	}
}

// TestBuildPayloadEnvVarsRegressionExistingPayloads verifies the generic
// payload-options approach still propagates every key from the old hardcoded
// allowlist for the payloads that declare them.
func TestBuildPayloadEnvVarsRegressionExistingPayloads(t *testing.T) {
	cases := []struct {
		payloadName string
		optionKeys  []string
	}{
		{"backdoor/attach-policy", []string{"TARGET_ARN", "POLICY_ARN"}},
		{"exfil/s3", []string{"EXFIL_BUCKET", "EXFIL_PREFIX", "INCLUDE_ENV"}},
		{"exfil/https", []string{"HTTPS_URL"}},
		{"backdoor/update-role-trust", []string{"TARGET_ROLE", "TRUST_PRINCIPAL"}},
		{"revshell/tls", []string{"LISTENER_IP", "LISTENER_PORT", "SHELL"}},
	}
	for _, tc := range cases {
		p, err := payloads.GetPayloadForService(tc.payloadName, payloads.TagServiceLambda)
		if err != nil {
			t.Fatalf("failed to get payload %s: %v", tc.payloadName, err)
		}
		options := map[string]string{}
		for _, k := range tc.optionKeys {
			options[k] = "value-" + k
		}
		env := lambda_passrole_esm.BuildPayloadEnvVars(p, options)
		for _, k := range tc.optionKeys {
			if env[k] != "value-"+k {
				t.Errorf("%s: expected %s to propagate (got %q)", tc.payloadName, k, env[k])
			}
		}
	}
}

func TestBuildPayloadEnvVarsSkipsEmptyValues(t *testing.T) {
	p, _ := payloads.GetPayloadForService("exfil/s3-dynamodb", payloads.TagServiceLambda)
	env := lambda_passrole_esm.BuildPayloadEnvVars(p, map[string]string{
		"TARGET_BUCKET": "", // explicitly empty — must not propagate
		"EXFIL_TABLE":   "table",
	})
	if _, ok := env["TARGET_BUCKET"]; ok {
		t.Error("empty option values must be skipped")
	}
	if env["EXFIL_TABLE"] != "table" {
		t.Error("non-empty option values must propagate")
	}
}
