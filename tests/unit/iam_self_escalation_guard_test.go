// Unless otherwise stated, all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/)
// Copyright 2026 Datadog, Inc.

package unit

import (
	"testing"

	"github.com/DataDog/pathrunner/pkg/exploits/shared"
	"github.com/DataDog/pathrunner/pkg/modules"
)

// TestCallerIsTargetRole guards the iam-001 self-escalation fix: modules that
// finish an escalation by re-assuming TARGET_ROLE must detect when the caller
// already holds that role and skip the (doomed, unnecessary) re-assume.
func TestCallerIsTargetRole(t *testing.T) {
	cases := []struct {
		name       string
		callerArn  string
		targetRole string
		want       bool
	}{
		{
			"assumed-role session vs full target role ARN",
			"arn:aws:sts::123456789012:assumed-role/pl-prod-iam-001-starting-role/session-name",
			"arn:aws:iam::123456789012:role/pl-prod-iam-001-starting-role",
			true,
		},
		{
			"assumed-role session vs bare target name",
			"arn:aws:sts::123456789012:assumed-role/pl-prod-iam-001-starting-role/other-session",
			"pl-prod-iam-001-starting-role",
			true,
		},
		{
			"direct role ARN caller vs target ARN",
			"arn:aws:iam::123456789012:role/pl-prod-target",
			"arn:aws:iam::123456789012:role/pl-prod-target",
			true,
		},
		{
			"assumed-role session vs different target role",
			"arn:aws:sts::123456789012:assumed-role/pl-prod-starting-role/session",
			"arn:aws:iam::123456789012:role/pl-prod-other-role",
			false,
		},
		{
			"user caller never matches a role target",
			"arn:aws:iam::123456789012:user/pl-prod-starting-user",
			"arn:aws:iam::123456789012:role/pl-prod-starting-user",
			false,
		},
		{
			"federated caller never matches",
			"arn:aws:sts::123456789012:federated-user/pl-prod-session",
			"pl-prod-session",
			false,
		},
		{
			"pathed target role ARN matches by bare name",
			"arn:aws:sts::123456789012:assumed-role/pl-prod-target/session",
			"arn:aws:iam::123456789012:role/service-path/pl-prod-target",
			true,
		},
		{
			"empty caller ARN",
			"", "arn:aws:iam::123456789012:role/pl-prod-target",
			false,
		},
		{
			"empty target role",
			"arn:aws:sts::123456789012:assumed-role/pl-prod-target/session", "",
			false,
		},
	}
	for _, tc := range cases {
		if got := shared.CallerIsTargetRole(tc.callerArn, tc.targetRole); got != tc.want {
			t.Errorf("%s: CallerIsTargetRole(%q, %q) = %v, want %v",
				tc.name, tc.callerArn, tc.targetRole, got, tc.want)
		}
	}
}

// TestSelfEscalationGuardModules verifies the six modules that share the
// final AssumeRole(TARGET_ROLE) pattern are registered and expose the
// TARGET_ROLE option the guard relies on.
func TestSelfEscalationGuardModules(t *testing.T) {
	mods := map[string]string{
		"iam-014": "iam_attachrolepolicy_assumerole",
		"iam-016": "iam_createpolicyversion_assumerole",
		"iam-017": "iam_putrolepolicy_assumerole",
		"iam-019": "iam_attachrolepolicy_updateassumerolepolicy",
		"iam-020": "iam_createpolicyversion_updateassumerolepolicy",
		"iam-021": "iam_putrolepolicy_updateassumerolepolicy",
	}
	for id := range mods {
		mod := modules.GetModule(id)
		if mod == nil {
			t.Fatalf("module %s not registered", id)
		}
		hasTarget := false
		for _, opt := range mod.Options() {
			if opt.Name == "TARGET_ROLE" && opt.Required {
				hasTarget = true
				break
			}
		}
		if !hasTarget {
			t.Errorf("module %s must keep a required TARGET_ROLE option for the guard", id)
		}
	}
}
