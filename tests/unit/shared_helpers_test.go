// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/)
// Copyright 2026 Datadog, Inc.

package unit

import (
	"strings"
	"testing"

	"github.com/DataDog/pathrunner/pkg/exploits/batch_submitjob"
	"github.com/DataDog/pathrunner/pkg/exploits/ec2_modifyinstanceattribute"
	"github.com/DataDog/pathrunner/pkg/exploits/ecs_passrole"
	"github.com/DataDog/pathrunner/pkg/exploits/ecs_passrole_createcluster_createservice"
	"github.com/DataDog/pathrunner/pkg/exploits/iam_attachrolepolicy_updateassumerolepolicy"
	"github.com/DataDog/pathrunner/pkg/exploits/iam_createpolicyversion_updateassumerolepolicy"
	"github.com/DataDog/pathrunner/pkg/exploits/iam_putrolepolicy_updateassumerolepolicy"
	"github.com/DataDog/pathrunner/pkg/exploits/iam_updateassumerolepolicy"
	"github.com/DataDog/pathrunner/pkg/exploits/lambda_createfunction_addpermission"
	"github.com/DataDog/pathrunner/pkg/exploits/lambda_passrole"
	"github.com/DataDog/pathrunner/pkg/exploits/lambda_passrole_esm"
	"github.com/DataDog/pathrunner/pkg/exploits/shared"
	"github.com/DataDog/pathrunner/pkg/modules"
)

func TestNormalizeRoleNameBareNameUnchanged(t *testing.T) {
	if got := shared.NormalizeRoleName("pl-prod-target-role"); got != "pl-prod-target-role" {
		t.Errorf("expected bare name unchanged, got '%s'", got)
	}
}

func TestNormalizeRoleNameFromRoleARN(t *testing.T) {
	got := shared.NormalizeRoleName("arn:aws:iam::123456789012:role/pl-prod-iam-020-to-admin-target-role")
	if got != "pl-prod-iam-020-to-admin-target-role" {
		t.Errorf("expected bare role name, got '%s'", got)
	}
}

func TestNormalizeRoleNameFromPathedRoleARN(t *testing.T) {
	got := shared.NormalizeRoleName("arn:aws:iam::123456789012:role/service-path/pl-prod-role")
	if got != "pl-prod-role" {
		t.Errorf("expected bare role name from pathed ARN, got '%s'", got)
	}
}

func TestNormalizeRoleNameFromAssumedRoleARN(t *testing.T) {
	got := shared.NormalizeRoleName("arn:aws:sts::123456789012:assumed-role/pl-prod-role/session-name")
	if got != "pl-prod-role" {
		t.Errorf("expected role name from assumed-role ARN, got '%s'", got)
	}
}

func TestNormalizeRoleNameNonRoleARNUnchanged(t *testing.T) {
	// User ARNs and other shapes are passed through untouched; callers target roles.
	got := shared.NormalizeRoleName("arn:aws:iam::123456789012:user/pl-prod-user")
	if got != "arn:aws:iam::123456789012:user/pl-prod-user" {
		t.Errorf("expected non-role ARN unchanged, got '%s'", got)
	}
}

func TestParseCommaSeparatedList(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"subnet-aaa", []string{"subnet-aaa"}},
		{"subnet-aaa,subnet-bbb", []string{"subnet-aaa", "subnet-bbb"}},
		{" subnet-aaa , subnet-bbb ,, subnet-ccc ", []string{"subnet-aaa", "subnet-bbb", "subnet-ccc"}},
	}
	for _, tc := range cases {
		got := shared.ParseCommaSeparatedList(tc.in)
		if len(got) != len(tc.want) {
			t.Errorf("ParseCommaSeparatedList(%q) = %v, want %v", tc.in, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("ParseCommaSeparatedList(%q)[%d] = %q, want %q", tc.in, i, got[i], tc.want[i])
			}
		}
	}
}

func TestBuildLambdaVpcConfigEmptyIsNonVPC(t *testing.T) {
	cfg, err := shared.BuildLambdaVpcConfig("", "")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if cfg != nil {
		t.Errorf("expected nil VpcConfig for empty options, got %+v", cfg)
	}
}

func TestBuildLambdaVpcConfigRequiresBoth(t *testing.T) {
	if _, err := shared.BuildLambdaVpcConfig("subnet-aaa", ""); err == nil {
		t.Error("expected error when only SUBNET_IDS is set")
	}
	if _, err := shared.BuildLambdaVpcConfig("", "sg-aaa"); err == nil {
		t.Error("expected error when only SECURITY_GROUP_IDS is set")
	}
}

func TestBuildLambdaVpcConfigBothSet(t *testing.T) {
	cfg, err := shared.BuildLambdaVpcConfig("subnet-aaa, subnet-bbb", "sg-aaa")
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil VpcConfig")
	}
	if len(cfg.SubnetIds) != 2 || cfg.SubnetIds[0] != "subnet-aaa" || cfg.SubnetIds[1] != "subnet-bbb" {
		t.Errorf("unexpected subnets: %v", cfg.SubnetIds)
	}
	if len(cfg.SecurityGroupIds) != 1 || cfg.SecurityGroupIds[0] != "sg-aaa" {
		t.Errorf("unexpected security groups: %v", cfg.SecurityGroupIds)
	}
}

func TestHasPreinstalledAWSCLI(t *testing.T) {
	cases := []struct {
		image string
		want  bool
	}{
		{"amazon/aws-cli:latest", true},
		{"public.ecr.aws/aws-cli/aws-cli:2", true},
		{"012345678901.dkr.ecr.us-east-1.amazonaws.com/team/aws-cli-mirror:latest", true},
		{"public.ecr.aws/docker/library/alpine:latest", false},
		{"ubuntu:latest", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := shared.HasPreinstalledAWSCLI(tc.image); got != tc.want {
			t.Errorf("HasPreinstalledAWSCLI(%q) = %v, want %v", tc.image, got, tc.want)
		}
	}
}

func TestAWSCLIInstallSkipped(t *testing.T) {
	if !shared.AWSCLIInstallSkipped(map[string]string{"AWS_CLI_PREINSTALLED": "true"}, "0123.dkr.ecr.us-east-1.amazonaws.com/team/prebaked:latest") {
		t.Error("explicit AWS_CLI_PREINSTALLED=true should skip install")
	}
	if !shared.AWSCLIInstallSkipped(nil, "amazon/aws-cli:latest") {
		t.Error("aws-cli image should be detected as preinstalled")
	}
	if shared.AWSCLIInstallSkipped(map[string]string{"AWS_CLI_PREINSTALLED": "false"}, "public.ecr.aws/docker/library/alpine:latest") {
		t.Error("alpine image without the flag should not skip install")
	}
	if shared.AWSCLIInstallSkipped(nil, "") {
		t.Error("empty image should not skip install")
	}
}

func TestEC2ModifyInstanceAttributeNewOptions(t *testing.T) {
	mod := ec2_modifyinstanceattribute.NewModule()
	for _, opt := range mod.Options() {
		switch opt.Name {
		case "WAIT_FOR_POLICY":
			if opt.Default != "true" {
				t.Errorf("expected WAIT_FOR_POLICY default 'true', got '%s'", opt.Default)
			}
		case "WAIT_SECONDS":
			if opt.Default != "60" {
				t.Errorf("expected WAIT_SECONDS default '60', got '%s'", opt.Default)
			}
		case "TARGET_ARN":
			if opt.Required {
				t.Error("TARGET_ARN should be optional")
			}
		}
	}
}

func TestECSPassroleAWSCLIOptions(t *testing.T) {
	mod := ecs_passrole.NewModule()
	for _, opt := range mod.Options() {
		if opt.Name == "AWS_CLI_PREINSTALLED" {
			if opt.Default != "false" {
				t.Errorf("expected AWS_CLI_PREINSTALLED default 'false', got '%s'", opt.Default)
			}
			if opt.Required {
				t.Error("AWS_CLI_PREINSTALLED should be optional")
			}
			return
		}
	}
	t.Error("AWS_CLI_PREINSTALLED option not found on ecs-004")
}

func TestECSPassroleCreateClusterCreateServiceAWSCLIOptions(t *testing.T) {
	mod := ecs_passrole_createcluster_createservice.NewModule()
	for _, opt := range mod.Options() {
		if opt.Name == "AWS_CLI_PREINSTALLED" {
			if opt.Default != "false" {
				t.Errorf("expected AWS_CLI_PREINSTALLED default 'false', got '%s'", opt.Default)
			}
			return
		}
	}
	t.Error("AWS_CLI_PREINSTALLED option not found")
}

func TestBatchSubmitJobAWSCLIOptions(t *testing.T) {
	mod := batch_submitjob.NewModule()
	for _, opt := range mod.Options() {
		if opt.Name == "AWS_CLI_PREINSTALLED" {
			if opt.Default != "false" {
				t.Errorf("expected AWS_CLI_PREINSTALLED default 'false', got '%s'", opt.Default)
			}
			return
		}
	}
	t.Error("AWS_CLI_PREINSTALLED option not found on batch-002")
}

func TestLambdaModulesVPCOptions(t *testing.T) {
	type modWithOptions interface {
		Options() []modules.Option
	}
	mods := []struct {
		name string
		mod  modWithOptions
	}{
		{"lambda-001", lambda_passrole.NewModule()},
		{"lambda-002", lambda_passrole_esm.NewModule()},
		{"lambda-006", lambda_createfunction_addpermission.NewModule()},
	}
	for _, m := range mods {
		var subnetOpt, sgOpt *modules.Option
		for _, opt := range m.mod.Options() {
			switch opt.Name {
			case "SUBNET_IDS":
				subnetOpt = &opt
			case "SECURITY_GROUP_IDS":
				sgOpt = &opt
			}
		}
		if subnetOpt == nil || sgOpt == nil {
			t.Errorf("%s: missing SUBNET_IDS/SECURITY_GROUP_IDS options", m.name)
			continue
		}
		if subnetOpt.Default != "" || sgOpt.Default != "" {
			t.Errorf("%s: VPC options must default to empty (non-VPC mode), got subnet=%q sg=%q", m.name, subnetOpt.Default, sgOpt.Default)
		}
		if subnetOpt.Required || sgOpt.Required {
			t.Errorf("%s: VPC options must be optional", m.name)
		}
	}
}

// targetRoleDescription returns the TARGET_ROLE option description for a module.
func targetRoleDescription(t *testing.T, opts []modules.Option) string {
	t.Helper()
	for _, opt := range opts {
		if opt.Name == "TARGET_ROLE" {
			return opt.Description
		}
	}
	t.Fatal("TARGET_ROLE option not found")
	return ""
}

func TestIAMRoleTargetOptionDescriptionsAcceptARN(t *testing.T) {
	// The iam-020 family option text should advertise ARN acceptance now that
	// shared.NormalizeRoleName is applied at module entry.
	mods := []struct {
		name string
		desc string
	}{
		{"iam-020", targetRoleDescription(t, iam_createpolicyversion_updateassumerolepolicy.NewModule().Options())},
		{"iam-019", targetRoleDescription(t, iam_attachrolepolicy_updateassumerolepolicy.NewModule().Options())},
		{"iam-021", targetRoleDescription(t, iam_putrolepolicy_updateassumerolepolicy.NewModule().Options())},
		{"iam-012", targetRoleDescription(t, iam_updateassumerolepolicy.NewModule().Options())},
	}
	for _, m := range mods {
		if !strings.Contains(m.desc, "ARN") {
			t.Errorf("%s: TARGET_ROLE description should mention ARN acceptance, got %q", m.name, m.desc)
		}
	}
}
