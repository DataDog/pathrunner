// Unless otherwise stated, all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/)
// Copyright 2026 Datadog, Inc.

package unit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/pathrunner/pkg/exploits/shared"
)

func TestIsServiceLinkedRoleRace(t *testing.T) {
	raceErr := errors.New(
		"operation error ECS: RunTask, https response error StatusCode: 400, " +
			"api error InvalidParameterException: Unable to assume the service linked role. " +
			"Please verify that the ECS service linked role exists.")
	if !shared.IsServiceLinkedRoleRace(raceErr) {
		t.Error("expected the ECS SLR auto-creation race error to be detected")
	}
	if shared.IsServiceLinkedRoleRace(nil) {
		t.Error("nil error must not be detected as the race")
	}
	if shared.IsServiceLinkedRoleRace(errors.New("AccessDeniedException: not authorized")) {
		t.Error("unrelated errors must not be detected as the race")
	}
}

func TestRetryOnServiceLinkedRoleRaceRecoversAfterRace(t *testing.T) {
	// The race fires once, then the role becomes assumable and the retry
	// succeeds — the exact sequence observed in fresh sandbox accounts.
	calls := 0
	result, err := shared.RetryOnServiceLinkedRoleRaceWithWait(
		context.Background(), "ecs:RunTask", time.Millisecond, 3,
		func() (string, error) {
			calls++
			if calls == 1 {
				return "", errors.New(
					"InvalidParameterException: Unable to assume the service linked role. " +
						"Please verify that the ECS service linked role exists.")
			}
			return "task-arn", nil
		})
	if err != nil {
		t.Fatalf("expected recovery after retry, got error: %v", err)
	}
	if result != "task-arn" {
		t.Errorf("expected retry result, got %q", result)
	}
	if calls != 2 {
		t.Errorf("expected 2 calls (initial + 1 retry), got %d", calls)
	}
}

func TestRetryOnServiceLinkedRoleRaceNonRaceErrorImmediate(t *testing.T) {
	calls := 0
	_, err := shared.RetryOnServiceLinkedRoleRaceWithWait(
		context.Background(), "ecs:CreateService", time.Millisecond, 3,
		func() (string, error) {
			calls++
			return "", errors.New("AccessDeniedException: not authorized")
		})
	if err == nil {
		t.Fatal("expected the non-race error to be returned")
	}
	if calls != 1 {
		t.Errorf("non-race errors must not be retried, got %d calls", calls)
	}
}

func TestRetryOnServiceLinkedRoleRaceExhaustsAttempts(t *testing.T) {
	calls := 0
	_, err := shared.RetryOnServiceLinkedRoleRaceWithWait(
		context.Background(), "ecs:RunTask", time.Millisecond, 3,
		func() (string, error) {
			calls++
			return "", errors.New("Unable to assume the service linked role")
		})
	if err == nil {
		t.Fatal("expected the race error after exhausting retries")
	}
	if !shared.IsServiceLinkedRoleRace(err) {
		t.Errorf("expected the race error to be surfaced, got %v", err)
	}
	if calls != 3 {
		t.Errorf("expected 3 calls (initial + 2 retries), got %d", calls)
	}
}

func TestRetryOnServiceLinkedRoleRaceContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := shared.RetryOnServiceLinkedRoleRaceWithWait(
		ctx, "ecs:RunTask", time.Hour, 3,
		func() (string, error) {
			return "", errors.New("Unable to assume the service linked role")
		})
	if err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Errorf("expected context cancellation to surface during the race wait, got %v", err)
	}
}
