// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"math"
	"testing"
)

func expectMetricsError(t *testing.T, err error, message string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected MetricsError %q, got nil", message)
	}
	var target *MetricsError
	if !errors.As(err, &target) {
		t.Fatalf("expected MetricsError, got %T %v", err, err)
	}
	if err.Error() != message {
		t.Fatalf("error=%q want %q", err.Error(), message)
	}
}

func TestProductionMetricsMatchesPython(t *testing.T) {
	fx := loadCoreVectors(t)
	M := mustMap(t, fx["production_metrics"])
	errorsFixture := mustMap(t, M["errors"])
	pm := NewProductionMetrics()
	if err := pm.Inc("broker_refusals_total", 2, MetricOptions{Reason: "bad_auth"}); err != nil {
		t.Fatalf("inc bad_auth: %v", err)
	}
	if err := pm.Inc("broker_refusals_total", 1); err != nil {
		t.Fatalf("inc no reason: %v", err)
	}
	if err := pm.Inc("anchor_failures_total", 1, MetricOptions{Reason: "anchor_failure"}); err != nil {
		t.Fatalf("inc anchor: %v", err)
	}
	if err := pm.SetValue("clock_skew_seconds", 1.5); err != nil {
		t.Fatalf("set clock skew: %v", err)
	}
	if err := pm.SetValue("ceremony_latency_seconds", 2.0); err != nil {
		t.Fatalf("set ceremony latency: %v", err)
	}
	if err := pm.SetValue("audit_backlog_records", 3, MetricOptions{Reason: "rate_limit"}); err != nil {
		t.Fatalf("set backlog: %v", err)
	}
	if got := pm.RenderPrometheus(); got != mustString(t, M["render"]) {
		t.Fatalf("render mismatch:\n got %q\nwant %q", got, mustString(t, M["render"]))
	}
	expectMetricsError(t, pm.Inc("nope", nil), mustString(t, errorsFixture["unknown"]))
	expectMetricsError(t, pm.SetValue("broker_refusals_total", 1), mustString(t, errorsFixture["counter_set"]))
	expectMetricsError(t, pm.Inc("clock_skew_seconds", nil), mustString(t, errorsFixture["gauge_inc"]))
	expectMetricsError(t, pm.Inc("broker_refusals_total", 1, MetricOptions{Reason: "secret"}), mustString(t, errorsFixture["bad_reason"]))
	expectMetricsError(t, pm.Inc("broker_refusals_total", -1), mustString(t, errorsFixture["negative"]))
	expectMetricsError(t, pm.SetValue("clock_skew_seconds", math.NaN()), mustString(t, errorsFixture["bad_value"]))
	if err := pm.Inc("broker_refusals_total", 1.5); err == nil {
		t.Fatal("fractional counter increment must be refused")
	} else {
		var target *MetricsError
		if !errors.As(err, &target) {
			t.Fatalf("expected MetricsError, got %v", err)
		}
	}
	if err := pm.Inc("broker_refusals_total", int64(1_000_000_000_001)); err == nil {
		t.Fatal("huge counter increment must be refused")
	} else {
		var target *MetricsError
		if !errors.As(err, &target) {
			t.Fatalf("expected MetricsError, got %v", err)
		}
	}
}
