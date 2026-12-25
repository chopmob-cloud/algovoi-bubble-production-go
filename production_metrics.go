// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// AllowedMetricNames is the allowlist of secret-free metric names.
var AllowedMetricNames = map[string]bool{
	"broker_refusals_total":        true,
	"broker_rate_limit_hits_total": true,
	"anchor_failures_total":        true,
	"witness_conflicts_total":      true,
	"audit_chain_failures_total":   true,
	"ceremony_latency_seconds":     true,
	"audit_backlog_records":        true,
	"clock_skew_seconds":           true,
}

var pmCounterNames = map[string]bool{
	"broker_refusals_total":        true,
	"broker_rate_limit_hits_total": true,
	"anchor_failures_total":        true,
	"witness_conflicts_total":      true,
	"audit_chain_failures_total":   true,
}

// AllowedMetricReasons is the allowlist of reason label values.
var AllowedMetricReasons = map[string]bool{
	"bad_auth":            true,
	"bad_policy":          true,
	"rate_limit":          true,
	"anchor_failure":      true,
	"witness_conflict":    true,
	"head_conflict":       true,
	"audit_chain_failure": true,
	"clock_skew":          true,
	"ceremony_timeout":    true,
}

// MaxMetricAbsValue bounds metric values.
const MaxMetricAbsValue = 1_000_000_000_000

// MetricsError reports a metrics refusal.
type MetricsError struct{ Message string }

func (e *MetricsError) Error() string { return e.Message }

// MetricOptions carries an optional allowlisted reason label.
type MetricOptions struct {
	Reason any
}

// MetricKey validates a metric name and reason label.
func MetricKey(name any, reason any) (string, [][2]string, error) {
	nameStr, ok := name.(string)
	if !ok || !AllowedMetricNames[nameStr] {
		return "", nil, &MetricsError{Message: "unknown metric name"}
	}
	labels := make([][2]string, 0)
	if reason != nil {
		reasonStr, ok := reason.(string)
		if !ok || !AllowedMetricReasons[reasonStr] {
			return "", nil, &MetricsError{Message: "reason label must be an allowlisted reason token"}
		}
		labels = append(labels, [2]string{"reason", reasonStr})
	}
	encoded, err := jsonMarshal(labels)
	if err != nil {
		return "", nil, &MetricsError{Message: "unknown metric name"}
	}
	return nameStr + "|" + string(encoded), labels, nil
}

// ProductionMetrics is a bounded, secret-free metric registry.
type ProductionMetrics struct {
	mu     sync.Mutex
	values map[string]float64
	labels map[string][][2]string
}

// NewProductionMetrics creates an empty metrics registry.
func NewProductionMetrics() *ProductionMetrics {
	return &ProductionMetrics{values: map[string]float64{}, labels: map[string][][2]string{}}
}

func (m *ProductionMetrics) ensure() {
	if m.values == nil {
		m.values = map[string]float64{}
	}
	if m.labels == nil {
		m.labels = map[string][][2]string{}
	}
}

// Inc increments an allowlisted counter.
func (m *ProductionMetrics) Inc(name any, amount any, options ...MetricOptions) error {
	nameStr, ok := name.(string)
	if !ok || !pmCounterNames[nameStr] {
		return &MetricsError{Message: "metric is not a counter"}
	}
	if amount == nil {
		amount = 1
	}
	increment, ok := bpIntFromAny(amount)
	if !ok || increment < 0 || increment > MaxMetricAbsValue {
		return &MetricsError{Message: "counter increment must be a bounded non-negative int"}
	}
	var reason any
	if len(options) > 0 {
		reason = options[0].Reason
	}
	id, labels, err := MetricKey(nameStr, reason)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensure()
	m.values[id] += float64(increment)
	m.labels[id] = labels
	return nil
}

// SetValue sets an allowlisted gauge value.
func (m *ProductionMetrics) SetValue(name any, value any, options ...MetricOptions) error {
	if nameStr, ok := name.(string); ok && pmCounterNames[nameStr] {
		return &MetricsError{Message: "counter cannot be set directly"}
	}
	number, ok := bpFiniteNumber(value)
	if !ok || math.Abs(number) > float64(MaxMetricAbsValue) {
		return &MetricsError{Message: "gauge value must be a bounded finite number"}
	}
	var reason any
	if len(options) > 0 {
		reason = options[0].Reason
	}
	id, labels, err := MetricKey(name, reason)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensure()
	m.values[id] = number
	m.labels[id] = labels
	return nil
}

func pmFormatValue(value float64) string {
	if !math.IsNaN(value) && !math.IsInf(value, 0) && math.Trunc(value) == value && math.Abs(value) < 1e21 {
		return strconv.FormatInt(int64(value), 10)
	}
	return strconv.FormatFloat(value, 'g', -1, 64)
}

type pmEntry struct {
	name   string
	labels [][2]string
	value  float64
}

// RenderPrometheus renders the bounded Prometheus text format.
func (m *ProductionMetrics) RenderPrometheus() string {
	m.mu.Lock()
	entries := make([]pmEntry, 0, len(m.values))
	for id, value := range m.values {
		name := id
		if idx := strings.Index(id, "|"); idx >= 0 {
			name = id[:idx]
		}
		labels := m.labels[id]
		if labels == nil {
			labels = [][2]string{}
		}
		entries = append(entries, pmEntry{name: name, labels: labels, value: value})
	}
	m.mu.Unlock()
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].name != entries[j].name {
			return entries[i].name < entries[j].name
		}
		if len(entries[i].labels) != len(entries[j].labels) {
			return len(entries[i].labels) < len(entries[j].labels)
		}
		ai, _ := jsonMarshal(entries[i].labels)
		bi, _ := jsonMarshal(entries[j].labels)
		return string(ai) < string(bi)
	})
	lines := make([]string, 0, len(entries))
	for _, entry := range entries {
		rendered := pmFormatValue(entry.value)
		if len(entry.labels) > 0 {
			parts := make([]string, 0, len(entry.labels))
			for _, pair := range entry.labels {
				parts = append(parts, pair[0]+`="`+pair[1]+`"`)
			}
			lines = append(lines, entry.name+"{"+strings.Join(parts, ",")+"} "+rendered)
		} else {
			lines = append(lines, entry.name+" "+rendered)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}
