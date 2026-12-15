package telemetry

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// MetricType classifies a metric (Gate G2).
type MetricType int

const (
	Counter MetricType = iota
	Gauge
	Histogram
)

// String returns the stable name of the type.
func (m MetricType) String() string {
	switch m {
	case Counter:
		return "counter"
	case Gauge:
		return "gauge"
	case Histogram:
		return "histogram"
	}
	return "unknown"
}

// Metric documents one metric (Gate G2.2: documented definition, unit, labels).
type Metric struct {
	Name   string
	Type   MetricType
	Unit   string
	Help   string   // required documentation
	Labels []string // allowed, bounded label keys (Gate G3)
}

// MetricValue is a snapshot of one metric series.
type MetricValue struct {
	Name        string
	Type        string
	Unit        string
	Help        string
	Labels      map[string]string
	Value       uint64
	Percentiles map[string]uint64 `json:"percentiles,omitempty"` // p50/p90/p99 (histograms)
}

// Registry is the bounded, concurrency-safe metrics store (Gate G1/G2).
// It never blocks execution: telemetry updates are atomic increments.
//
// Series identity is (metric name, label tuple), not the name alone: two
// provider.calls increments with status=ok and status=failed are two series.
// Label keys are bounded by Metric.Labels; undeclared keys are dropped so a
// caller cannot create unbounded cardinality by accident.
type Registry struct {
	mu     sync.RWMutex
	defs   map[string]Metric
	series map[string]map[string]*series // name -> canonical label tuple -> series
}

type series struct {
	def     Metric
	labels  map[string]string
	value   uint64
	samples []uint64 // bounded histogram samples (Cap at SampleLimit)
}

const SampleLimit = 1000

// NewRegistry returns an empty registry with the documented metric table (Gate G2.1).
func NewRegistry() *Registry {
	r := &Registry{defs: map[string]Metric{}, series: map[string]map[string]*series{}}
	r.defineAll()
	return r
}

func (r *Registry) defineAll() {
	table := []Metric{
		{Name: "engine.tasks.completed", Type: Counter, Unit: "count", Help: "Engine tasks completed by outcome.", Labels: []string{"outcome"}},
		{Name: "engine.tasks.failed", Type: Counter, Unit: "count", Help: "Engine tasks failed by error_class.", Labels: []string{"error_class"}},
		{Name: "engine.tasks.cancelled", Type: Counter, Unit: "count", Help: "Engine tasks cancelled."},
		{Name: "engine.tasks.timed_out", Type: Counter, Unit: "count", Help: "Engine tasks that ended by timeout."},
		{Name: "engine.tasks.active", Type: Gauge, Unit: "count", Help: "Engine tasks currently running (set by engine ticks)."},
		{Name: "engine.tasks.duration_ms", Type: Histogram, Unit: "ms", Help: "Engine task total duration."},
		{Name: "engine.planner_wakeup_ms", Type: Histogram, Unit: "ms", Help: "Planner wakeup (Plan call) duration."},
		{Name: "planner.plans", Type: Counter, Unit: "count", Help: "Planner rounds executed by outcome.", Labels: []string{"outcome"}},
		{Name: "planner.duration_ms", Type: Histogram, Unit: "ms", Help: "Planner.Plan duration."},
		{Name: "planner.retries", Type: Counter, Unit: "count", Help: "Planner rounds retried."},
		{Name: "planner.intents_generated", Type: Counter, Unit: "count", Help: "Intents the planner generated."},
		{Name: "planner.intents_accepted", Type: Counter, Unit: "count", Help: "Intents the planner created, by outcome.", Labels: []string{"outcome"}},
		{Name: "planner.intents_rejected", Type: Counter, Unit: "count", Help: "Intents rejected by planner validation.", Labels: []string{"outcome"}},
		{Name: "planner.intents_duplicates", Type: Counter, Unit: "count", Help: "Duplicate intents suppressed by dedup."},
		{Name: "planner.goal_decompose_ms", Type: Histogram, Unit: "ms", Help: "Goal decomposition duration (DecomposeGoalsWithProvider)."},
		{Name: "worker.executions", Type: Counter, Unit: "count", Help: "Worker executions by outcome.", Labels: []string{"outcome"}},
		{Name: "worker.execution_errors", Type: Counter, Unit: "count", Help: "Worker executions that ended with an error."},
		{Name: "worker.duration_ms", Type: Histogram, Unit: "ms", Help: "Worker.Execute/ExecuteWithMessage duration."},
		{Name: "worker.tool_calls", Type: Counter, Unit: "count", Help: "Tool invocations during worker execution."},
		{Name: "worker.tool_failures", Type: Counter, Unit: "count", Help: "Tool invocations that failed (by error_class).", Labels: []string{"error_class"}},
		{Name: "tool.duration_ms", Type: Histogram, Unit: "ms", Help: "Per-invocation tool duration by tool category."},
		{Name: "tool.duration_ms[read]", Type: Histogram, Unit: "ms", Help: "Per-invocation tool duration (category: read)."},
		{Name: "tool.duration_ms[write]", Type: Histogram, Unit: "ms", Help: "Per-invocation tool duration (category: write)."},
		{Name: "tool.duration_ms[shell]", Type: Histogram, Unit: "ms", Help: "Per-invocation tool duration (category: shell)."},
		{Name: "tool.duration_ms[web]", Type: Histogram, Unit: "ms", Help: "Per-invocation tool duration (category: web)."},
		{Name: "tool.duration_ms[other]", Type: Histogram, Unit: "ms", Help: "Per-invocation tool duration (category: other)."},
		{Name: "tool.failures", Type: Counter, Unit: "count", Help: "Tool invocations that failed, by category.", Labels: []string{"category"}},
		{Name: "tool.invocations", Type: Counter, Unit: "count", Help: "Tool invocations seen by the diagnostics surface."},
		{Name: "provider.calls", Type: Counter, Unit: "count", Help: "LLM provider calls by status.", Labels: []string{"status"}},
		{Name: "provider.input_tokens", Type: Counter, Unit: "tokens", Help: "Input tokens reported by provider (0 = none reported; see unknown_usage_count)."},
		{Name: "provider.output_tokens", Type: Counter, Unit: "tokens", Help: "Output tokens reported by provider."},
		{Name: "provider.unknown_usage_count", Type: Counter, Unit: "count", Help: "Provider calls whose token counters were absent or zero (zero and omitted are indistinguishable upstream)."},
		{Name: "provider.errors", Type: Counter, Unit: "count", Help: "Provider calls returning an error status."},
		{Name: "provider.latency_ms", Type: Histogram, Unit: "ms", Help: "Provider call latency (all statuses; see provider.calls for the split)."},
		{Name: "finding.submitted", Type: Counter, Unit: "count", Help: "Findings submitted by outcome.", Labels: []string{"outcome"}},
		{Name: "finding.new", Type: Counter, Unit: "count", Help: "Findings persisted as new."},
		{Name: "finding.duplicates", Type: Counter, Unit: "count", Help: "Duplicate finding submissions suppressed."},
		{Name: "finding.reused", Type: Counter, Unit: "count", Help: "Existing findings reused by dedup."},
		{Name: "finding.persistence_failures", Type: Counter, Unit: "count", Help: "Findings that failed to persist."},
		{Name: "evidence.validations", Type: Counter, Unit: "count", Help: "Evidence validations by state.", Labels: []string{"state"}},
		{Name: "evidence.failures", Type: Counter, Unit: "count", Help: "Evidence validation failures by reason.", Labels: []string{"reason"}},
		{Name: "telemetry.write_failures", Type: Counter, Unit: "count", Help: "Telemetry store write failures (telemetry never fails execution)."},
		{Name: "telemetry.overhead_ms", Type: Histogram, Unit: "ms", Help: "Approximate event-emission overhead per operation (instrumented call site)."},
	}
	for _, m := range table {
		if _, ok := r.defs[m.Name]; ok {
			continue
		}
		r.defs[m.Name] = m
		r.series[m.Name] = map[string]*series{"": {def: m}}
	}
}

// Metric returns the documented definition of a metric by name.
func (r *Registry) Metric(name string) (Metric, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	def, ok := r.defs[name]
	return def, ok
}

// AllMetricDefs returns all documented metric definitions.
func (r *Registry) AllMetricDefs() []Metric {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Metric, 0, len(r.defs))
	for _, def := range r.defs {
		out = append(out, def)
	}
	return out
}

// canonicalLabels returns the stable series key for a label set.
func canonicalLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(labels[k])
	}
	return b.String()
}

// displayKey renders a series for map-keyed output (name, plus labels when
// present). The unlabeled form stays exactly equal to the metric name so
// existing consumers keep working.
func displayKey(name string, labels map[string]string) string {
	if len(labels) == 0 {
		return name
	}
	return name + "{" + canonicalLabels(labels) + "}"
}

// allowedLabels drops label keys the definition does not declare. Metrics
// without a label list are stored as a single unlabeled series.
func allowedLabels(def Metric, labels map[string]string) map[string]string {
	if len(labels) == 0 || len(def.Labels) == 0 {
		return nil
	}
	allowed := make(map[string]bool, len(def.Labels))
	for _, k := range def.Labels {
		allowed[k] = true
	}
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		if allowed[k] {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (r *Registry) seriesLocked(name string, labels map[string]string) *series {
	def, ok := r.defs[name]
	if !ok {
		def = Metric{Name: name, Type: Counter, Unit: "count", Help: "Undocumented metric: " + name}
		r.defs[name] = def
	}
	clean := allowedLabels(def, labels)
	key := canonicalLabels(clean)
	byKey := r.series[name]
	if byKey == nil {
		byKey = map[string]*series{}
		r.series[name] = byKey
	}
	s := byKey[key]
	if s == nil {
		s = &series{def: def, labels: clean}
		byKey[key] = s
	}
	return s
}

// Inc increments a counter series (safe on nil registry — no-op).
func (r *Registry) Inc(name string, labels map[string]string, n uint64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	s := r.seriesLocked(name, labels)
	s.value += n
	r.mu.Unlock()
}

// AddGauge sets a gauge value (replaces the unlabeled series; gauges are not
// label-partitioned in the current metric table).
func (r *Registry) AddGauge(name string, value uint64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	def, ok := r.defs[name]
	if !ok {
		def = Metric{Name: name, Type: Gauge, Unit: "count", Help: "Gauge: " + name}
		r.defs[name] = def
	} else {
		def.Type = Gauge
	}
	r.series[name] = map[string]*series{"": {def: def, value: value}}
}

// Observe records a histogram sample (bounded by SampleLimit).
func (r *Registry) Observe(name string, ms uint64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.seriesLocked(name, nil)
	if len(s.samples) >= SampleLimit {
		// drop oldest; bounded storage (Gate §14)
		copy(s.samples, s.samples[1:])
		s.samples = s.samples[:SampleLimit-1]
	}
	s.samples = append(s.samples, ms)
}

// EmitToolDuration records a tool invocation (D2/D4): duration + failure by
// stable tool category. Tool names are bounded to tool names.
func EmitToolDuration(category string, durationMS int64, failed bool) {
	reg := DefaultRegistry()
	name := "tool.duration_ms"
	if category != "" {
		name = "tool.duration_ms[" + category + "]"
	}
	reg.Observe(name, uint64(maxInt64(durationMS, 0)))
	if failed {
		reg.Inc("tool.failures", map[string]string{"category": category}, 1)
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// Snapshot returns the current series (bounded, documented). The map key is
// the metric name for an unlabeled series and name{k=v,...} for labeled ones,
// so every (name, labels) pair is independently visible.
func (r *Registry) Snapshot() map[string]MetricValue {
	out := map[string]MetricValue{}
	if r == nil {
		return out
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for name, byKey := range r.series {
		for _, s := range byKey {
			labels := make(map[string]string, len(s.labels))
			for k, v := range s.labels {
				labels[k] = v
			}
			mv := MetricValue{Name: s.def.Name, Type: s.def.Type.String(), Unit: s.def.Unit, Help: s.def.Help, Labels: labels, Value: s.value}
			if len(s.samples) > 0 {
				mv.Percentiles = percentiles(s.samples)
			}
			out[displayKey(name, s.labels)] = mv
		}
	}
	return out
}

func percentiles(s []uint64) map[string]uint64 {
	if len(s) == 0 {
		return nil
	}
	sorted := append([]uint64(nil), s...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	pick := func(p float64) uint64 {
		idx := int(float64(len(sorted)-1) * p)
		if idx > len(sorted)-1 {
			idx = len(sorted) - 1
		}
		return sorted[idx]
	}
	return map[string]uint64{"p50": pick(0.50), "p90": pick(0.90), "p95": pick(0.95), "p99": pick(0.99), "max": sorted[len(sorted)-1]}
}

func (r *Registry) String() string {
	snap := r.Snapshot()
	keys := make([]string, 0, len(snap))
	for k := range snap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		mv := snap[k]
		fmt.Fprintf(&b, "%s=%d [%s, %s]\n", k, mv.Value, mv.Type, mv.Unit)
	}
	return b.String()
}
