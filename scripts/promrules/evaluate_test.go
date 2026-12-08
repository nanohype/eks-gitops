package main

import (
	"strings"
	"testing"
)

func evaluateExpr(t *testing.T, load, expr string, at ...int64) evaluationResult {
	t.Helper()
	resp := evaluateAll(evaluateRequest{Evaluations: []evaluation{{ID: "t", Load: load, Expr: expr, At: at}}})
	if len(resp.Results) != 1 || resp.Results[0].ID != "t" {
		t.Fatalf("one result with the request's id, got %+v", resp)
	}
	return resp.Results[0]
}

func TestARateIsReadAtEachTime(t *testing.T) {
	r := evaluateExpr(t, "load 1m\n  reqs_total{job=\"a\"} 0+60x20\n  errs_total{job=\"a\"} 0+6x20\n",
		"sum(rate(errs_total[5m])) / clamp_min(sum(rate(reqs_total[5m])), 0.001)", 600, 0)
	if r.Error != "" || len(r.Points) != 2 {
		t.Fatalf("%+v", r)
	}
	// Ascending, whatever order the request gave.
	if r.Points[0].At != 0 || len(r.Points[0].Samples) != 0 {
		t.Fatalf("no rate before two samples, got %+v", r.Points[0])
	}
	if p := r.Points[1]; p.At != 600 || len(p.Samples) != 1 || p.Samples[0].Value != "0.1" || len(p.Samples[0].Labels) != 0 {
		t.Fatalf("a 10%% error ratio at 600s, got %+v", p)
	}
}

func TestAQueryReadsNoSampleAfterItsTime(t *testing.T) {
	// offset -1m reads a minute ahead, which a server at that time could not:
	// the loader holds back every sample after the query's time, as promtool's
	// tests do. Loaded whole, the series would answer 3 at 60s and 4 at 120s.
	r := evaluateExpr(t, "load 1m\n  g 1 2 3 4 5 6 7 8 9 10\n", "g offset -1m", 60, 120)
	if r.Error != "" {
		t.Fatalf("%+v", r)
	}
	if got := r.Points[0].Samples; len(got) != 1 || got[0].Value != "2" {
		t.Fatalf("at 60s the latest sample loaded is the one at 60s, got %+v", got)
	}
	if got := r.Points[1].Samples; len(got) != 1 || got[0].Value != "3" {
		t.Fatalf("at 120s the latest sample loaded is the one at 120s, got %+v", got)
	}
}

func TestAbsentFiresOnceTheSeriesGoesStale(t *testing.T) {
	r := evaluateExpr(t, "load 1m\n  up{job=\"x\"} 1x5\n", `absent(up{job="x"})`, 120, 900)
	if r.Error != "" || len(r.Points[0].Samples) != 0 {
		t.Fatalf("present at 120s, got %+v", r)
	}
	if got := r.Points[1].Samples; len(got) != 1 || got[0].Labels["job"] != "x" || got[0].Value != "1" {
		t.Fatalf("absent at 900s, past the 5m lookback, got %+v", got)
	}
}

func TestSamplesAreOrderedByTheirLabels(t *testing.T) {
	r := evaluateExpr(t, "load 1m\n  m{a=\"2\"} 1\n  m{a=\"1\"} 1\n  m{a=\"1\",b=\"x\"} 1\n", "m", 0)
	got := r.Points[0].Samples
	if len(got) != 3 || got[0].Labels["a"] != "1" || got[0].Labels["b"] != "" || got[1].Labels["b"] != "x" || got[2].Labels["a"] != "2" {
		t.Fatalf("%+v", got)
	}
}

func TestAScalarIsOneSampleWithNoLabels(t *testing.T) {
	r := evaluateExpr(t, "load 1m\n  m 1\n", "scalar(m) * 2", 0)
	if got := r.Points[0].Samples; len(got) != 1 || len(got[0].Labels) != 0 || got[0].Value != "2" {
		t.Fatalf("%+v", r)
	}
}

func TestValuesJSONCannotCarryAreSpelledOut(t *testing.T) {
	r := evaluateExpr(t, "load 1m\n  m 0\n", "m / 0", 0)
	if got := r.Points[0].Samples; len(got) != 1 || got[0].Value != "NaN" {
		t.Fatalf("%+v", r)
	}
	r = evaluateExpr(t, "load 1m\n  m 1\n", "m / 0", 0)
	if got := r.Points[0].Samples; len(got) != 1 || got[0].Value != "+Inf" {
		t.Fatalf("%+v", r)
	}
}

func TestAFailureIsPartOfTheResponse(t *testing.T) {
	for name, tc := range map[string]struct {
		load, expr, want string
		at               int64
		pointErr         bool
	}{
		"a load with no load command":  {"lode 1m\n  m 1\n", "m", "load the series", 0, false},
		"a series that does not parse": {"load 1m\n  m{ 1\n", "m", "load the series", 0, false},
		"a query that does not parse":  {"load 1m\n  m 1\n", "sum(", "parse error", 0, true},
		"a string":                     {"load 1m\n  m 1\n", `"text"`, "where an alert rule reads", 0, true},
		"a range":                      {"load 1m\n  m 1\n", "m[5m]", "where an alert rule reads", 0, true},
		"a native histogram":           {"load 1m\n  h {{count:1 sum:1 buckets:[1]}}\n", "h", "native histogram", 0, true},
		// The loader's engine holds a query to promtool's ceiling of 10000
		// samples in memory, so a test loads its series at a step that keeps
		// its longest window under it.
		"too many samples": {"load 1s\n  m 0+1x20000\n", "sum_over_time(m[6h])", "too many samples", 20000, true},
	} {
		t.Run(name, func(t *testing.T) {
			r := evaluateExpr(t, tc.load, tc.expr, tc.at)
			msg := r.Error
			if tc.pointErr {
				if r.Error != "" || len(r.Points) != 1 {
					t.Fatalf("a point error, got %+v", r)
				}
				msg = r.Points[0].Error
				if len(r.Points[0].Samples) != 0 {
					t.Fatalf("no samples beside an error, got %+v", r.Points[0])
				}
			} else if len(r.Points) != 0 {
				t.Fatalf("no points beside a load error, got %+v", r)
			}
			if !strings.Contains(msg, tc.want) {
				t.Fatalf("%q does not say %q", msg, tc.want)
			}
		})
	}
}

func TestEachEvaluationLoadsItsOwnSeries(t *testing.T) {
	resp := evaluateAll(evaluateRequest{Evaluations: []evaluation{
		{ID: "one", Load: "load 1m\n  m 1\n", Expr: "m", At: []int64{0}},
		{ID: "two", Load: "load 1m\n  n 1\n", Expr: "m", At: []int64{0}},
	}})
	if len(resp.Results) != 2 || resp.Results[0].ID != "one" || resp.Results[1].ID != "two" {
		t.Fatalf("%+v", resp)
	}
	if len(resp.Results[0].Points[0].Samples) != 1 || len(resp.Results[1].Points[0].Samples) != 0 {
		t.Fatalf("the second evaluation saw the first's series: %+v", resp)
	}
}
