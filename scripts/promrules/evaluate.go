package main

import (
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/prometheus/prometheus/promql"
	"github.com/prometheus/prometheus/promql/promqltest"
)

// evaluateRequest is every expression to evaluate, each over its own series.
type evaluateRequest struct {
	Evaluations []evaluation `json:"evaluations"`
}

// evaluation loads Load, a promqltest `load` command and its series, and
// evaluates Expr as an instant query at each time in At, in seconds after the
// load's first sample. ID is the caller's, returned with the result.
type evaluation struct {
	ID   string  `json:"id"`
	Load string  `json:"load"`
	Expr string  `json:"expr"`
	At   []int64 `json:"at"`
}

type evaluateResponse struct {
	Results []evaluationResult `json:"results"`
}

// evaluationResult is one evaluation's points, in ascending time. Error is set,
// and Points empty, when the series did not load.
type evaluationResult struct {
	ID     string  `json:"id"`
	Error  string  `json:"error,omitempty"`
	Points []point `json:"points"`
}

// point is what the query returned at one time. Error is set, and Samples
// empty, when the query did not parse or evaluate, or returned something an
// alert rule's threshold cannot read.
type point struct {
	At      int64    `json:"at"`
	Error   string   `json:"error,omitempty"`
	Samples []sample `json:"samples"`
}

type sample struct {
	Labels map[string]string `json:"labels"`
	// Value is the sample's float as Go formats it, because JSON has no NaN or
	// infinity and an expression can return any of them.
	Value string `json:"value"`
}

func evaluateAll(req evaluateRequest) evaluateResponse {
	out := evaluateResponse{Results: []evaluationResult{}}
	for _, e := range req.Evaluations {
		out.Results = append(out.Results, evaluateOne(e))
	}
	return out
}

// evaluateOne loads the series once and queries at each time in ascending
// order, loading only the samples up to that time first, as promtool's rule
// unit tests do: a query then sees what a server would have ingested by then,
// and no more, whatever offset it reads at.
func evaluateOne(e evaluation) evaluationResult {
	out := evaluationResult{ID: e.ID, Points: []point{}}
	ll, err := promqltest.NewLazyLoader(e.Load, promqltest.LazyLoaderOpts{
		EnableAtModifier:     true,
		EnableNegativeOffset: true,
	})
	if err != nil {
		out.Error = fmt.Sprintf("load the series: %v", err)
		return out
	}
	defer ll.Close()
	times := slices.Clone(e.At)
	slices.Sort(times)
	for _, at := range times {
		ts := time.Unix(at, 0).UTC()
		var loadErr error
		ll.WithSamplesTill(ts, func(err error) { loadErr = err })
		if loadErr != nil {
			out.Error = fmt.Sprintf("load the series up to %ds: %v", at, loadErr)
			out.Points = []point{}
			return out
		}
		out.Points = append(out.Points, query(ll, e.Expr, at, ts))
	}
	return out
}

// query runs expr as an instant query at ts. A vector becomes one sample per
// series and a scalar one sample with no labels, which is how Grafana reads
// either. Anything else is an error, since a threshold has nothing to compare.
func query(ll *promqltest.LazyLoader, expr string, at int64, ts time.Time) point {
	p := point{At: at, Samples: []sample{}}
	q, err := ll.QueryEngine().NewInstantQuery(ll.Context(), ll.Queryable(), nil, expr, ts)
	if err != nil {
		p.Error = err.Error()
		return p
	}
	defer q.Close()
	res := q.Exec(ll.Context())
	if res.Err != nil {
		p.Error = res.Err.Error()
		return p
	}
	switch v := res.Value.(type) {
	case promql.Vector:
		for _, s := range v {
			if s.H != nil {
				p.Error = fmt.Sprintf("%s is a native histogram, which no threshold compares", s.Metric)
				p.Samples = []sample{}
				return p
			}
			p.Samples = append(p.Samples, sample{Labels: s.Metric.Map(), Value: formatFloat(s.F)})
		}
		slices.SortFunc(p.Samples, func(a, b sample) int {
			return compareLabels(a.Labels, b.Labels)
		})
	case promql.Scalar:
		p.Samples = append(p.Samples, sample{Labels: map[string]string{}, Value: formatFloat(v.V)})
	default:
		p.Error = fmt.Sprintf("the query returned a %s, where an alert rule reads an instant vector or a scalar", res.Value.Type())
	}
	return p
}

func formatFloat(f float64) string {
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// compareLabels orders label sets by their sorted name=value pairs, so the
// response is the same for the same series whatever order the engine chose.
func compareLabels(a, b map[string]string) int {
	return slices.Compare(pairs(a), pairs(b))
}

func pairs(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"\x00"+v)
	}
	slices.Sort(out)
	return out
}
