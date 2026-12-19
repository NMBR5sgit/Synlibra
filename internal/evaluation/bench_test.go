package evaluation

import (
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
)

// seedCorpus builds a realistic installation for the INV-5 benchmarks: 10
// Tier 1 standing rules (unconditional and conditional) and n2 Tier 2 facts
// with matching profiles spread over priorities and context fields.
func seedCorpus(b testing.TB, e *env, n2 int) {
	b.Helper()
	own := e.own()
	for i := 0; i < 10; i++ {
		expr := always
		if i%2 == 1 {
			expr = cond("language", "equals", `"go"`)
		}
		e.create(own, ruleDoc("Tier1 "+itoa(i), 1, 100-i, expr, "", `[]`), "")
	}
	fields := []struct{ field, op, value string }{
		{"language", "equals", `"go"`},
		{"project_id", "equals", `"P"`},
		{"task_categories", "contains", `"security"`},
		{"frameworks", "contains", `"gin"`},
	}
	for i := 0; i < n2; i++ {
		f := fields[i%len(fields)]
		ret := `{"tier":2,"priority":` + itoa(i%900+1) + `,"matching":` + match(cond(f.field, f.op, f.value)) + `}`
		e.create(own, factDoc("Bench "+itoa(i), "", `[]`), ret)
	}
}

// benchRequest is the caller-supplied context used by the benchmarks: every
// conditional field is known, so selection is representative of a full
// evaluation rather than an unknown-context one.
func benchRequest(b testing.TB) Request {
	b.Helper()
	return Request{Context: reqCtx(b, `{"language":"go","project_id":"P","task_categories":["Security"],"frameworks":["gin"]}`)}
}

// BenchmarkEvaluate measures the full evaluation pipeline (candidate scan,
// matching, authorization filtering, ordering, audit) over a realistic
// corpus — the latency half of INV-5. Delivery is reference-only.
func BenchmarkEvaluate(b *testing.B) {
	e := newEnv(b)
	seedCorpus(b, e, 120)
	own := e.own()
	req := benchRequest(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := e.eng.Evaluate(ctx, own, req); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkEvaluateWithContent measures delivery with canonical content
// included and reports the presentation size (the context-efficiency proxy
// for tokens: what an integration would inject into agent context).
func BenchmarkEvaluateWithContent(b *testing.B) {
	e := newEnv(b)
	seedCorpus(b, e, 120)
	own := e.own()
	req := benchRequest(b)
	req.IncludeContent = true
	var size int
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := e.eng.Evaluate(ctx, own, req)
		if err != nil {
			b.Fatal(err)
		}
		j, err := canonjson.Marshal(r)
		if err != nil {
			b.Fatal(err)
		}
		size = len(j)
	}
	b.SetBytes(int64(size))
	b.ReportMetric(float64(size), "bytes/result")
}
