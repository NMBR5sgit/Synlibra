package rules

import "testing"

// BenchmarkEvaluate measures matching-document evaluation latency for
// representative expressions (INV-5: context efficiency measured). The
// pipeline re-validates the document on every call, so that cost is part of
// what is measured here.
func BenchmarkEvaluate(b *testing.B) {
	c := ctxOf(b, `{"language":"Go","project_id":"Proj-1","task_categories":["software_development","Security"],"frameworks":[]}`)
	exprs := []struct{ name, expr string }{
		{"equals", cond("language", "equals", `"go"`)},
		{"all", `{"operator":"all","conditions":[` + cond("language", "equals", `"go"`) + `,` + cond("project_id", "equals", `"Proj-1"`) + `]}`},
		{"any", `{"operator":"any","conditions":[` + cond("language", "equals", `"rust"`) + `,` + cond("task_categories", "contains", `"security"`) + `]}`},
		{"not", `{"operator":"not","condition":` + cond("language", "equals", `"rust"`) + `}`},
		{"exists", cond("frameworks", "exists", `true`)},
		{"contains_list", cond("task_categories", "contains", `"security"`)},
		{"nested", `{"operator":"all","conditions":[{"operator":"any","conditions":[` + cond("language", "equals", `"go"`) + `,` + cond("language", "equals", `"rust"`) + `]},{"operator":"not","condition":` + cond("project_id", "equals", `"other"`) + `}]}`},
		{"always", `{"operator":"always"}`},
	}
	for _, tc := range exprs {
		b.Run(tc.name, func(b *testing.B) {
			doc := matchDoc(b, tc.expr)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, ok := Evaluate(doc, c); !ok {
					b.Fatal("evaluation rejected a valid document")
				}
			}
		})
	}
}
