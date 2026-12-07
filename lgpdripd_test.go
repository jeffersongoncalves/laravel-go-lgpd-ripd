package lgpdripd_test

import (
	"encoding/json"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"github.com/jeffersongoncalves/laravel-go-lgpd"
	"github.com/jeffersongoncalves/laravel-go-lgpd-records"
	"github.com/jeffersongoncalves/laravel-go-lgpd-ripd"
	"github.com/jeffersongoncalves/laravel-go-privacy"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestScoresRisks(t *testing.T) {
	for _, c := range []struct {
		l, i int
		want lgpdripd.RiskLevel
	}{{1, 2, lgpdripd.Low}, {3, 1, lgpdripd.Medium}, {2, 3, lgpdripd.High}} {
		if got := must(lgpdripd.Score(c.l, c.i)); got != c.want {
			t.Errorf("%d x %d = %s", c.l, c.i, got)
		}
	}
	if _, err := lgpdripd.Score(4, 1); err == nil {
		t.Error("4 is out of range")
	}
}

func TestAssessmentLifecycleAndCandidates(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{
			lgpd.New(func(cfg *privacy.Config) {
				cfg.Models = []privacy.Model{{Name: "Patient", Table: "patients", Fields: []privacy.Field{
					lgpd.Describe(privacy.Field{Column: "diagnosis"}, lgpd.Sensitive, "", ""),
				}}}
			}),
			lgpdrecords.New(),
			lgpdripd.New(func(cfg *lgpdripd.Config) { cfg.ReviewEvery = privacy.Days(-1) }),
		},
	}, laraveltest.Env(map[string]string{
		"APP_KEY":      "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL": "sqlite::memory:",
	}), laraveltest.RefreshDatabase)
	ctx := client.Context()
	records, ripd := lgpdrecords.From(ctx), lgpdripd.From(ctx)

	care := must(records.Add(ctx, lgpdrecords.Activity{Name: "Patient care", Purpose: "Treat patients", Models: []string{"Patient"}}))
	must(records.Add(ctx, lgpdrecords.Activity{Name: "Marketing", Purpose: "Newsletters", LegalBasis: lgpd.LegitimateInterest}))
	must(records.Add(ctx, lgpdrecords.Activity{Name: "Billing", Purpose: "Invoices", LegalBasis: lgpd.Contract}))

	found := must(lgpdripd.Candidates(ctx))
	if len(found) != 2 || found[0].Activity.Name != "Marketing" || found[0].Reasons[0] != "legitimate_interest" ||
		found[1].Activity.Name != "Patient care" || found[1].Reasons[0] != "sensitive_data" {
		t.Fatalf("candidates = %+v", found)
	}

	content := lgpdripd.Content{Title: "Patient records", ProcessingActivityID: &care.ID}
	a := must(lgpdripd.Draft(ctx, content))
	if ripd.Approve(ctx, &a, "DPO") == nil {
		t.Error("no risks yet")
	}
	bad := content
	bad.Risks = []lgpdripd.Risk{{Title: "x", Likelihood: 0, Impact: 1}}
	if _, err := lgpdripd.Draft(ctx, bad); err == nil {
		t.Error("likelihood 0")
	}

	content.Risks = []lgpdripd.Risk{
		lgpdripd.Risk{Title: "Leak of diagnoses", Threat: lgpdripd.DataDisclosure, Likelihood: 2, Impact: 3}.
			Mitigated("Encryption at rest", 1, 3),
	}
	ok(t, lgpdripd.Revise(ctx, &a, content))
	if must(a.HighestRisk(false)) != lgpdripd.High || must(a.HighestRisk(true)) != lgpdripd.Medium {
		t.Error("highest risk")
	}

	ok(t, ripd.Approve(ctx, &a, "DPO"))
	if !a.IsApproved() || len(must(lgpdripd.DueForReview(ctx))) != 1 {
		t.Error("approved, review interval of -1 day")
	}
	if n := len(must(lgpdripd.Candidates(ctx))); n != 1 {
		t.Errorf("candidates = %d: patient care is assessed now", n)
	}

	var exported map[string]any
	ok(t, json.Unmarshal(must(json.Marshal(must(lgpdripd.Export(ctx, a)))), &exported))
	risk := exported["risks"].([]any)[0].(map[string]any)
	if exported["processing_activity"] != "Patient care" || risk["threat"] != "data_disclosure" || risk["level"] != "high" ||
		exported["highest_residual_risk"] != "medium" {
		t.Errorf("exported = %v", exported)
	}
	client.Command("lgpd:ripd").AssertSuccessful().
		AssertOutputContains("Patient records | approved (review due) | 1 risk(s) | highest residual medium").
		AssertOutputContains("Needs a RIPD: Marketing (legitimate_interest)")

	content.DpoOpinion = "Ok"
	ok(t, lgpdripd.Revise(ctx, &a, content))
	if a.IsApproved() || a.ApprovedBy != nil {
		t.Errorf("edits send it back to draft: %+v", a)
	}
}
