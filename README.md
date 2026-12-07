![Laravel Go LGPD RIPD](banners/laravel-go-lgpd-ripd.png)

# Laravel Go LGPD RIPD

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-lgpd-ripd?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-lgpd-ripd/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-lgpd-ripd/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-lgpd-ripd/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-lgpd-ripd?style=flat-square)](LICENSE.md)

LGPD data protection impact assessments (RIPD, art. 38) for [Laravel for Go](https://go.laravel.com): describe a processing activity's necessity, score its risks (likelihood x impact, 1 to 3, LINDDUN threats) before and after the measures, record the DPO opinion, approve it and review it periodically. `Candidates` lists the [laravel-go-lgpd-records](https://github.com/jeffersongoncalves/laravel-go-lgpd-records) activities the ANPD is likely to ask one for.

Go port of [jeffersongoncalves/laravel-lgpd-ripd](https://github.com/jeffersongoncalves/laravel-lgpd-ripd).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-lgpd-ripd
```

```go
laravel.Options{
	Packages: []laravel.Package{
		lgpd.New(func(cfg *privacy.Config) { cfg.Models = ... }),
		lgpdrecords.New(),
		lgpdripd.New(), // lgpd_impact_assessments migration + lgpd:ripd
	},
}
```

| Env | Default | |
|---|---|---|
| `LGPD_RIPD_REVIEW_MONTHS` | `12` | Months between reviews of an approved assessment |

## Usage

```go
a, err := lgpdripd.Draft(ctx, lgpdripd.Content{
	Title: "Patient records", ProcessingActivityID: &care.ID, Necessity: "...",
	Risks: []lgpdripd.Risk{
		lgpdripd.Risk{Title: "Leak of diagnoses", Threat: lgpdripd.DataDisclosure, Likelihood: 2, Impact: 3}.
			Mitigated("Encryption at rest", 1, 3),
	},
})
a.HighestRisk(false) // high (2 x 3)
a.HighestRisk(true)  // medium, after the measures

lgpdripd.From(ctx).Approve(ctx, &a, "DPO") // next review in 12 months
lgpdripd.Revise(ctx, &a, content)          // any edit sends it back to draft
lgpdripd.DueForReview(ctx)
lgpdripd.Candidates(ctx)                   // sensitive_data (art. 38), legitimate_interest (art. 10, § 3)
lgpdripd.Export(ctx, a)                    // JSON-ready, each risk with level and residual_level
```

```bash
your-app lgpd:ripd [--json]
```

Errors come back as `error` (a likelihood or impact outside 1 to 3, approving without risks, query errors). Differences from the PHP package: no admin screen or PDF; the review interval is a `privacy.Period` in code.

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
