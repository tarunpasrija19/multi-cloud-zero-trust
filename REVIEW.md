# What survives a transfer?

[Project overview](README.md) · [Supporting evidence](LIFECYCLE.md) · [Portfolio](https://tarunpasrija19.github.io/#timeline)

## Reproduce the baseline

Use a clean checkout. Record the commit with `git rev-parse HEAD` and the interpreter with `python --version`. Run from the repository root.

```sh
python lifecycle.py
python -m unittest discover -v
```

## Walkthrough

Run `python lifecycle.py --jsonl` and group results by provider. Compare access immediately after the transfer and after disablement.

**Decision check** — Check the AWS removal and Google Cloud grant independently. After disablement, identify any group links that remain and distinguish a retained assignment from an effective grant.

## Record your review

| Evidence | What to capture |
| --- | --- |
| Baseline | Fixture identifier, command and observed result |
| Challenge | One changed assumption and the decision it affects |
| Outcome | Expected versus observed behaviour, plus any failed assertion |
| Follow-up | Responsible role and the evidence needed to close the case |

This replay cannot measure provider propagation delay or session lifetime. A live review would require separate session and directory evidence.
