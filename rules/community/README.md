Drop vetted third-party `.yar` files here (e.g. from YARA-Rules or Neo23x0/signature-base).

- Check each repo's license and credit it in the report.
- Every rule needs a `severity` meta field (`high` / `medium` / `low`); rules without one are treated as `medium`.
- Keep the whole set under ~200 rules so startup stays fast.
