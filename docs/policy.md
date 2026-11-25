# Policy configuration

Copy `example-policy.yml` per engagement and edit the thresholds:

```console
cp example-policy.yml customer-a.yaml
tenken-cli --org-url https://github.com/customer-a --policy customer-a.yaml
```

Policy thresholds always live in this YAML file, never hardcoded in Go — that
is what lets each engagement tune checks without a rebuild. Every key in
`example-policy.yml` is annotated with the checklist test it replaces and its
status (implemented / planned / needs research), and the file ships in the
release archives, so a customer's first policy file needs no repo checkout.

When running interactively (no CLI flags), the menu loads the chosen policy
file and lets you override its `secret_scanning` / `pipeline_scanning` values
for that single run — overrides are never written back to the file. The
flag-driven path always uses the policy file's values as-is.
