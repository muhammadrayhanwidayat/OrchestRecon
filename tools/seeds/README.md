# `tools/seeds/` — curated payload seeds

Hand-maintained payload entries for categories the automated extractor cannot
reliably pull (payloads built with f-strings / variables inside skill function
bodies: GraphQL queries, JWT `alg:none` variants, host-header payloads, SOAP
envelopes, WAF-bypass transforms).

Every entry is a well-known public technique (PortSwigger Web Security Academy,
OWASP WSTG, HackTricks, the corresponding skill's own prose). No secrets, no
real targets — `{{TARGET}}` / `{{OOB_DOMAIN}}` placeholders only.

`tools/build_data.py` merges every `seeds/payloads/*.json` into the
corresponding `data/payloads/*.json` (same dedup/merge as skill-sourced
entries). Edit these files by hand; then run `python tools/build_data.py`.

Entry schema = the payload schema in `data/README.md`. `provenance` uses
`{"source": "curated", "ref": "<where the technique is documented>"}`.
