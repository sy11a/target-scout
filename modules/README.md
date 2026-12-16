# Module pack index

One line per engine module. Each module: `modules/<id>/contract.yaml` (source,
module-contract §1) + `modules/<id>/README.md`; engine wiring is generated to
`modules/<id>/generated.module.yaml` by `tools/gen_module.py` — never hand-edit.

| id          | risk.mode | image                                  |
|-------------|-----------|----------------------------------------|
| httpx-probe | passive   | registry.local/ts/httpx@sha256:PENDING-L3 (unpinned until L3) |
