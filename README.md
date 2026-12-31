# FlowTaint

A standalone GenLayer Intelligent Contract that traces declared sensitive-data paths through a bounded processing graph. For example, a sanitized analytics branch can be distinct from a second branch that base64-encodes identifiers and exports them.

## Mechanism

`analyze(case_id, graph_json)` accepts 3–12 nodes with unique ids, kinds SOURCE, TRANSFORM or SINK, parent ids and public descriptions. SOURCE means sensitive input; SINK means a destination to inspect. The contract rejects cycles, missing parents and edges out of sinks. Validators independently classify each transform as PRESERVE, REMOVE or UNKNOWN. REMOVE requires an explicitly described irreversible removal of **all** sensitive input; encoding, hashing and encryption are not removal. A deterministic graph traversal propagates risk across branches and joins. Sinks report RISK, REVIEW or NO_DECLARED_PATH.

`get_receipt(owner, case_id)` returns the declared graph, its SHA-256, normalized labels and sink results. A case id is immutable per caller.

```json
[
 {"id":"s","kind":"SOURCE","parents":[],"text":"Synthetic customer identifier"},
 {"id":"t","kind":"TRANSFORM","parents":["s"],"text":"Base64 encode the identifier"},
 {"id":"o","kind":"SINK","parents":["t"],"text":"Public export"}
]
```

If validators agree on PRESERVE, the sink is RISK. Unknown transformations lead to REVIEW when a sensitive path remains possible.

## Verify

Python 3.12+:

```bash
python -m unittest discover -s tests -p test_offline.py -v
python -m pip install -r requirements-dev.txt
python -m pytest tests/direct -q
genvm-lint check contracts/flow_taint.py
```

Offline tests use a fake SDK. Direct Mode uses official GenLayer tooling with mocked model responses, not live network consensus. The runner is pinned in the contract header. No wallet, transfer or deployment is included.

## Boundaries

This analyzes **declared descriptions**, not actual code or live traffic. A dishonest description or a wrong model classification can produce a misleading result. NO_DECLARED_PATH is not a security certification. Do not place personal data or secrets in the public input. Consensus failure does not authorize an export.
