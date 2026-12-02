# Roadmap and progress

Status checked on 2026-12-02 against [OpenQuick develop at `a4a5214`](https://github.com/knowlet/OpenQuick/tree/a4a5214872d836475a4c28373db4e36065b17eec). AWS [renamed Amazon Quick to AWS Quick](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-quick-aws-quick/). Quick Sight is the BI part of AWS Quick, not the entire product. The comparison below uses public [AWS documentation](https://docs.aws.amazon.com/quick/latest/userguide/what-is.html); it is not a compatibility promise or a hands-on AWS benchmark.

## Capability comparison

| Area | AWS Quick | OpenQuick today |
| --- | --- | --- |
| Workbench, chat and agents | [Interactive chat and agent experiences](https://docs.aws.amazon.com/quick/latest/userguide/using-quick-chat.html) | Local status and synthetic CLI demo only; no Web app, model, authenticated user session or agent runtime |
| Connected knowledge and sharing | Spaces and indexes with [source ACLs](https://docs.aws.amazon.com/quick/latest/userguide/acl-best-practices-kb.html) | No connector transport, indexing, search, citation rendering or document sharing; in-memory tenant/session scope is not authentication |
| Research and scheduled Flows | [Research runs, cited reports and repeatable scheduled flows](https://docs.aws.amazon.com/quick/latest/userguide/automate-research-quick-flows.html) | No research execution, scheduler, report builder or user-facing workflow history |
| Cross-system workloads | [Quick Automate workflows](https://docs.aws.amazon.com/quick/latest/userguide/using-amazon-quick-automate.html) | Scoped approval and terminal outcomes exist in the local model; Gateway returns unavailable. No external execution, server-side credential handling or worker isolation is available |
| BI | [Quick Sight dashboards and sharing](https://docs.aws.amazon.com/quick/latest/userguide/working-with-dashboards.html) | No dataset/query engine, dashboards, embedded analytics or AWS API compatibility |
| Apps | [Natural-language application creation](https://docs.aws.amazon.com/quick/latest/userguide/what-is.html) | No app builder, runtime or distribution |

## Delivery tracker

The [clean-room workspace UX specification](workspace-ux.md) defines what parity means for the first end-user workflow.

| Priority | State | Deliverable and acceptance gate |
| --- | --- | --- |
| P0 · Local foundation | **Merged** | [#1](https://github.com/knowlet/OpenQuick/pull/1) landed on `develop`. Local status/demo success, gateway exits 1 on unavailable, 29 workspace tests passed in the Linux x86_64 smoke environment. See [captured output](screenshots/local-cli.txt) and [acceptance scope](acceptance.md). |
| P0 · Restart recovery | **Draft** | [#2](https://github.com/knowlet/OpenQuick/pull/2) is not on `develop`; its visible checks were on its old stacked base. Retarget the candidate to current `develop`, verify its exact merge tree, and test process restart at each durable boundary. A persisted unknown outcome must never be silently retried, and unsupported/corrupt journals must fail explicitly. |
| P1 · Workspace UX | **Prototype** | [Offline interaction preview](../apps/workspace-preview/README.md): chat, recent conversations, citations and activity. Preset responses and local examples only; no real identity, storage, retrieval or model. |
| P1 · First usable workflow | **Planned** | Ship an authenticated read-only workbench for two synthetic documents and one local connector. An answer must link to the exact source passage. No results or unavailable connector must produce an honest empty/error state. Two users in different tenants must not be able to retrieve each other's document, excerpt, or citation. Before any real integration, validate identity, deny policies and credential scope. |
| P2 · Research and repeatable flows | **Planned** | Add cited research reports, run history, and one read-only scheduled flow. After a process restart, one scheduled occurrence must produce at most one recorded result. Show partial results and operator-visible failures without fabricating success. |
| P2 · Analytics and sharing | **Planned** | Use one synthetic tabular dataset with a saved dashboard. Totals must match a known fixture; direct links and exports must preserve tenant and row permissions, including after revocation. Evaluate existing BI integrations before building a new visualization engine. |
| Later · Automation and Apps | **Not committed** | Evaluate user-approved external actions and app composition only after a real identity boundary, durable audit, scoped credentials and isolation are independently verified. No full AWS parity, drop-in API compatibility or production-SLA target is implied. |

A feature moves to **Merged** only when its PR lands and its acceptance evidence is attached. Passing a local unit test or pushing an implementation branch leaves a feature in **Draft**. Record the exact revision, test surface, and known limitations in [acceptance.md](acceptance.md) and [verification.md](verification.md).

### Smoke evidence for this baseline

Cloud Linux x86_64 (Debian 13), Rust/Cargo 1.100.0; the repository remains pinned to Rust 1.90.0. The local run verified `cargo build --offline --locked --release`, `cargo test --offline --locked --workspace` (29 passed), and the release CLI's `status`, `demo`, and expected nonzero `gateway` command. It did not establish production isolation, AWS behavior, real connector support, or parity with the pinned CI runtime.
