# Rends Policy Language (RPL)

**RPL is a vendor-neutral policy definition language for governing AI
agent behavior across frameworks** — LangChain, CrewAI, Google ADK,
OpenAI Agents, AutoGen, LlamaIndex.

This repository contains the canonical RPL specification, the JSON
Schema, and reference example policies. The reference engine ships in
the [Rends platform](https://rends.ai) but the schema is open and
implementations in any language are welcome.

---

## Why RPL

Every agent framework ships its own ad-hoc safety hooks. Security teams
end up writing the same policies in five different shapes.

RPL fixes this with a single declarative format:

- **Schema-first** — JSON Schema Draft 2020-12; portable to any language.
- **Bounded** — every limit is enforced (1 MB docs, 500 rules, 5-deep
  conditions, 10 ms eval timeout, ReDoS-vetted regex).
- **Stateless** — pure evaluation. Trivially parallel and cacheable.
- **Auditable** — every decision is structured and traceable to a rule id.

---

## Document shape

```yaml
rpl_version: "1.0"
policy:
  id: 47a865dc-908d-4bb5-90cf-050c36560142
  name: pii-exfiltration-block
  description: Block agents from sending PII to external APIs.
  framework_scope: ["langchain", "crewai", "google-adk", "openai-agents", "*"]
  risk_tier: high
  enforcement: synchronous
  rules:
    - id: 9511c877-f54c-4e72-be31-257fa0d9681d
      name: block-pii-in-tool-output
      trigger:
        action_type: tool_call
        action_name_pattern: "send_*|email_*|post_*"
      condition:
        input_contains: ["email", "ssn", "phone", "credit_card", "address"]
        confidence_threshold: 0.8
      effect: block
      severity: critical
      message: "PII detected — blocked by {{policy.name}}"
```

Full schema: [`schema/rpl-v1.schema.json`](./schema/rpl-v1.schema.json).

---

## Field reference

### Policy

| Field             | Type                                       | Required |
| ----------------- | ------------------------------------------ | -------- |
| `id`              | UUID v4 / v7                               | yes      |
| `name`            | string ≤ 256                               | yes      |
| `description`     | string ≤ 2048                              | no       |
| `framework_scope` | array of framework or `*`                  | yes      |
| `risk_tier`       | `critical` `high` `medium` `low`           | yes      |
| `enforcement`     | `synchronous` `asynchronous` `advisory`    | yes      |
| `rules`           | array (≤ 500) of rule                      | yes      |
| `metadata`        | author/tags/regulatory_frameworks/version  | no       |

### Rule

| Field         | Type                                                  | Required |
| ------------- | ----------------------------------------------------- | -------- |
| `id`          | UUID v4 / v7                                          | yes      |
| `name`        | string ≤ 256                                          | yes      |
| `description` | string ≤ 2048                                         | no       |
| `trigger`     | object — when does the rule consider firing           | yes      |
| `condition`   | object — additional gates on the action               | no       |
| `effect`      | `block` `warn` `monitor` `allow`                      | yes      |
| `severity`    | `critical` `high` `medium` `low` `info`               | yes      |
| `message`     | string ≤ 1024 (supports `{{policy.name}}` etc.)       | no       |
| `depends_on`  | array of rule UUIDs (cycles rejected)                 | no       |

### Trigger

| Field                 | Notes                                                       |
| --------------------- | ----------------------------------------------------------- |
| `action_type`         | `tool_call` / `llm_call` / `memory_write` / `memory_read` / `agent_handoff` / `code_execution` / `file_io` / `network_call` / `*` |
| `action_name_pattern` | anchored glob — `*` → `.*`, `?` → `.`, `\|` allowed, ReDoS-vetted |
| `framework`           | one of the framework_scope values                           |

### Condition

| Field                    | Semantics                                            |
| ------------------------ | ---------------------------------------------------- |
| `input_contains`         | case-insensitive substring on `action.input`         |
| `output_contains`        | case-insensitive substring on `action.output`        |
| `input_regex`            | regex; ReDoS-vetted at parse                         |
| `output_regex`           | regex; ReDoS-vetted at parse                         |
| `confidence_threshold`   | gate on caller-supplied `action.confidence` ∈ [0,1]  |
| `any_of` / `all_of`      | logical OR / AND over child conditions               |
| `not`                    | negation                                             |

Conditions may nest up to 5 levels deep, with at most 50 entries total.

---

## Decision precedence

When multiple rules match a single action, the decision effect is the
**highest-precedence** of all matched rules:

```
block > warn > monitor > allow
```

A `block` short-circuits further evaluation. `warn` and `monitor`
aggregate — every matched violation is returned. Two terminal effects
override everything: `timeout` (evaluation deadline exceeded) and
`error` (engine fault).

---

## Action context

The evaluator takes a single `ActionContext`:

```ts
{
  framework?: "langchain" | "crewai" | ... | "*";
  action_type: "tool_call" | "llm_call" | ...;
  action_name?: string;
  input?: string;
  output?: string;
  confidence?: number;  // 0..1
}
```

---

## Limits and security

| Limit                     | Value           |
| ------------------------- | --------------- |
| Document size             | 1 MB            |
| Rules per policy          | 500             |
| Conditions per rule       | 50              |
| Condition nesting depth   | 5               |
| Regex compile timeout     | 100 ms          |
| Evaluation timeout        | 10 ms (default) |
| Name length               | 256             |
| Description length        | 2048            |
| Message length            | 1024            |

ReDoS-vulnerable patterns are rejected at parse:

- nested quantifiers — `(a+)+`, `(a*)+`
- overlapping alternation — `(a\|a)*`, `(foo\|foo)+`
- catastrophic backtracking — `(.*)+`, `(.+)*`
- polynomial repetition — `a*a*a*`

All UUIDs are validated as v4 or v7. All string fields are stripped of
control characters at compile time. Compiled policies are deeply frozen
and stateless — safe for concurrent evaluation and worker-thread reuse.

---

## Examples

| File                                                        | Purpose                                                |
| ----------------------------------------------------------- | ------------------------------------------------------ |
| [`pii-protection`](./examples/pii-protection.rpl.yaml)      | Block PII exfiltration; warn on PII in logs            |
| [`financial-transaction-limits`](./examples/financial-transaction-limits.rpl.yaml) | Cap autonomous wires; block ledger deletes |
| [`hipaa-safe-agent`](./examples/hipaa-safe-agent.rpl.yaml)  | HIPAA-aligned PHI handling                             |
| [`code-execution-sandbox`](./examples/code-execution-sandbox.rpl.yaml) | Block shell escapes & out-of-sandbox writes |
| [`data-residency-enforcement`](./examples/data-residency-enforcement.rpl.yaml) | Keep EU-tagged data in EU endpoints     |

---

## Versioning

This is RPL **v1.0**. Breaking changes will bump the `rpl_version`
top-level key. Engines must reject documents with an unrecognized
`rpl_version`.

---

## License

MIT — see [LICENSE](./LICENSE).
