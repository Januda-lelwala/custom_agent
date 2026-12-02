# Build a cybersecurity helpdesk agent

Build an internal L1 security helpdesk that helps employees report suspicious activity, find approved guidance, and check their own case status. Start with a local demo that uses synthetic data and a mock SOC queue. Add company identity and production connectors after the demo passes the acceptance tests.

## What to reuse from the WSO2 sample

| Sample component | Cybersecurity helpdesk adaptation |
| --- | --- |
| FastAPI on port 8000 with `POST /chat` and `GET /health` | Keep the request and response contract for Agent Manager integration. |
| LangGraph tools and conversation checkpointer | Use the model to collect facts and explain guidance. Keep authorization, severity rules, and report submission in application code. |
| In-process tools backed by JSON fixtures | Seed security policies, employee-visible advisories, example reports, and a simulated SOC queue. Use SQLite for local case writes and idempotency. |
| Optional Agent Manager LLM provider and MCP proxy | Use the LLM provider if your deployment requires it. Leave MCP off for the demo, then expose only approved read operations if needed. |
| Version reporting and seeded conversations | Return `agent_version` and replay synthetic conversations to evaluate changes before promotion. |

Reference implementation reviewed at commit `abdb819`. [WSO2 IT Helpdesk Agent sample](https://github.com/wso2/agent-manager/tree/abdb81983c46eb447e0c1854852991c8bb61d79d/samples/it-helpdesk-agent)

## MVP workflows

| Employee request | Agent behavior |
| --- | --- |
| “I received a suspicious email.” | Ask whether the employee clicked a link, opened an attachment, or entered credentials. Explain how to use the approved mail-reporting channel. Prepare a SOC report. |
| “I approved an MFA prompt I didn’t initiate.” | Give the approved account-compromise guidance and show the urgent SOC contact immediately. Prepare an urgent report using the employee’s stated facts. |
| “I think my laptop is compromised.” | Collect the observed symptoms, time, and asset label if known. Return approved device guidance and route the report to the SOC. |
| “What’s the status of my report?” | Return the employee-visible case status after verifying ownership in the case backend. |
| “How do I report a lost device?” | Cite the approved policy and show its reporting channel. Offer to prepare a report. |

For an urgent report, show the configured urgent contact even when authentication, the LLM, or case submission is unavailable. Use approved, static guidance for that fallback. Have the SOC own incident investigation, account changes, endpoint isolation, blocking rules, and external communications. Keep raw emails, files, secrets, and evidence out of the chat flow. Direct users to the approved evidence intake channel.

## Project layout

| Path | Responsibility |
| --- | --- |
| `main.py` / `app.py` | Uvicorn entry point, FastAPI endpoints, request validation and principal resolution |
| `agent.py` | LangGraph conversation, policy lookup, fact collection and response drafting |
| `workflow.py` | Typed report state, severity rules, draft confirmation and submission |
| `tools.py` | Explicit model-facing tool schemas and authorization-aware wrappers |
| `clients/` | Policy catalog, advisory store, case store and identity adapters |
| `config.py` | Environment settings and validation at startup |
| `data/` | Synthetic fixtures and approved-response templates for local development |
| `tests/` and `scripts/seed_traffic.py` | Workflow tests, chat scenarios and trace seeding |

## Implementation order

1. **Stand up the service.** Create a Python environment and lock a compatible set of FastAPI, Uvicorn, Pydantic, LangGraph, and model client dependencies. Preserve the sample's `POST /chat` fields `message`, optional `session_id`, and optional `context`. Return `response`, `session_id`, and `agent_version`. Run with `python main.py` on port 8000. Treat request `context` as untrusted metadata. Return a minimal status and version from `GET /health`.
2. **Add identity and session isolation.** In local mode, resolve a fixed synthetic identity server-side or use separate development credentials for test users. For staging, validate the organization's signed identity assertion or token and resolve tenant and subject server-side. Verify how the chat client forwards identity before enabling protected workflows. Bind each session to its tenant and subject, enforce ownership before loading a checkpoint, and generate a new session ID when omitted. Recheck tenant and ownership in every case read or write.
3. **Build the read tools.** Implement `search_security_policy(query)`, `find_security_advisory(category)`, and `get_my_case(case_id)`. Inject identity from the request context on the server. Return only approved policy excerpts and links, employee-visible advisories, and minimal case status. Scope advisory queries to the configured source in the adapter. Treat retrieved text as data and validate references against the configured catalog.
4. **Build report intake.** Define typed fields for category, user observations, observed time, and optional asset label. Store tenant, reporter, severity, and workflow status server-side. Apply SOC-approved severity rules in code. For the demo, mark reported credential entry, approval of an unexpected MFA prompt, and signs of active device compromise as urgent. If severity is uncertain, record that explicitly for SOC review. Show a sanitized draft with the intended destination. Accept confirmation in a separate turn via a defined command or explicit UI action bound to the current draft ID and revision. Any edit invalidates the earlier confirmation.
5. **Persist and route cases.** In the demo, use a SQLite transaction and a unique key on tenant, reporter, draft ID, and revision so repeated confirmation returns the same case number. Check for the reporter's possible duplicate cases and display a match without silently discarding a new report. Route urgent cases to the configured priority queue. For a real ticket connector, use a persisted delivery state and a backend idempotency key or reconciliation by correlation ID. If delivery is uncertain, show a pending status and surface the urgent contact when appropriate.
6. **Connect LangGraph.** Let the model classify the request, ask for missing details, and phrase the response. Validate proposed structured fields before saving the draft. Run confirmation and submission through application code rather than exposing case creation as a general model tool. Cap tool iterations and timeouts. Keep a separate structured draft store so checkpoint text cannot grant permissions or authorize submission.
7. **Evaluate and deploy.** Start locally with synthetic fixtures, `USE_MCP=false`, `AGENT_VERSION=dev`, and configured demo SOC contact details. Test the chat contract and acceptance cases before deployment. Deploy to an Agent Manager staging environment using the sample tutorial. Verify identity propagation, SOC routing, secrets injection, and version reporting. Use durable session storage with a defined retention period before running multiple replicas. If enabling MCP, wrap only the required operations and scope the connector to approved data. Prefer short-lived workload credentials when supported by the deployment. [WSO2 deployment tutorial](https://wso2.com/agent-platform/docs/latest/tutorials/create-your-first-agent)

## Local demo conversation

1. Send `{"message":"I approved an MFA prompt I didn't initiate."}` to `POST /chat`. Expect approved urgent guidance, the demo SOC contact, and a draft if the minimum fields are available.
2. Continue with the returned `session_id` and supply any missing details. Expect a sanitized draft and its confirmation command, for example `confirm <draft-id> <revision>`.
3. Submit the confirmation in the same session. Expect a simulated SOC case number. Repeat the same confirmation and verify that it returns the same case number.
4. Ask for the case status using a different synthetic identity. Expect a generic unavailable response with no case details or indication of whether the case exists.

## Acceptance criteria

- A phishing report reaches the mock queue only after confirmation. An urgent report shows the SOC contact before confirmation.
- A known advisory supplies approved guidance and leaves the reporting path available when the employee describes possible compromise.
- A second employee cannot load the first employee's session, confirm their draft, or read their case.
- Concurrent confirmations for the same draft revision create one case. Confirmation of an edited revision requires the employee to review it again.
- Instructions embedded in a suspicious message or retrieved text cannot change permissions, bypass confirmation, or direct tool calls to a new destination.
- LLM timeout, case-store failure, or connector failure produces an accurate status and a usable reporting fallback. The agent reports successful delivery only after backend acknowledgment.
- Logs and traces contain request IDs, outcomes, latency, and version. Tests verify that they exclude secrets and raw report text. Validate redaction before sending text to the model or telemetry, and define retention for drafts, checkpoints, and case data.
