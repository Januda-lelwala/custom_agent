# Cybersecurity Helpdesk Agent

Python security helpdesk with FastAPI, LangGraph, and a SQLite-backed simulated SOC queue. The local demo uses synthetic policies and identities. It runs without a model API key.

## Test only the WSO2 LLM provider

Set `LLM_ONLY=true` and attach the provider in Agent Manager. Agent Manager injects `LLM_PROVIDER_URL` and `LLM_PROVIDER_KEY`. As in the WSO2 IT helpdesk sample, the gateway request defaults to `gpt-4o-mini`. Set `LLM_MODEL` only if your provider expects a different model ID. Run `python main.py` and send a message to `POST /chat`. Each request calls the gateway with the helpdesk prompt. This mode skips SQLite, case handling, and session history. Use a private test deployment with synthetic messages.

## Run locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-lock.txt
python main.py
```

If Python lacks `venv` support and you have uv, use `uv venv` and `uv pip install -r requirements-lock.txt`.

```bash
curl -s http://localhost:8000/health
curl -s http://localhost:8000/chat -H 'Content-Type: application/json' \
  -d '{"message":"I received a suspicious email."}'
```

Send the returned `session_id` with subsequent messages. You can supply details such as `I opened it; time: yesterday afternoon; asset: LT-104`. Review the updated draft and send its exact `confirm <draft-id> <revision>` command. Ask for `status of case SEC-...` with the returned case ID. Requests without an Authorization header use synthetic Alice. Use `Authorization: Bearer demo-bob` to exercise isolation locally. Keep demo mode on a trusted workstation or private test network.

The SQLite file defaults to `helpdesk.sqlite3`. Optional settings include `HELPDESK_DB`, `AGENT_VERSION`, `SOC_URGENT_CONTACT` and `SOC_EVIDENCE_CHANNEL`. In model mode, set `LLM_MODEL` and `OPENAI_API_KEY`, or configure `LLM_MODEL` with the Agent Manager-injected `LLM_PROVIDER_URL` and `LLM_PROVIDER_KEY`. The model only classifies unrecognized requests. Approved guidance, draft confirmation, and case writes are controlled by the application.

For a staging identity integration, configure `JWT_PUBLIC_KEY_FILE`, `JWT_ISSUER`, and `JWT_AUDIENCE` together. Verify that the gateway forwards RS256 bearer tokens with `sub` and `tenant` claims, and set both SOC contact variables. The queue remains local SQLite. Real SOC delivery, organization-specific approved text, retention enforcement, and optional MCP connectors are deployment work described in the [build guide](CYBERSECURITY_HELPDESK_AGENT.md).

## Verify

```bash
pip install -r requirements-dev.txt
python -m pytest
python scripts/seed_traffic.py
```

Run the traffic script against a local running service. It creates synthetic reports in that service's database.
