import logging
from pathlib import Path
import re
import sqlite3
from time import monotonic
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import jwt
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from agent import build_agent, build_chat_model, provider_reply, route_message
from config import Config
from store import StaleDraft, Store, Unavailable
from tools import Guidance
from workflow import Principal, URGENT, category_for, merge_report, sanitize


log = logging.getLogger("uvicorn.error").getChild("helpdesk")
CONFIRM = re.compile(r"confirm ([a-f0-9-]{36}) ([1-9][0-9]{0,8})", re.I)
CASE_ID = re.compile(r"\bSEC-[A-F0-9]{12}\b", re.I)
STATUS = re.compile(r"\b(?:status|track|check)\b|^SEC-[A-F0-9]{12}$", re.I)
UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


class ProviderChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    session_id: str | None = None
    context: dict | None = None


class ChatRequest(ProviderChatRequest):
    session_id: str | None = Field(default=None, pattern=UUID_PATTERN)


class ChatResponse(BaseModel):
    response: str
    session_id: str | None
    agent_version: str


def principal_for(request: Request, config: Config) -> Principal | None:
    auth = request.headers.get("Authorization", "")
    if not config.jwt_public_key:
        if auth in ("", "Bearer demo-alice"):
            return Principal("demo", "alice")
        if auth == "Bearer demo-bob":
            return Principal("demo", "bob")
        return None
    if not auth.startswith("Bearer "):
        return None
    try:
        claims = jwt.decode(
            auth[7:], config.jwt_public_key, algorithms=["RS256"],
            audience=config.jwt_audience, issuer=config.jwt_issuer,
            options={"require": ["exp", "sub", "tenant"]},
        )
    except jwt.InvalidTokenError:
        return None
    tenant, subject = claims["tenant"], claims["sub"]
    if not all(isinstance(value, str) and 0 < len(value) <= 200 for value in (tenant, subject)):
        return None
    return Principal(tenant, subject)


def create_app(config: Config | None = None) -> FastAPI:
    config = config or Config.from_env()
    app = FastAPI(title="Cybersecurity Helpdesk Agent")

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, error: RequestValidationError):
        return JSONResponse(status_code=422, content={"detail": "Invalid request format."})

    @app.get("/health")
    def health():
        return {"status": "ok", "agent_version": config.version}

    if config.llm_only:
        model = build_chat_model(config)

        @app.post("/chat", response_model=ChatResponse)
        async def test_provider(body: ProviderChatRequest):
            message = sanitize(body.message)
            if not message:
                raise HTTPException(status_code=422, detail="Enter a message.")
            try:
                response = await provider_reply(model, message)
            except Exception as error:
                log.warning("LLM provider call failed (%s)", type(error).__name__)
                raise HTTPException(status_code=502, detail="The LLM provider did not return a reply.") from None
            return ChatResponse(response=response, session_id=body.session_id or str(uuid4()),
                                agent_version=config.version)

        return app

    store = Store(config.database)
    guidance = Guidance(Path(__file__).parent / "data")
    agent = build_agent(config)

    @app.post("/chat", response_model=ChatResponse)
    async def chat(body: ChatRequest, request: Request):
        start = monotonic()
        request_id = uuid4().hex
        principal = principal_for(request, config)
        session = None
        command = body.message.strip()
        text = sanitize(command)
        category = category_for(text)
        urgent = bool(URGENT.search(text))
        fallback = f"Use the approved reporting channel: {config.evidence_channel}."

        def reply(message: str, outcome: str) -> ChatResponse:
            if urgent:
                message = f"Urgent SOC contact: {config.urgent_contact}\n{guidance.explain(category)}\n\n{message}"
            log.info("request_id=%s outcome=%s latency_ms=%.1f agent_version=%s",
                     request_id, outcome, (monotonic() - start) * 1000, config.version)
            return ChatResponse(response=message, session_id=session, agent_version=config.version)

        def preview(draft):
            queue = "urgent" if draft.report.severity == "urgent" else "standard"
            return (
                f"Draft for the {queue} SOC queue\n{draft.report.preview()}\n\n"
                f"Reply with more details to update the draft, or submit it with:\nconfirm {draft.id} {draft.revision}"
            )

        if principal is None:
            return reply(f"Sign in to use case reporting and tracking. {fallback}", "authentication_required")

        try:
            session = await run_in_threadpool(store.session, body.session_id, principal)
            if not text:
                return reply("Describe a security concern or ask for security policy guidance.", "empty_message")
            draft = await run_in_threadpool(store.active_draft, session, principal)
            if command.lower() in ("show draft", "review draft"):
                if not draft:
                    return reply("There is no active draft in this session.", "no_draft")
                category = draft.report.category
                urgent = draft.report.severity == "urgent"
                return reply(preview(draft), "draft_reviewed")
            if match := CONFIRM.fullmatch(command):
                if draft and draft.id == match[1].lower():
                    category = draft.report.category
                    urgent = draft.report.severity == "urgent"
                case = await run_in_threadpool(store.submit, session, principal, match[1].lower(), int(match[2]))
                return reply(f"Case {case.id} queued in the {case.queue} SOC queue.", "case_queued")
            if command.lower().split(maxsplit=1)[0] == "confirm":
                return reply("Use the complete confirmation command shown with your current draft.", "invalid_confirmation")
            if STATUS.search(command) and (CASE_ID.search(command) or "case" in command.lower()):
                case_id = CASE_ID.search(command)
                if case_id is None:
                    return reply("Please provide your case number.", "case_id_required")
                case = await run_in_threadpool(store.get_case, principal, case_id[0].upper())
                return reply(f"Case {case.id} status: {case.status}.", "case_found")

            if draft:
                category = draft.report.category
                urgent = urgent or draft.report.severity == "urgent"
            route = (
                {"category": category, "intent": "report"}
                if urgent or draft else await route_message(agent, text)
            )
            category = route["category"]
            if route["intent"] == "policy":
                return reply(f"{guidance.explain(category)} {fallback} To start a report, describe what happened.",
                             "policy")
            if route["intent"] != "report":
                return reply(f"I can help with security policies, reporting suspicious activity, and checking your cases. {fallback}",
                             "guidance")
            if text.startswith("[Pasted content removed"):
                return reply(f"{fallback} Please describe what happened in your own words.", "pasted_content")
            report = merge_report(category, text, draft.report if draft else None)
            saved = await run_in_threadpool(store.save_draft, session, principal, report, draft)
            duplicate = await run_in_threadpool(store.possible_duplicate, principal, report)
            lines = [] if urgent else [guidance.explain(category)]
            advisory = guidance.find_security_advisory(category)
            if advisory:
                lines.append(advisory)
            if duplicate:
                lines.append(f"You have an open case in this category ({duplicate.id}). You can still submit this report.")
            lines.extend([
                guidance.search_security_policy(category)["question"],
                preview(saved),
            ])
            return reply("\n\n".join(lines), "draft_saved")
        except Unavailable:
            return reply(f"The requested item is unavailable. {fallback}", "unavailable")
        except StaleDraft:
            return reply("The draft changed. Send 'show draft' to review it and get the current confirmation command.", "draft_changed")
        except sqlite3.Error:
            contact = "" if urgent else f" For urgent incidents, contact {config.urgent_contact}."
            return reply(f"Case storage did not confirm this operation. {fallback}{contact}", "storage_error")

    return app
