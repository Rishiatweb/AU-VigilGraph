"""Read-only advisory gateway. No tools, user-selected destinations or raw reports."""

import asyncio
import json
import logging
from pathlib import Path
from typing import Callable, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field

from app.config import Settings, get_settings
from app.layer0_governance.control_room import ControlRoom, HaltedError, control_room
from app.layer3_ai.graph_grounding import SIGNALS, Signal, check_judgement
from app.layer3_ai.honeytoken_guard import CanaryDetected, check_prompt
from app.schemas import ApplicabilityJudgement

URLS = {
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
    "groq": "https://api.groq.com/openai/v1/chat/completions",
}
PROMPTS = Path(__file__).with_name("prompts")
MAX_FACTS = 32
Task = Literal["report", "flag", "correlation", "simulation", "applicability"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Fact(Strict):
    # Only pre-approved categories cross the provider boundary. Original IDs stay local.
    evidence_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    signal: Literal["vendor_match", "duplicate_origin", "no_direct_match", "not_evaluated", "unverified_mention",
                    "baseline_available", "simulated_interruption", "simulated_recovery",
                    "independent_fallback_assumed", "missing_prerequisite", "conflicting_evidence",
                    "insufficient_evidence"] | Signal
    count: int = Field(default=1, ge=1, le=100000)


class Request(Strict):
    task: Task
    facts: list[Fact] = Field(min_length=1, max_length=MAX_FACTS)


class Summary(Strict):
    summary: str
    review_flag: Literal["review", "insufficient_evidence"]
    evidence_ids: list[str]
    limitations: str


class Result(Strict):
    provider: Literal["offline", "openrouter", "groq"]
    model: str | None
    prompt_version: str
    answer: Summary | ApplicabilityJudgement
    human_review_required: Literal[True] = True


def _schema(model: type[BaseModel]) -> dict:
    # Both providers require every object property to be required in strict mode.
    schema = model.model_json_schema()

    def visit(value):
        if isinstance(value, list):
            for child in value:
                visit(child)
        elif isinstance(value, dict):
            for key in ("default", "minimum", "maximum", "title"):
                value.pop(key, None)
            if value.get("type") == "object":
                value["required"] = list(value["properties"])
                value["additionalProperties"] = False
            for key, child in value.items():
                if key in {"properties", "$defs", "patternProperties", "dependentSchemas"}:
                    for subschema in child.values():
                        visit(subschema)
                else:
                    visit(child)

    visit(schema)
    return schema


def _offline(request: Request, version: str) -> Result:
    if request.task == "applicability":
        answer = ApplicabilityJudgement(verdict="uncertain", confidence=0,
                                        rationale="No validated model judgement. Review prerequisites.")
    else:
        answer = Summary(summary="Signals for review: " + ", ".join(sorted({f.signal for f in request.facts})),
                         review_flag="insufficient_evidence",
                         evidence_ids=sorted({f.evidence_id for f in request.facts}),
                         limitations="Offline summary. No model inference or confirmation.")
    return Result(provider="offline", model=None, prompt_version=version, answer=answer)


def _validate(response: httpx.Response, output: type[BaseModel], references: dict[str, str], request: Request):
    choice = response.json()["choices"][0]
    message = choice["message"]
    if choice.get("finish_reason") != "stop" or message.get("refusal") or message.get("tool_calls"):
        raise ValueError("Incomplete response")
    answer = output.model_validate_json(message["content"], strict=True)
    if isinstance(answer, ApplicabilityJudgement) and "preconditions_checked" not in answer.model_fields_set:
        raise ValueError("Missing prerequisite checks")
    groups = ([answer.evidence_ids] if isinstance(answer, Summary)
              else [check.evidence_ids for check in answer.preconditions_checked])
    if not groups or any(not group or not set(group) <= references.keys() for group in groups):
        raise ValueError("Missing or unsupported citations")
    for group in groups:
        group[:] = list(dict.fromkeys(references[ref] for ref in group))
    if isinstance(answer, Summary) and (not answer.summary.strip() or not answer.limitations.strip()):
        raise ValueError("Incomplete summary")
    if isinstance(answer, ApplicabilityJudgement):
        if any(f.signal in SIGNALS for f in request.facts):
            return check_judgement(answer, ((f.signal, f.evidence_id) for f in request.facts))
        # Older, generic review requests supply no positive prerequisite proof.
        if answer.verdict != "uncertain" or not answer.rationale.strip():
            raise ValueError("Unsupported verdict")
    return answer


def _log(actor, action, target, detail):
    logging.getLogger(__name__).info("%s %s %s %s", actor, action, target, detail)


class Gateway:
    def __init__(self, settings: Settings, *, room: ControlRoom = control_room,
                 audit: Callable = _log, transport: httpx.AsyncBaseTransport | None = None):
        self.settings, self.room, self.audit, self.transport = settings, room, audit, transport

    async def review(self, request: Request) -> Result:
        cfg = self.settings
        request = Request.model_validate(request.model_dump())
        applicability = request.task == "applicability"
        version = "cve_filter_v1" if applicability else "supply_chain_narrative_v1"
        if applicability and any(f.signal in SIGNALS for f in request.facts):
            version = "cve_filter_v2"
        output = ApplicabilityJudgement if applicability else Summary

        def event(outcome, provider="offline", model=None, **detail):
            self.audit("llm", "llm." + outcome, provider,
                       {"task": request.task, "prompt_version": version, "model": model, **detail})

        def check(provider="offline", model=None, *, prompt=None):
            try:
                if prompt is None:
                    self.room.check()
                else:
                    check_prompt(prompt, cfg.llm_canaries.get_secret_value(), self.room)
            except HaltedError as exc:
                if isinstance(exc, CanaryDetected):
                    event("canary_detected")
                event("halted", provider, model, reason=self.room.state().reason)
                raise

        aliases = {f"E{i}": fact.evidence_id for i, fact in enumerate(request.facts, 1)}
        facts = [dict(evidence_id=alias, signal=fact.signal, count=fact.count)
                 for alias, fact in zip(aliases, request.facts)]
        messages = [
            {"role": "system", "content": (PROMPTS / (version + ".txt")).read_text(encoding="utf8")},
            {"role": "user", "content": json.dumps(dict(task=request.task, facts=facts))},
        ]
        check(prompt=request.model_dump_json() + json.dumps(messages))
        if not cfg.llm_enabled:
            event("disabled")
            return _offline(request, version)

        providers = [cfg.llm_provider]
        if cfg.llm_allow_failover:
            providers.extend(name for name in URLS if name != cfg.llm_provider)
        advanced = request.task in {"simulation", "correlation", "applicability"}
        last_provider, last_model = "offline", None
        for provider in providers:
            check(last_provider, last_model)
            key = getattr(cfg, provider + "_api_key").get_secret_value().strip()
            model = getattr(cfg, provider + ("_reasoning_model" if advanced else "_model"))
            if not key or not model.strip():
                event("unconfigured", provider)
                continue
            payload = dict(model=model, messages=messages, response_format={
                "type": "json_schema", "json_schema": {
                    "name": output.__name__, "strict": True, "schema": _schema(output),
                },
            })
            if provider == "openrouter":
                payload.update(max_tokens=cfg.llm_max_tokens,
                               provider={"require_parameters": True, "data_collection": "deny"})
            else:
                payload.update(max_completion_tokens=cfg.llm_max_tokens)
            last_provider, last_model = provider, model
            event("attempt", provider, model)
            try:
                async with asyncio.timeout(cfg.llm_timeout_seconds):
                    async with httpx.AsyncClient(transport=self.transport, trust_env=False,
                                                 timeout=cfg.llm_timeout_seconds) as client:
                        check(provider, model)
                        # A halt cancels the call in flight instead of waiting for the provider.
                        response = await self.room.run_revocable(client.post(
                            URLS[provider], json=payload, headers={"Authorization": "Bearer " + key}))
            except HaltedError:
                event("halted", provider, model, reason=self.room.state().reason, revoked=True)
                raise
            except (httpx.TransportError, TimeoutError):
                check(provider, model)
                event("unavailable", provider, model)
                continue
            check(provider, model)
            if response.status_code in (408, 429) or response.status_code >= 500:
                event("unavailable", provider, model)
                continue
            if response.status_code != 200:
                event("rejected", provider, model)
                break
            try:
                answer = _validate(response, output, aliases, request)
            except (ValueError, KeyError, IndexError, TypeError, AttributeError):
                if applicability:
                    event("unsupported_claim", provider, model)
                event("invalid", provider, model)
                break
            event("completed", provider, model)
            return Result(provider=provider, model=model, prompt_version=version, answer=answer)
        check(last_provider, last_model)
        event("fallback")
        return _offline(request, version)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    example = Request(task="report", facts=[Fact(evidence_id="demo-1", signal="unverified_mention")])
    print(asyncio.run(Gateway(get_settings()).review(example)).model_dump_json(indent=2))
