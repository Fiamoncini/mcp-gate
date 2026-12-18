"""Policy file: what each tool may do, parsed and validated up front.

A bad policy must stop the gate from starting. A silent typo like `acton: allow`
would otherwise leave a write tool open.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ACTIONS = ("allow", "deny", "confirm")
MARK_MODES = ("off", "delimit", "datamark")
CONFIRM_MODES = ("auto", "elicit", "token")


class PolicyError(ValueError):
    """The policy file is invalid."""


def _kind(value: Any) -> str:
    # bool is a subclass of int in Python, and False == 0. Keep them apart.
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int | float):
        return "number"
    return type(value).__name__


def _same_value(value: Any, allowed: Any) -> bool:
    return _kind(value) == _kind(allowed) and value == allowed


MAX_INT = 2**63  # larger integers break JSON encoding (4300 digit limit) and float conversion


def _has_non_finite(value: Any) -> bool:
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, int) and not isinstance(value, bool):
        return abs(value) >= MAX_INT
    if isinstance(value, dict):
        return any(_has_non_finite(v) for v in value.values())
    if isinstance(value, list | tuple):
        return any(_has_non_finite(v) for v in value)
    return False


@dataclass(frozen=True)
class ArgRule:
    """Constraints for one argument. Every field that is set must hold."""

    regex: re.Pattern[str] | None = None
    min: float | None = None
    max: float | None = None
    enum: tuple[Any, ...] | None = None
    max_length: int | None = None
    required: bool = False

    def check(self, name: str, value: Any) -> str | None:
        """Return a reason string if the value breaks the rule, else None."""
        if self.enum is not None and not any(_same_value(value, e) for e in self.enum):
            return f"argument '{name}' must be one of {list(self.enum)}"
        if self.regex is not None:
            if not isinstance(value, str) or not self.regex.fullmatch(value):
                return f"argument '{name}' does not match /{self.regex.pattern}/"
        if self.min is not None or self.max is not None:
            # bool is a subclass of int in Python. Refuse it as a number.
            if isinstance(value, bool) or not isinstance(value, int | float):
                return f"argument '{name}' must be a number"
            if isinstance(value, float) and not math.isfinite(value):
                return f"argument '{name}' must be a finite number"
            if self.min is not None and value < self.min:
                return f"argument '{name}' is below the minimum {self.min}"
            if self.max is not None and value > self.max:
                return f"argument '{name}' is above the maximum {self.max}"
        if self.max_length is not None and len(str(value)) > self.max_length:
            return f"argument '{name}' is longer than {self.max_length} characters"
        return None


@dataclass(frozen=True)
class RateLimit:
    calls: int
    per_seconds: float


@dataclass(frozen=True)
class Snapshot:
    """A read tool the gate calls before and after a confirmed write."""

    tool: str
    args: dict[str, Any]  # values like "$customer_id" are filled from the write call


@dataclass(frozen=True)
class ToolRule:
    action: str = "deny"
    args: dict[str, ArgRule] | None = None  # None means "do not check arguments"
    allow_extra_args: bool = False
    rate_limit: RateLimit | None = None
    dry_run_arg: str | None = None
    snapshot: Snapshot | None = None
    description: str = ""


@dataclass(frozen=True)
class OutputPolicy:
    mark: str = "off"
    mask_secrets: bool = False


@dataclass(frozen=True)
class Policy:
    default: str = "deny"
    tools: dict[str, ToolRule] = field(default_factory=dict)
    output: OutputPolicy = field(default_factory=OutputPolicy)
    confirm_mode: str = "auto"
    confirm_ttl_seconds: int = 300
    # Work done before a person answers (a dry run, a dialog, a pending file) is bounded too.
    confirm_max_pending: int = 20
    confirm_prompt_rate: RateLimit = field(default_factory=lambda: RateLimit(10, 60.0))
    hide_denied: bool = True
    audit_path: str | None = None
    audit_otel: bool = False
    global_rate_limit: RateLimit | None = None

    def rule_for(self, tool: str) -> ToolRule:
        return self.tools.get(tool, ToolRule(action=self.default))


_TOP_KEYS = {"version", "default", "tools", "output", "confirm", "audit", "hide_denied", "rate_limit"}
_TOOL_KEYS = {"action", "args", "allow_extra_args", "rate_limit", "dry_run", "snapshot", "description"}
_ARG_KEYS = {"regex", "min", "max", "enum", "max_length", "required"}


def _unknown(where: str, got: set[str], allowed: set[str]) -> None:
    extra = got - allowed
    if extra:
        raise PolicyError(f"{where}: unknown key(s) {sorted(extra)}. Allowed: {sorted(allowed)}")


def _parse_rate(where: str, raw: Any) -> RateLimit:
    if not isinstance(raw, dict) or set(raw) != {"calls", "per_seconds"}:
        raise PolicyError(f"{where}: rate_limit needs exactly 'calls' and 'per_seconds'")
    calls, per = raw["calls"], raw["per_seconds"]
    if not isinstance(calls, int) or calls < 1 or not isinstance(per, int | float) or per <= 0:
        raise PolicyError(f"{where}: rate_limit values must be positive numbers")
    return RateLimit(calls=calls, per_seconds=float(per))


def _parse_arg(where: str, raw: Any) -> ArgRule:
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: argument rule must be a mapping")
    _unknown(where, set(raw), _ARG_KEYS)
    regex = None
    if "regex" in raw:
        try:
            regex = re.compile(str(raw["regex"]))
        except re.error as exc:
            raise PolicyError(f"{where}: bad regex: {exc}") from exc
    enum = tuple(raw["enum"]) if "enum" in raw else None
    return ArgRule(
        regex=regex,
        min=raw.get("min"),
        max=raw.get("max"),
        enum=enum,
        max_length=raw.get("max_length"),
        required=bool(raw.get("required", False)),
    )


def _parse_tool(name: str, raw: Any) -> ToolRule:
    where = f"tools.{name}"
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: must be a mapping")
    _unknown(where, set(raw), _TOOL_KEYS)
    action = raw.get("action")
    if action not in ACTIONS:
        raise PolicyError(f"{where}: action must be one of {ACTIONS}, got {action!r}")
    args = None
    if "args" in raw:
        if not isinstance(raw["args"], dict):
            raise PolicyError(f"{where}.args must be a mapping")
        args = {k: _parse_arg(f"{where}.args.{k}", v) for k, v in raw["args"].items()}
    rate = _parse_rate(where, raw["rate_limit"]) if "rate_limit" in raw else None
    dry = raw.get("dry_run")
    dry_arg = None
    if dry is not None:
        if not isinstance(dry, dict) or set(dry) != {"arg"}:
            raise PolicyError(f"{where}.dry_run must look like {{arg: <name>}}")
        dry_arg = str(dry["arg"])
    snap = None
    if "snapshot" in raw:
        s = raw["snapshot"]
        if not isinstance(s, dict) or "tool" not in s:
            raise PolicyError(f"{where}.snapshot needs a 'tool'")
        snap = Snapshot(tool=str(s["tool"]), args=dict(s.get("args", {})))
    return ToolRule(
        action=action,
        args=args,
        allow_extra_args=bool(raw.get("allow_extra_args", False)),
        rate_limit=rate,
        dry_run_arg=dry_arg,
        snapshot=snap,
        description=str(raw.get("description", "")),
    )


def parse_policy(data: Any) -> Policy:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise PolicyError("policy file must be a mapping at the top level")
    _unknown("policy", set(data), _TOP_KEYS)
    if data.get("version", 1) != 1:
        raise PolicyError("only policy version 1 is supported")
    default = data.get("default", "deny")
    if default not in ACTIONS:
        raise PolicyError(f"default must be one of {ACTIONS}")
    tools = {}
    for name, raw in (data.get("tools") or {}).items():
        tools[str(name)] = _parse_tool(str(name), raw)
    out = data.get("output") or {}
    _unknown("output", set(out), {"mark", "mask_secrets"})
    mark = out.get("mark", "off")
    if mark is False:  # YAML 1.1 reads a bare `off` as the boolean false
        mark = "off"
    if mark not in MARK_MODES:
        raise PolicyError(f"output.mark must be one of {MARK_MODES}")
    conf = data.get("confirm") or {}
    _unknown("confirm", set(conf), {"mode", "ttl_seconds", "max_pending", "prompt_rate_limit"})
    mode = conf.get("mode", "auto")
    if mode not in CONFIRM_MODES:
        raise PolicyError(f"confirm.mode must be one of {CONFIRM_MODES}")
    ttl = conf.get("ttl_seconds", 300)
    if not isinstance(ttl, int) or ttl < 1:
        raise PolicyError("confirm.ttl_seconds must be a positive integer")
    max_pending = conf.get("max_pending", 20)
    if not isinstance(max_pending, int) or isinstance(max_pending, bool) or max_pending < 1:
        raise PolicyError("confirm.max_pending must be a positive integer")
    prompt_rate = (
        _parse_rate("confirm.prompt_rate_limit", conf["prompt_rate_limit"])
        if "prompt_rate_limit" in conf
        else RateLimit(10, 60.0)
    )
    aud = data.get("audit") or {}
    _unknown("audit", set(aud), {"path", "otel"})
    grl = _parse_rate("rate_limit", data["rate_limit"]) if "rate_limit" in data else None
    return Policy(
        default=default,
        tools=tools,
        output=OutputPolicy(mark=mark, mask_secrets=bool(out.get("mask_secrets", False))),
        confirm_mode=mode,
        confirm_ttl_seconds=ttl,
        confirm_max_pending=max_pending,
        confirm_prompt_rate=prompt_rate,
        hide_denied=bool(data.get("hide_denied", True)),
        audit_path=aud.get("path"),
        audit_otel=bool(aud.get("otel", False)),
        global_rate_limit=grl,
    )


def load_policy(path: str | Path) -> Policy:
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"{path}: invalid YAML: {exc}") from exc
    return parse_policy(data)


def check_arguments(rule: ToolRule, arguments: dict[str, Any]) -> str | None:
    """Return a reason if the arguments break the rule, else None.

    When `args` is set, the rule is a whitelist. An argument that is not listed is
    refused unless allow_extra_args is true. This closes the hole where a model
    adds a harmless looking extra parameter.
    """
    # NaN and Infinity are not JSON, but the SDK parsers accept them. NaN compares false
    # with everything, so it would slip through any range check written as "not below min".
    for name, value in arguments.items():
        if _has_non_finite(value):
            return f"argument '{name}' contains NaN, Infinity or an integer out of range"
    if rule.args is None:
        return None
    for name, arg_rule in rule.args.items():
        if name not in arguments:
            if arg_rule.required:
                return f"missing required argument '{name}'"
            continue
        reason = arg_rule.check(name, arguments[name])
        if reason:
            return reason
    if not rule.allow_extra_args:
        extra = set(arguments) - set(rule.args)
        if rule.dry_run_arg:
            extra.discard(rule.dry_run_arg)
        if extra:
            return f"unexpected argument(s) {sorted(extra)}"
    return None
