import pytest

from mcp_gate.policy import PolicyError, check_arguments, parse_policy
from mcp_gate.ratelimit import RateLimiter


def rule(**kw):
    return parse_policy({"tools": {"t": {"action": "allow", **kw}}}).tools["t"]


def test_unlisted_tool_uses_default():
    assert parse_policy({}).rule_for("anything").action == "deny"
    assert parse_policy({"default": "confirm"}).rule_for("x").action == "confirm"


def test_typo_in_key_is_an_error():
    with pytest.raises(PolicyError):
        parse_policy({"tools": {"t": {"acton": "allow"}}})
    with pytest.raises(PolicyError):
        parse_policy({"tools": {"t": {"action": "maybe"}}})
    with pytest.raises(PolicyError):
        parse_policy({"output": {"mark": "sparkles"}})


def test_bad_regex_is_an_error():
    with pytest.raises(PolicyError):
        parse_policy({"tools": {"t": {"action": "allow", "args": {"a": {"regex": "("}}}}})


def test_regex_must_match_the_whole_value():
    r = rule(args={"email": {"regex": r"[^@\s]+@corp\.example"}})
    assert check_arguments(r, {"email": "a@corp.example"}) is None
    assert check_arguments(r, {"email": "a@corp.example.evil.test"}) is not None
    assert check_arguments(r, {"email": "x a@corp.example"}) is not None


def test_range_and_bool_is_not_a_number():
    r = rule(args={"amount": {"min": 1, "max": 100}})
    assert check_arguments(r, {"amount": 50}) is None
    assert check_arguments(r, {"amount": 100.5}) is not None
    assert check_arguments(r, {"amount": 0}) is not None
    assert check_arguments(r, {"amount": True}) is not None
    assert check_arguments(r, {"amount": "50"}) is not None


def test_enum_and_required():
    r = rule(args={"kind": {"enum": ["a", "b"], "required": True}})
    assert check_arguments(r, {"kind": "a"}) is None
    assert check_arguments(r, {"kind": "c"}) is not None
    assert "missing" in check_arguments(r, {})


def test_extra_arguments_refused_when_args_listed():
    r = rule(args={"a": {}})
    assert check_arguments(r, {"a": 1, "sneaky": 2}) is not None
    r2 = rule(args={"a": {}}, allow_extra_args=True)
    assert check_arguments(r2, {"a": 1, "sneaky": 2}) is None


def test_no_args_block_means_no_check():
    assert check_arguments(rule(), {"anything": 1}) is None


def test_rate_limiter_window():
    now = [0.0]
    rl = RateLimiter(clock=lambda: now[0])
    limit = parse_policy({"rate_limit": {"calls": 2, "per_seconds": 10}}).global_rate_limit
    assert rl.allow("k", limit) and rl.allow("k", limit)
    assert not rl.allow("k", limit)
    now[0] = 10.0
    assert rl.allow("k", limit)


def test_bare_off_in_yaml_means_marking_off():
    import yaml

    data = yaml.safe_load("output:\n  mark: off\n")  # PyYAML turns `off` into False
    assert parse_policy(data).output.mark == "off"
