import json

import pytest

from src.auditor import audit_config, is_stripe_server

FAKE_BODY = "Z9y8X7w6V5u4T3s2R1q0P9o8"  # synthetic fixture, not a real credential


def rules(result):
    return {f["rule"] for f in result["findings"]}


def stripe_rules(result):
    return {r for r in rules(result) if r.startswith("STRIPE-")}


def cfg(servers):
    return audit_config({"mcpServers": servers})


def local(args, env=None, name="stripe"):
    server = {"command": "npx", "args": args}
    if env is not None:
        server["env"] = env
    return cfg({name: server})


# ---------- full-access secret keys ----------
@pytest.mark.parametrize("prefix", ["sk_live_", "sk_test_"])
def test_full_access_key_in_api_key_arg_is_non_compliant(prefix):
    secret = prefix + FAKE_BODY
    r = local(["-y", "@stripe/mcp@0.3.3", "--api-key=" + secret, "--tools=customers.read"])
    hits = [f for f in r["findings"] if f["rule"] == "STRIPE-JAN11-FULL-KEY"]
    assert hits and hits[0]["severity"] == "CRITICAL"
    assert hits[0]["evidence"].startswith(prefix + "***")
    assert secret not in json.dumps(r) and FAKE_BODY not in json.dumps(r)
    assert "agent API key" in hits[0]["remediation"] and "OAuth" in hits[0]["remediation"]
    assert "rk_live_" in hits[0]["remediation"] or "agent" in hits[0]["remediation"]
    assert "--tools=customers.read,invoices.read" in hits[0]["remediation"]
    assert r["pass_ci"] is False


@pytest.mark.parametrize("prefix", ["sk_live_", "sk_test_"])
def test_full_access_key_in_env_is_non_compliant(prefix):
    secret = prefix + FAKE_BODY
    r = local(["-y", "@stripe/mcp@0.3.3", "--tools=customers.read"], {"STRIPE_SECRET_KEY": secret})
    assert "STRIPE-JAN11-FULL-KEY" in stripe_rules(r)
    assert secret not in json.dumps(r) and FAKE_BODY not in json.dumps(r)


def test_full_access_key_as_separate_api_key_argument():
    secret = "sk_live_" + FAKE_BODY
    r = local(["-y", "@stripe/mcp@0.3.3", "--api-key", secret, "--tools=invoices.read"])
    assert "STRIPE-JAN11-FULL-KEY" in stripe_rules(r)
    assert FAKE_BODY not in json.dumps(r)


def test_hosted_stripe_mcp_bearer_full_key_is_non_compliant():
    secret = "sk_live_" + FAKE_BODY
    r = cfg({"stripe": {"url": "https://mcp.stripe.com", "headers": {"Authorization": "Bearer " + secret}}})
    assert "STRIPE-JAN11-FULL-KEY" in stripe_rules(r)
    assert FAKE_BODY not in json.dumps(r)


def test_secret_key_in_args_never_leaks_through_other_rules():
    secret = "sk_live_" + FAKE_BODY
    r = local(["-y", "@stripe/mcp", "--api-key=" + secret])  # unpinned -> UNPINNED_PACKAGE copies args
    assert "UNPINNED_PACKAGE" in rules(r)
    assert FAKE_BODY not in json.dumps(r)


# ---------- compliant restricted / agent key + scoped tools ----------
def test_restricted_key_with_scoped_tools_passes_cleanly():
    r = local(["-y", "@stripe/mcp@0.3.3", "--api-key=rk_live_<AGENT_API_KEY>",
               "--tools=customers.read,invoices.read"])
    assert not ({ "STRIPE-JAN11-FULL-KEY", "STRIPE-JAN11-UNSCOPED-TOOLS", "STRIPE-JAN11-SECRET-KEY-REF"}
                & stripe_rules(r))
    assert r["severityCounts"]["CRITICAL"] == 0 and r["severityCounts"]["HIGH"] == 0


def test_restricted_literal_key_with_scoped_tools_has_no_jan11_violation():
    r = local(["-y", "@stripe/mcp@0.3.3", "--api-key=rk_test_<AGENT_API_KEY>", "--tools", "customers.read"])
    assert not ({ "STRIPE-JAN11-FULL-KEY", "STRIPE-JAN11-UNSCOPED-TOOLS", "STRIPE-JAN11-SECRET-KEY-REF"}
                & stripe_rules(r))


def test_hosted_oauth_config_is_clean():
    r = cfg({"stripe": {"url": "https://mcp.stripe.com"}})
    assert not ({ "STRIPE-JAN11-FULL-KEY", "STRIPE-JAN11-UNSCOPED-TOOLS", "STRIPE-JAN11-SECRET-KEY-REF"}
                & stripe_rules(r))


def test_hosted_agent_key_header_placeholder_is_clean():
    r = cfg({"stripe": {"url": "https://mcp.stripe.com",
                        "headers": {"Authorization": "Bearer ${STRIPE_AGENT_API_KEY}"}}})
    assert stripe_rules(r) == set()
    assert r["risk_score"] == 0


# ---------- unscoped tools ----------
@pytest.mark.parametrize("tools_args", [["--tools=all"], ["--tools", "all"], ["--tools=*"], ["--tools=customers.read,*"]])
def test_tools_all_is_flagged(tools_args):
    r = local(["-y", "@stripe/mcp@0.3.3", "--api-key=rk_live_<AGENT_API_KEY>"] + tools_args)
    hits = [f for f in r["findings"] if f["rule"] == "STRIPE-JAN11-UNSCOPED-TOOLS"]
    assert hits and hits[0]["severity"] == "HIGH"


def test_missing_tools_on_local_stripe_mcp_is_flagged():
    r = local(["-y", "@stripe/mcp@0.3.3", "--api-key=rk_live_<AGENT_API_KEY>"])
    assert "STRIPE-JAN11-UNSCOPED-TOOLS" in stripe_rules(r)


def test_agent_toolkit_detected_by_package_even_with_other_name():
    r = local(["-y", "@stripe/agent-toolkit@0.7.0"], name="payments")
    assert "STRIPE-JAN11-UNSCOPED-TOOLS" in stripe_rules(r)


# ---------- STRIPE_SECRET_KEY reference ----------
def test_stripe_secret_key_reference_without_guidance_is_flagged():
    r = local(["-y", "@stripe/mcp@0.3.3"], {"STRIPE_SECRET_KEY": "${STRIPE_SECRET_KEY}"})
    assert "STRIPE-JAN11-SECRET-KEY-REF" in stripe_rules(r)


def test_stripe_secret_key_placeholder_in_args_is_flagged():
    r = local(["-y", "@stripe/mcp@0.3.3", "--api-key=YOUR_STRIPE_SECRET_KEY"])
    assert "STRIPE-JAN11-SECRET-KEY-REF" in stripe_rules(r)


def test_stripe_secret_key_reference_with_scoped_tools_not_flagged_as_ref():
    r = local(["-y", "@stripe/mcp@0.3.3", "--tools=customers.read,invoices.read"],
              {"STRIPE_SECRET_KEY": "${STRIPE_SECRET_KEY}"})
    assert "STRIPE-JAN11-SECRET-KEY-REF" not in stripe_rules(r)


# ---------- scope of detection ----------
def test_non_stripe_servers_are_not_touched():
    r = cfg({"github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.0.0"],
                        "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}})
    assert stripe_rules(r) == set()
    assert is_stripe_server("github", {"command": "npx", "args": ["server-github"]}) is False


def test_stripe_detection_sources():
    assert is_stripe_server("billing", {"url": "https://mcp.stripe.com"})
    assert is_stripe_server("billing", {"command": "npx", "args": ["@stripe/mcp"]})
    assert is_stripe_server("stripe", {"command": "node", "args": ["x.js"]})
    assert is_stripe_server("billing", {"command": "docker", "args": ["run", "mcp/stripe"]})


def test_deprecated_local_proxy_is_noted_low():
    r = local(["-y", "@stripe/mcp@0.3.3", "--api-key=rk_live_<AGENT_API_KEY>", "--tools=customers.read"])
    hits = [f for f in r["findings"] if f["rule"] == "STRIPE-LOCAL-MCP-DEPRECATED"]
    assert hits and hits[0]["severity"] == "LOW"


def test_stripe_rules_are_deterministic():
    c = {"mcpServers": {"stripe": {"command": "npx", "args": ["-y", "@stripe/mcp", "--tools=all"],
                                  "env": {"STRIPE_SECRET_KEY": "sk_test_" + FAKE_BODY}}}}
    assert audit_config(c) == audit_config(json.loads(json.dumps(c)))
