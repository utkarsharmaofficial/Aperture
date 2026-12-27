package aperture.authz_test

import data.aperture.authz

ask(roles, resource, extra) := object.union(
	{"subject": {"id": "u", "roles": roles}, "phase": "call", "resource": resource, "annotations": {}, "arguments": {}},
	extra,
)

test_no_role_is_denied if {
	not authz.decision.allow with input as ask([], "docs/fetch", {})
}

test_unknown_role_is_denied if {
	not authz.decision.allow with input as ask(["guest"], "docs/fetch", {})
}

test_grant_by_pattern if {
	authz.decision.allow with input as ask(["support"], "crm/lookup_customer", {})
	not authz.decision.allow with input as ask(["support"], "crm/delete_customer", {})
}

test_pattern_does_not_cross_servers if {
	not authz.decision.allow with input as ask(["support"], "docs/crm/lookup_x", {})
}

test_deny_beats_grant if {
	not authz.decision.allow with input as ask(["contractor", "finance"], "crm/lookup_customer", {})
}

test_destructive_needs_role if {
	hint := {"annotations": {"destructiveHint": true}}
	not authz.decision.allow with input as ask(["support"], "crm/lookup_customer", hint)
	authz.decision.allow with input as ask(["finance"], "crm/delete_customer", hint)
}

test_argument_limit if {
	authz.decision.allow with input as ask(["support"], "crm/refund", {"arguments": {"amount": 100}})
	not authz.decision.allow with input as ask(["support"], "crm/refund", {"arguments": {"amount": 101}})
	authz.decision.allow with input as ask(["finance"], "crm/refund", {"arguments": {"amount": 5000}})
}

test_argument_limit_cannot_be_dodged if {
	not authz.decision.allow with input as ask(["support"], "crm/refund", {"arguments": {"amount": "5000"}})
	# Rego orders booleans and null below every number.
	not authz.decision.allow with input as ask(["support"], "crm/refund", {"arguments": {"amount": true}})
	not authz.decision.allow with input as ask(["support"], "crm/refund", {"arguments": {"amount": null}})
	not authz.decision.allow with input as ask(["support"], "crm/refund", {})
}

test_limited_tool_is_still_listed if {
	authz.decision.allow with input as ask(["support"], "crm/refund", {"phase": "list"})
}
