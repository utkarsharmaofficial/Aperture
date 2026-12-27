# Decides who may see and call which tool. The grants live in data.json.
package aperture.authz

# Deny rules win over grants. Without a grant nothing is allowed.
decision := {"allow": false, "reason": concat("; ", sort(deny))} if {
	count(deny) > 0
} else := {"allow": true, "reason": concat("", ["granted to ", concat(", ", sort(grants))])} if {
	count(grants) > 0
} else := {"allow": false, "reason": "no role grants this tool"}

grants contains role if {
	some role in input.subject.roles
	some pattern in data.aperture.roles[role].allow
	glob.match(pattern, ["/"], input.resource)
}

deny contains reason if {
	some role in input.subject.roles
	some pattern in data.aperture.roles[role].deny
	glob.match(pattern, ["/"], input.resource)
	reason := sprintf("denied to %s", [role])
}

deny contains "destructive tools need a role with destructive access" if {
	input.annotations.destructiveHint == true
	not destructive_role
}

destructive_role if {
	some role in input.subject.roles
	data.aperture.roles[role].destructive == true
}

# Limits on numeric arguments. A missing or non-numeric value is denied too:
# Rego sorts true and null below every number, so "<=" alone would let them pass.
deny contains reason if {
	input.phase == "call"
	some limit in data.aperture.limits
	limit.resource == input.resource
	not exempt(limit)
	not within(limit)
	reason := sprintf("%s must be a number up to %v", [limit.argument, limit.max])
}

exempt(limit) if {
	some role in input.subject.roles
	role in limit.exempt_roles
}

within(limit) if {
	value := input.arguments[limit.argument]
	is_number(value)
	value <= limit.max
}
