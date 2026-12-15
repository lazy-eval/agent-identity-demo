# Trino asks this policy about every query, table and column.
#
# The rule: no agent token, no data. A token must be signed by the broker, be
# addressed to Trino, be unexpired, name the same person Trino sees, not be revoked,
# and only reach the tables of the one use case it was minted for.
package trino

import rego.v1

default allow := false

token := input.context.identity.extraCredentials.agent_token

# The broker publishes its public key into data.broker.jwks at start-up.
claims := payload if {
	[valid, _, payload] := io.jwt.decode_verify(token, {
		"cert": json.marshal(data.broker.jwks),
		"iss": data.config.issuer,
		"aud": data.config.audience,
	})
	valid
}

# The token must belong to the person Trino thinks is asking, and still be wanted.
trusted if {
	claims.sub == input.context.identity.user
	not data.revoked.subjects[claims.sub]
}

tables := data.use_cases[claims.use_case].tables

table_name(r) := concat(".", [r.catalogName, r.schemaName, r.tableName])

table_in_scope(r) if table_name(r) in tables

catalog_in_scope(name) if {
	some t in tables
	startswith(t, concat("", [name, "."]))
}

schema_in_scope(cat, schema) if {
	some t in tables
	startswith(t, concat("", [cat, ".", schema, "."]))
}

allow if {
	trusted
	input.action.operation == "ExecuteQuery"
}

allow if {
	trusted
	input.action.operation in {"AccessCatalog", "FilterCatalogs"}
	catalog_in_scope(input.action.resource.catalog.name)
}

allow if {
	trusted
	input.action.operation in {"FilterSchemas", "ShowTables"}
	schema_in_scope(input.action.resource.schema.catalogName, input.action.resource.schema.schemaName)
}

allow if {
	trusted
	input.action.operation in {"SelectFromColumns", "FilterTables", "FilterColumns", "ShowColumns"}
	table_in_scope(input.action.resource.table)
}

# Row filter: the person only sees customers in their own country.
rowFilters contains {"expression": sprintf("nationkey = %d", [data.countries[claims.country]])} if {
	trusted
	table_name(input.action.resource.table) == "tpch.tiny.customer"
}

# Column masks: phone numbers and addresses never reach the agent in full.
columnMask := {"expression": expr} if {
	trusted
	c := input.action.resource.column
	mask := data.masks[concat(".", [c.catalogName, c.schemaName, c.tableName, c.columnName])]
	expr := sprintf("CAST(%s AS %s)", [mask, c.columnType])
}

# Why a request was refused, for the demo's logs. Trino never sees this.
reason := "no agent token" if not token
else := "token invalid or expired" if not claims
else := "token is for a different person" if claims.sub != input.context.identity.user
else := "person revoked" if data.revoked.subjects[claims.sub]
else := "outside the token's use case" if not allow
else := "allowed"
