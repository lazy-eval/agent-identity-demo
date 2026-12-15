# Policy tests. Run: opa test opa/ -v
# The key below is a throwaway test key, made for these tests only.
package trino_test

import rego.v1

import data.trino

fixture_jwks := {"keys": [{"alg":"RS256","e":"AQAB","kid":"test","kty":"RSA","n":"108Nuz-8SXU7wna5xllqEOJ0RDtaON67D3UcPcmyBR_iXXSI6Y1DofWCbUTaqj-eAdlRvG6WeBwU2hwXHwr1OM5VOyfY8rXBnLyeoft2PrRW1poPve1b5qqT26z6CHBJMfhKRkEjxrB5aKjDnxAILk5mN2d4-DypP96fuFvhEYOS7EzXV6tNlB4L0-I_q2FfcUvJRStDsrfQE1OufVZ3fGelxJDVf8QBO1IKamwq41m9rp_bArggWT-6BiKiwFDpqk43MsVpeffrX8ZGz0bZN_lfWpNAwwonCQBtOlOiaCZdLwwJ_3WjlGEH29ZnbAs-v6B6-chLAQnrEIZo6hxSeQ"}]}

fixture_key := {"d":"A3uem2NA-zDvlGWWaSsh-D-qrqvg1QitVbA_tyHfslb0IJu-sqmgMgZdGnjT84-mdfjo_JLqiH1vOqG3sggk6xQuz-rgYkJv2usT55BSgBDid0zPjc7TkVLzEaTKiqQeWv8B7ty3wCbqX9xTBceKwTGUVEn3ftkSE0BHGpTJ6EK8AnFwrTdea26dZtL-rhlMFTMN1R_xbhd_HDCBvl9Fi4M-vijgNAUnJaUM7sdkUEUQ7ee4ELgsKnTNOcXMUHO8-ExBhM0-sbRPm6Rykhy8XmOKN4gUFJrNv5wPCxFiKFKJl8_889QUPv3TZZ-9IZOwI2w6WfoNrowDP-8ttq2lPQ","dp":"xZJdUJXfeIwPE90-C0YH7JV9lgkte7wspVFeuDWVYlAqu8l8AptgKr9j2mpZ5Ghsbi3MwfrFzllfzfg7sF6ziSg7UR2zgSI8gvFqlALWDgOi7J7y9jJTIjIiovhqx7TJGAXrLy9NowogpFvpusaKRjRJS9dLydyl_FmmaIsD-yc","dq":"iXyyiSIjW9HaUZMooUC6CKkFwvYi6e33hZ5ZkdvHiMLBE8HK-yZ2mseGOd60Iiof1TNSHxLRhGOwaIfZV7ldxAtRd5m9Dn5OdStcw1xd6eGRKZaccYU129SrycqtS_A3vUtxfBpYnbkeRvAQW_Bt8IkSmclJWwmJ43PpKBJJ9F8","e":"AQAB","kid":"test","kty":"RSA","n":"108Nuz-8SXU7wna5xllqEOJ0RDtaON67D3UcPcmyBR_iXXSI6Y1DofWCbUTaqj-eAdlRvG6WeBwU2hwXHwr1OM5VOyfY8rXBnLyeoft2PrRW1poPve1b5qqT26z6CHBJMfhKRkEjxrB5aKjDnxAILk5mN2d4-DypP96fuFvhEYOS7EzXV6tNlB4L0-I_q2FfcUvJRStDsrfQE1OufVZ3fGelxJDVf8QBO1IKamwq41m9rp_bArggWT-6BiKiwFDpqk43MsVpeffrX8ZGz0bZN_lfWpNAwwonCQBtOlOiaCZdLwwJ_3WjlGEH29ZnbAs-v6B6-chLAQnrEIZo6hxSeQ","p":"4cev_AO7aN5DwK9-Q3xLKnQZCAr6ok5Fi5TnAThRtOpOQHyGIa6L2HKpjkdX5ufHNocLxTMPwhK7L6Sxpd3i8Hym5vUmqmB43qZgT3tFUtpee-Y7htZ14D_fho9X8ZtA4J5t1_O8pC5aB7B2crbj-Xnt2bGIL20nrNO52u3iJW8","q":"9CCSTmw_DDkANgcTfGuHy5XQJ8_SY7Qvmw2KU12uFwBvk1_vxr8gSB8GUIFiPYKR2-Krg_3BwERIhivcvAoNuqlfiRyhHEmVXNY5YSHgkV_ekA8GBz0fWdTelCfcltOPF8ADmoL4WZ_25n-vvKSsUvmlyGL04kWL6ZhsHi54opc","qi":"jUKQmLB7f1_dC42865Y95Fmv0Qj3FQEj-zVk3nYYEJiJXpgUk3EyPVaUW-eRFnOKSEDa3GePatyJUry1stL-a4l_UhJOqAQu1zpRUoO4k_W53DPtFSxfCVRMM9bTx54yGS52TCPIZce6v_RBCFxHQmIkjA1barmBjr2BgbFw-_Y"}

now := time.now_ns() / 1000000000

mint(claims) := io.jwt.encode_sign({"alg": "RS256", "kid": "test"}, claims, fixture_key)

good_claims := {
	"iss": "https://broker.demo.local", "aud": "trino", "sub": "maya",
	"act": {"sub": "report-agent"}, "use_case": "segment-report", "country": "FRANCE",
	"iat": now, "exp": now + 300, "jti": "t1",
}

req(tok, user, action) := {
	"context": {"identity": {"user": user, "groups": [], "extraCredentials": {"agent_token": tok}}},
	"action": action,
}

select(table) := {"operation": "SelectFromColumns", "resource": {"table": {
	"catalogName": "tpch", "schemaName": "tiny", "tableName": table, "columns": ["name"],
}}}

test_select_in_use_case_allowed if {
	trino.allow with input as req(mint(good_claims), "maya", select("customer")) with data.broker.jwks as fixture_jwks
}

test_select_outside_use_case_denied if {
	not trino.allow with input as req(mint(good_claims), "maya", select("supplier")) with data.broker.jwks as fixture_jwks
}

test_other_use_case_tables_denied if {
	not trino.allow with input as req(mint(good_claims), "maya", select("orders")) with data.broker.jwks as fixture_jwks
}

test_no_token_denied if {
	not trino.allow with input as {"context": {"identity": {"user": "maya", "groups": []}}, "action": select("customer")}
		with data.broker.jwks as fixture_jwks
}

test_expired_token_denied if {
	old := object.union(good_claims, {"iat": now - 600, "exp": now - 300})
	not trino.allow with input as req(mint(old), "maya", select("customer")) with data.broker.jwks as fixture_jwks
}

test_token_for_someone_else_denied if {
	not trino.allow with input as req(mint(good_claims), "sam", select("customer")) with data.broker.jwks as fixture_jwks
}

test_wrong_audience_denied if {
	t := object.union(good_claims, {"aud": "warehouse"})
	not trino.allow with input as req(mint(t), "maya", select("customer")) with data.broker.jwks as fixture_jwks
}

test_revoked_person_denied if {
	not trino.allow with input as req(mint(good_claims), "maya", select("customer"))
		with data.broker.jwks as fixture_jwks
		with data.revoked.subjects as {"maya": true}
}

test_row_filter_to_own_country if {
	f := trino.rowFilters with input as req(mint(good_claims), "maya", {"operation": "GetRowFilters", "resource": {"table": {
		"catalogName": "tpch", "schemaName": "tiny", "tableName": "customer",
	}}})
		with data.broker.jwks as fixture_jwks
	f == {{"expression": "nationkey = 6"}}
}

test_phone_masked if {
	m := trino.columnMask with input as req(mint(good_claims), "maya", {"operation": "GetColumnMask", "resource": {"column": {
		"catalogName": "tpch", "schemaName": "tiny", "tableName": "customer", "columnName": "phone", "columnType": "varchar(15)",
	}}})
		with data.broker.jwks as fixture_jwks
	contains(m.expression, "substr(phone")
}

test_name_not_masked if {
	not trino.columnMask with input as req(mint(good_claims), "maya", {"operation": "GetColumnMask", "resource": {"column": {
		"catalogName": "tpch", "schemaName": "tiny", "tableName": "customer", "columnName": "name", "columnType": "varchar(25)",
	}}})
		with data.broker.jwks as fixture_jwks
}
