# Keep tokens out of OPA's decision logs. Even a 5-minute token should not sit in a log file.
package system.log

import rego.v1

mask contains "/input/context/identity/extraCredentials/agent_token"
