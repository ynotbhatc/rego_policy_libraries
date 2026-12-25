package security.crypto_miner_detection_cmdline_test

import rego.v1

_host := data.security.crypto_miner_detection_bad_evidence_test.clean_host

test_command_line_is_collected if {
	data.security.crypto_miner_detection.compliant with input as _host
	data.security.crypto_miner_detection.compliant with input as json.patch(_host, [{"op": "replace", "path": "running_processes/0/cmdline", "value": ""}])
	not data.security.crypto_miner_detection.compliant with input as json.patch(_host, [{"op": "remove", "path": "running_processes/0/cmdline"}])
}

test_connection_state_in_any_spelling if {
	conn := {"remote_host": "203.0.113.9", "remote_port": data.security.crypto_miner_detection.suspicious_ports[0]}
	every state in [{"state": "ESTABLISHED"}, {"state": "established"}, {"state": "ESTAB"}, {}] {
		not data.security.crypto_miner_detection.compliant with input as object.union(_host, {"network_connections": [object.union(conn, state)]})
	}
	data.security.crypto_miner_detection.compliant with input as object.union(_host, {"network_connections": [object.union(conn, {"state": "time_wait"})]})
}
