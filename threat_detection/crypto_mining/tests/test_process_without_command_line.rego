package security.crypto_miner_detection_cmdline_test

import rego.v1

_host := data.security.crypto_miner_detection_bad_evidence_test.clean_host

test_command_line_is_collected if {
	data.security.crypto_miner_detection.compliant with input as _host
	data.security.crypto_miner_detection.compliant with input as json.patch(_host, [{"op": "replace", "path": "running_processes/0/cmdline", "value": ""}])
	not data.security.crypto_miner_detection.compliant with input as json.patch(_host, [{"op": "remove", "path": "running_processes/0/cmdline"}])
}
