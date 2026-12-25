# METADATA
# title: "Test - CIS Docker: daemon lists, container options and mounts that cannot be read are findings"
# custom:
#   class: test
package cis_docker.unreadable_rows_test

import rego.v1

import data.cis_docker as b
import data.cis_docker_test.green

_container := green.docker.containers[0]

_with(patch) := json.patch(_container, [object.union({"path": p}, {"op": "add", "value": v}) | some p, v in patch])

_without(path) := json.patch(_container, [{"op": "remove", "path": path}])

test_daemon_hosts_that_cannot_be_read_may_hold_a_tcp_listener if {
	every hosts in ["tcp://0.0.0.0:2375", {"a": "tcp://0.0.0.0:2375"}, [null], [""], [{}], ["tcp://0.0.0.0:2375"]] {
		b._daemon_tcp with input as {"docker": {"daemon": {"hosts": hosts}}}
	}
	every daemon in [{}, {"hosts": null}, {"hosts": []}, {"hosts": ["unix:///var/run/docker.sock"]}] {
		not b._daemon_tcp with input as {"docker": {"daemon": daemon}}
	}
}

test_registry_config_must_be_collected if {
	every field in ["InsecureRegistryCIDRs", "IndexConfigs"] {
		vs := b.violations with input as json.patch(green, [{"op": "remove", "path": sprintf("/docker/info/RegistryConfig/%s", [field])}])
		"2.5: evidence missing — docker.daemon / docker.info.RegistryConfig not collected" in vs
	}
}

test_container_options_must_be_collected if {
	not b._ok_5_18(_without("/HostConfig/Devices"))
	not b._ok_5_22(_without("/HostConfig/SecurityOpt"))
	not b._ok_5_3(_without("/HostConfig/SecurityOpt"))
	every options in ["seccomp=unconfined", {"a": "seccomp=unconfined"}, [null], [""]] {
		not b._ok_5_22(_with({"/HostConfig/SecurityOpt": options}))
	}
	every options in [null, []] {
		b._ok_5_22(_with({"/HostConfig/SecurityOpt": options}))
	}
	every devices in [null, []] {
		b._ok_5_18(_with({"/HostConfig/Devices": devices}))
	}
}

test_mounts_must_say_what_they_mount if {
	every mount in [null, {}, {"Type": "bind", "RW": false}, {"Type": "bind", "Source": null}, {"Type": "bind", "Source": ""}, {"Source": ""}] {
		not b._ok_5_6(_with({"/Mounts": [mount]}))
		not b._ok_5_20(_with({"/Mounts": [mount]}))
		not b._ok_5_32(_with({"/Mounts": [mount]}))
	}
	tmpfs := {"Type": "tmpfs", "Source": "", "Destination": "/run", "Mode": "", "RW": true, "Propagation": ""}
	b._ok_5_6(_with({"/Mounts": [tmpfs]}))
	b._ok_5_20(_with({"/Mounts": [tmpfs]}))
	b._ok_5_32(_with({"/Mounts": [tmpfs]}))
}

test_blank_process_and_unreadable_port_bindings if {
	not b._ok_5_7(_with({"/runtime/processes": [""]}))
	not b._bindings(_with({"/NetworkSettings/Ports": {"80/tcp": "0.0.0.0:80"}}))
	b._bindings(_with({"/NetworkSettings/Ports": {"80/tcp": null}})) == []
}

test_audit_path_of_another_type_names_nothing if {
	every path in ["", 5, ["/etc/docker"]] {
		not b._fpath("etc_docker", "/etc/docker") with input as {"docker": {"files": {"etc_docker": {"path": path}}}}
	}
	b._fpath("etc_docker", "/etc/docker") == "/etc/docker" with input as {"docker": {"files": {"etc_docker": {"exists": true}}}}
}

_nnp_daemon := {"docker": {"daemon": {"no-new-privileges": true}}}

# dockerd reads the value with strconv.ParseBool: an explicit false in any spelling, a value it does not know and
# entries that contradict each other do not inherit the daemon's true
test_no_new_privileges_spellings if {
	every options in [
		["no-new-privileges=0"], ["no-new-privileges=f"], ["no-new-privileges=F"], ["no-new-privileges:0"], ["no-new-privileges:false"],
		["no-new-privileges=False"], ["no-new-privileges=FALSE"], ["no-new-privileges=junk"], ["no-new-privileges="], ["no-new-privileges=tRUE"],
		["no-new-privileges=true", "no-new-privileges=0"], ["no-new-privileges=0", "no-new-privileges=true"],
		["no-new-privileges", "no-new-privileges=f"], ["no-new-privileges=junk", "no-new-privileges"],
	] {
		not b._ok_5_26(_with({"/HostConfig/SecurityOpt": options})) with input as _nnp_daemon
	}
	every options in [
		["no-new-privileges"], ["no-new-privileges=true"], ["no-new-privileges=1"], ["no-new-privileges=T"], ["no-new-privileges:True"],
		["no-new-privileges:1", "label=type:container_t"], ["no-new-privileges", "no-new-privileges=TRUE"],
	] {
		b._ok_5_26(_with({"/HostConfig/SecurityOpt": options})) with input as {"docker": {"daemon": {}}}
	}
	every options in [null, [], ["label=type:container_t"]] {
		b._ok_5_26(_with({"/HostConfig/SecurityOpt": options})) with input as _nnp_daemon
		not b._ok_5_26(_with({"/HostConfig/SecurityOpt": options})) with input as {"docker": {"daemon": {}}}
	}
}

test_bare_disable_turns_labels_off if {
	every option in ["disable", "label=disable", "label:disable"] {
		not b._ok_5_3(_with({"/HostConfig/SecurityOpt": [option]}))
	}
}

# dockerd takes a host without a scheme as TCP; one such host is found among the local ones
test_host_without_a_scheme_is_tcp if {
	every host in ["0.0.0.0:2375", ":2375", "TCP://0.0.0.0:2375", "localhost:2375"] {
		b._daemon_tcp with input as {"docker": {"daemon": {"hosts": ["unix:///var/run/docker.sock", host, "fd://"]}}}
	}
	not b._daemon_tcp with input as {"docker": {"daemon": {"hosts": ["unix:///var/run/docker.sock", "fd://", "npipe:////./pipe/docker_engine"]}}}
}

test_values_that_name_nothing if {
	every plugins in [[""], [null], [{}], [], null] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/docker/daemon/authorization-plugins", "value": plugins}])
		some v in vs
		startswith(v, "2.13: ")
	}
	every ip in ["any", "", "::", "0.0.0.0", "0:0:0:0:0:0:0:0"] {
		not b._host_ip_specific({"HostIp": ip})
	}
	b._host_ip_specific({"HostIp": "fd00::5"})
	every propagation in ["Shared", "unreadable", "rshared"] {
		not b._ok_5_20(_with({"/Mounts": [{"Type": "volume", "Source": "/v", "Propagation": ""}, {"Type": "bind", "Source": "/a", "Propagation": propagation}]}))
	}
}

# docker info always lists docker.io under IndexConfigs: an empty map is not the daemon's report
test_empty_index_configs_are_not_collected if {
	vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/docker/info/RegistryConfig/IndexConfigs", "value": {}}])
	"2.5: evidence missing — docker.daemon / docker.info.RegistryConfig not collected" in vs
}

# docker inspect lists every network a container is on (none and host included): an empty map names none
test_container_with_no_network_entry_fails_5_30 if {
	vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/docker/containers/0/NetworkSettings/Networks", "value": {}}])
	some v in vs
	startswith(v, "5.30:")
	ok := b.violations with input as json.patch(green, [{"op": "replace", "path": "/docker/containers/0/NetworkSettings/Networks", "value": {"none": {"IPAddress": ""}}}])
	not _cites(ok, "5.30")
}

_cites(vs, id) if {
	some v in vs
	startswith(v, concat("", [id, ":"]))
}
