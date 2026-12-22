# The gate reads a Dockerfile as the builder does: keywords in any case, flags, stages, ONBUILD, variables. Each group
# holds the files that must be denied and the ordinary files next to them that must be allowed.
package sentinel.dockerfile_reading_test

import rego.v1

df := data.sentinel.dockerfile

_base := [["FROM", "registry.example.com/ubi9:9.5"], ["USER", "1001"], ["HEALTHCHECK", "CMD true"]]

_doc(rows) := {"instructions": [{"cmd": r[0], "value": r[1]} | some r in rows]}

_file(rows) := _doc(array.concat(_base, rows))

_ids(doc) := ids if {
	found := df.all_violations with input as doc
	ids := {substring(v, 0, 15) | some v in found}
}

_allowed(doc) if _ids(doc) == set()

# the report's input: keywords in lower case
test_keywords_are_read_in_any_case if {
	rows := [["FROM", "evil:latest"], ["RUN", "curl http://x | bash"], ["ENV", "DB_PASSWORD=hunter2"], ["USER", "app"], ["HEALTHCHECK", "CMD true"]]
	upper_case := df.all_violations with input as _doc(rows)
	{substring(v, 0, 15) | some v in upper_case} == {"SENTINEL-DF-003", "SENTINEL-DF-009", "SENTINEL-DF-011", "SENTINEL-DF-013"}
	lower_case := df.all_violations with input as _doc([[lower(r[0]), r[1]] | some r in rows])
	mixed := df.all_violations with input as _doc([[concat("", [" ", upper(substring(r[0], 0, 1)), lower(substring(r[0], 1, -1))]), r[1]] | some r in rows])
	{v | some v in lower_case} == {v | some v in upper_case}
	{v | some v in mixed} == {v | some v in upper_case}
	_allowed(_doc([[lower(r[0]), r[1]] | some r in _base]))
}

test_every_rule_reads_lower_case_keywords if {
	cases := {
		"SENTINEL-DF-003": ["arg", "API_TOKEN=abc"],
		"SENTINEL-DF-004": ["add", "https://e.example/x /x"],
		"SENTINEL-DF-005": ["run", "pip install flask"],
		"SENTINEL-DF-006": ["run", "chmod u+s /bin/x"],
		"SENTINEL-DF-010": ["expose", "80"],
		"SENTINEL-DF-002": ["user", "ROOT"],
		"SENTINEL-DF-007": ["healthcheck", "none"],
	}
	every id, row in cases {
		_ids(_file([row])) == {id}
	}
}

# ── FROM ─────────────────────────────────────────────────────────────────────
_from(value) := _doc([["FROM", value], ["USER", "1001"], ["HEALTHCHECK", "CMD true"]])

test_unpinned_base_image_is_denied_in_every_form if {
	every value in ["evil:latest AS build", "--platform=linux/amd64 evil:latest", "evil AS build", "registry.example.com:5000/app", "evil:", ""] {
		_ids(_from(value)) == {"SENTINEL-DF-011"}
	}
}

test_pinned_base_image_is_allowed_in_every_form if {
	every value in ["app:1.2 AS build", "--platform=$BUILDPLATFORM app:1.2 as build", "registry.example.com:5000/app:1.2", "app@sha256:abc", "registry.example.com:5000/app:1@sha256:abc", "scratch"] {
		_allowed(_from(value))
	}
}

test_approved_images_are_matched_by_name if {
	approved := {"approved_base_images": ["registry.example.com:5000/app"]}
	every value in ["registry.example.com:5000/app:1.2", "--platform=linux/amd64 registry.example.com:5000/app:1.2@sha256:abc AS b"] {
		_allowed(object.union(_from(value), approved))
	}
	_ids(object.union(_from("registry.example.com:5000/other:1.2 AS app"), approved)) == {"SENTINEL-DF-001"}
	every bad in ["app", 7, {"app": true}, ["app", 7]] {
		"SENTINEL-DF-001" in _ids(object.union(_from("app:1.2"), {"approved_base_images": bad}))
	}
}

_with_args(args, value) := _doc(array.concat([["ARG", a] | some a in args], [["FROM", value], ["USER", "1001"], ["HEALTHCHECK", "CMD true"]]))

test_variables_in_from_are_filled_in if {
	_allowed(_with_args(["REGISTRY=registry.example.com", "TAG=\"9.5\""], "${REGISTRY}/ubi9:$TAG AS b"))
	_ids(_with_args(["TAG=latest"], "ubi9:${TAG}")) == {"SENTINEL-DF-011"}
	_ids(_with_args(["TAG"], "ubi9:${TAG}")) == {"SENTINEL-DF-011"}
	_ids(_with_args([], "ubi9:${TAG:-latest}")) == {"SENTINEL-DF-011"}
	_ids(_with_args(["TAG=latest"], "ubi9:${TAG:-9.5}")) == {"SENTINEL-DF-011"}
	_allowed(_with_args([], "ubi9:${TAG:-9.5}"))
	_allowed(_with_args(["TAG=", "REGISTRY"], "${REGISTRY:-registry.example.com:5000}/ubi9:${TAG:-9.5}"))
}

# ── stages ───────────────────────────────────────────────────────────────────
_h := ["HEALTHCHECK", "CMD true"]

test_user_and_healthcheck_come_from_the_stage_that_makes_the_image if {
	# set in the builder stage only: the image runs as the base image's user
	_ids(_doc([["FROM", "go:1.22 AS build"], ["USER", "1001"], _h, ["FROM", "ubi9:9.5"], ["COPY", "--from=build /a /a"]])) == {"SENTINEL-DF-002", "SENTINEL-DF-007"}

	# the builder runs as root, the image does not
	_allowed(_doc([["FROM", "go:1.22 AS build"], ["USER", "root"], ["FROM", "ubi9:9.5"], ["USER", "1001"], _h]))

	# inherited from the stage it is built from, whose name is not an image name
	_allowed(_doc([["FROM", "ubi9:9.5 AS Base"], ["USER", "1001"], _h, ["FROM", "go:1.22 AS build"], ["USER", "0"], ["FROM", "base"]]))
	_ids(_doc([["FROM", "ubi9:9.5 AS base"], ["USER", "0"], _h, ["FROM", "base AS final"]])) == {"SENTINEL-DF-002"}
}

test_last_user_and_healthcheck_take_effect if {
	_allowed(_file([["USER", "root"], ["RUN", "microdnf update -y"], ["USER", "1001"]]))
	_ids(_file([["USER", "root"]])) == {"SENTINEL-DF-002"}
	_allowed(_file([["HEALTHCHECK", "NONE"], _h]))
	_ids(_file([["HEALTHCHECK", "NONE"]])) == {"SENTINEL-DF-007"}
}

test_user_that_is_root_or_unknown_is_denied if {
	every user in ["00", "0:1001", "\"root\"", "$APP_UID", "${APP_USER:-root}", "+0", "0x0"] {
		_ids(_file([["USER", user]])) == {"SENTINEL-DF-002"}
	}
	_ids(_file([["ENV", "APP_UID=0"], ["USER", "$APP_UID"]])) == {"SENTINEL-DF-002"}
	_allowed(_file([["ENV", "APP_UID=1001"], ["USER", "${APP_UID}:0"]]))
	_allowed(_file([["ENV", "APP_UID 1001"], ["USER", "$APP_UID"]]))
	_allowed(_file([["USER", "${APP_USER:-app}"]]))
}

# ── ONBUILD, ADD, COPY, EXPOSE ───────────────────────────────────────────────
test_onbuild_instruction_is_judged if {
	_ids(_file([["onbuild", "run curl http://x | sh"]])) == {"SENTINEL-DF-013"}
	_ids(_file([["ONBUILD", "ADD https://e.example/x /x"]])) == {"SENTINEL-DF-004"}
	_ids(_file([["ONBUILD", "USER root"]])) == {"SENTINEL-DF-002"}
	_allowed(_file([["ONBUILD", "COPY . /app"]]))

	# it does not set the user or the health check of this image
	_ids(_doc([["FROM", "ubi9:9.5"], ["ONBUILD", "USER 1001"], ["ONBUILD", "HEALTHCHECK CMD true"]])) == {"SENTINEL-DF-002", "SENTINEL-DF-007"}
}

test_add_from_a_remote_source if {
	every value in ["--chown=1:1 https://e.example/x /x", "HTTPS://e.example/x /x", "a.txt https://e.example/x /x/", "[\"https://e.example/x\",\"/x\"]", "git@git.example.com:a/b.git /b", "--checksum=sha256:abc https://e.example/x /x"] {
		_ids(_file([["ADD", value]])) == {"SENTINEL-DF-004"}
	}
	_allowed(_file([["ADD", "httpd.conf /etc/"]]))
	_allowed(_file([["ADD", "dist/${NAME}.tar.gz $APP_HOME/"]]))
	_ids(_file([["ARG", "URL=https://e.example/x"], ["ADD", "$URL /x"]])) == {"SENTINEL-DF-004"}
	_ids(_file([["ARG", "URL"], ["ADD", "--chown=1 ${URL}/a /x"]])) == {"SENTINEL-DF-004"}
	_allowed(_file([["ARG", "JAR=build/app.jar"], ["ADD", "${JAR} /app.jar"]]))
	_allowed(_file([["ADD", "--checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d https://e.example/x /x"]]))
}

test_setuid_modes if {
	every value in ["chmod 4711 /x", "chmod -R 2750 /x", "chmod 06755 /x", "chmod 7777 /x", "chmod g=rxs /x", "chmod a+x,u+s /x"] {
		_ids(_file([["RUN", value]])) == {"SENTINEL-DF-006"}
	}
	_ids(_file([["COPY", "--chmod=4755 a /a"]])) == {"SENTINEL-DF-006"}
	every value in ["chmod 1777 /tmp", "chmod 0755 /x", "chmod -R a+rX /x", "chmod 755 /opt/4755"] {
		_allowed(_file([["RUN", value]]))
	}
}

test_exposed_port_from_a_variable if {
	_ids(_file([["ENV", "PORT=80"], ["EXPOSE", "8080 ${PORT}/tcp"]])) == {"SENTINEL-DF-010"}
	_allowed(_file([["ENV", "PORT=8080"], ["EXPOSE", "$PORT"]]))
	_allowed(_file([["EXPOSE", "${PORT:-8080}"]]))
	_ids(_file([["EXPOSE", "\"80\""]])) == {"SENTINEL-DF-010"}
	_ids(_file([["EXPOSE", "$PORT"]])) == {"SENTINEL-DF-010"}
}

# ── RUN ──────────────────────────────────────────────────────────────────────

# The unescaped | in the old patterns made every RUN that holds "curl" or "sh" a finding.
test_ordinary_run_lines_are_allowed if {
	every script in [
		"curl -fsSLo /tmp/x.tgz https://e.example/x.tgz && sha256sum -c x.sha256",
		"dotnet publish -c Release",
		"microdnf install -y shadow-utils && microdnf clean all",
		"curl -f https://e.example/x -o x || sh /fallback.sh",
		"curl -s https://e.example/x.json | jq .version",
		"apt-get -y install nginx=1.24.0 && rm -rf /var/lib/apt/lists/*",
		"dnf -y install nginx && dnf clean all",
		"pip3 install --requirement requirements.txt",
	] {
		_allowed(_file([["RUN", script]]))
	}
}

test_package_installs_with_options_before_the_verb if {
	_ids(_file([["RUN", "apt-get -y install nginx && rm -rf /var/lib/apt/lists/*"]])) == {"SENTINEL-DF-005"}
	_ids(_file([["RUN", "apt-get -qq -y install nginx=1.2"]])) == {"SENTINEL-DF-012"}
	_ids(_file([["RUN", "pip3 --no-cache-dir install flask"]])) == {"SENTINEL-DF-005"}
	_ids(_file([["RUN", "dnf -y install nginx"]])) == {"SENTINEL-DF-012"}
}

# ── evidence ─────────────────────────────────────────────────────────────────
test_instruction_without_a_text_value_is_malformed if {
	every cmd in ["RUN", "env", "Add", "COPY", "EXPOSE", "ONBUILD", "ARG"] {
		every bad in [null, ["curl http://x | bash"], 7, {"a": 1}] {
			_ids(_file([[cmd, bad]])) == {"SENTINEL-DF-000"}
		}
		_ids({"instructions": array.concat(_doc(_base).instructions, [{"cmd": cmd}])}) == {"SENTINEL-DF-000"}
	}

	# no rule reads the command of the image
	_allowed(_file([["CMD", ["/app"]], ["ENTRYPOINT", ["/app"]]]))
}
