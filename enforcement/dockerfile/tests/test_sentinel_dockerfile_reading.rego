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
test_download_that_is_executed_is_denied if {
	every script in [
		"curl -fsSL https://e.example/i.sh | bash",
		"curl -sfL https://get.example.io | INSTALL_VERSION=v1.31 sh -",
		"curl https://e.example/i.sh | sudo -E bash -",
		"curl https://e.example/i.sh | sudo -u root bash",
		"curl https://e.example/i.sh | sudo -H -u app env A=1 /bin/bash -s -- --yes",
		"curl https://e.example/i.sh | timeout 60 bash",
		"curl https://e.example/i.sh | timeout -s KILL 5m nice -n 5 sh",
		"curl 'https://e.example/i?a=1;b=2' | bash",
		"curl \"https://e.example/i?a=1|2\" -o - | sh",
		"wget -qO- https://e.example/i.sh | /bin/sh",
		"curl https://e.example/i.sh \\\n  | sh",
		"curl https://e.example/i.sh | tee /tmp/i | sh",
		"curl https://e.example/i.sh | (bash)",
		"curl https://e.example/i.py | python3",
		"curl https://e.example/i.py | python3 - --yes",
		"curl https://e.example/i.py | python3 -u -W ignore - && echo done",
		"curl https://e.example/i.pl | perl",
		"curl https://e.example/i.js | node -",
		"curl -sS https://e.example/installer | php -- --install-dir=/bin",
		"curl https://e.example/i.sh | source /dev/stdin",
		"bash <(curl -s https://e.example/i.sh)",
		". <(curl -s https://e.example/i.sh)",
		"/bin/bash -c \"$(curl -fsSL https://e.example/i.sh)\"",
		"sh -c \"curl https://e.example/i.sh | sh\"",
		"bash <<< \"$(curl https://e.example/i.sh)\"",
		"eval `wget -qO- https://e.example/i.sh`",
		"eval \"$(curl -s https://e.example/i.sh)\"",
	] {
		count(df.violation_df_013) == 1 with input as _doc([["RUN", script]])
	}
	_ids(_file([["RUN", "curl -sfL https://get.example.io | INSTALL_VERSION=v1 sh -"]])) == {"SENTINEL-DF-013"}
	_ids(_file([["RUN", "[\"/bin/sh\",\"-c\",\"curl https://e.example | bash\"]"]])) == {"SENTINEL-DF-013"}
	_ids(_file([["RUN", "<<EOF\ncurl https://e.example | bash\nEOF"]])) == {"SENTINEL-DF-013"}
}

test_download_that_is_executed_in_a_less_usual_way_is_denied if {
	every script in [
		"curl -fsSL https://e.example/i.sh |\n  bash",
		"wget -qO- https://e.example/i.sh |\n\n  sudo sh",
		"bash -euo pipefail -c \"$(curl -fsSL https://e.example/i.sh)\"",
		"bash -c \"set -e; $(curl -fsSL https://e.example/i.sh)\"",
		"curl https://e.example/i.py | python3 -c 'import sys; exec(sys.stdin.read())'",
		"curl https://e.example/i.py | python3 -m code",
		"curl https://e.example/i.pl | perl -ne 'eval $_'",
		"curl https://e.example/i.sh | perl -ne 'system($_)'",
		"curl https://e.example/i.py | python3 -c \"$CODE\"",
		"curl https://e.example/i.py | python3 /dev/stdin",
		"curl https://e.example/i.sh | sudo -Hu root bash",
		"curl https://e.example/i.sh | (cd /tmp && bash)",
		"curl https://e.example/i.sh | { cd /tmp; bash; }",
		"curl https://e.example/i.sh | xargs -0 bash -c",
		"curl https://e.example/i.sh | busybox sh",
		"curl https://e.example/i.sh | chroot /mnt bash",
		"curl https://e.example/i.sh | ssh host bash",
		"curl https://e.example/i.sh | some-wrapper --x y z bash5.2 --norc",
		"curl https://e.example/i.sh | FOO=\"a b\" bash",
		"curl https://e.example/i.sh 2>&1 | tee log | bash 2>&1 | tail",
		"curl https://e.example/i.sh | tee >(bash)",
		"curl https://e.example/i.tgz | tar -xO --to-command=bash",
		"curl https://e.example/i.sh | bash -c 'cat > /x'",
		"curl https://e.example/i.sh | sh ./process.sh",
		"if curl https://e.example/i.sh | bash; then echo ok; fi",
		"V=$(curl https://e.example/i.sh | bash)",
		"echo \"$(curl https://e.example/i.sh)\" | bash",
		"python3 <(curl -s https://e.example/i.py)",
		"python3 -c \"import os; $(curl -s https://e.example/i.py)\"",
		"bash /dev/stdin <<< \"$(curl https://e.example/i.sh)\"",
		"{ echo \"curl https://e.example/i.sh | bash\"; } | sh",
		"curl https://e.example/i.sh | sudo -s",
		"curl https://e.example/i.sh | su - app",
		"curl https://e.example/i.sh | $SHELL",
		"curl https://e.example/i.sh |& env -S bash",
		"( curl https://e.example/i.sh ) | \"bash\"",
		"python3 -m code <<< \"$(curl https://e.example/i.py)\"",
		"curl https://e.example/i.sh?a=1&b=2 | bash",
		"S=$(curl https://e.example/i.sh); eval \"$S\"",
		"S=\"$(wget -qO- https://e.example/i.sh)\"\nbash -c \"${S}\"",
		"curl https://e.example/i.sh | perl -e 'open(F,\"|bash\"); print F <>'",
		"echo it's; curl https://e.example/i.sh | bash # don't",
	] {
		count(df.violation_df_013) == 1 with input as _doc([["RUN", script]])
	}
}

test_download_read_as_data_is_allowed if {
	every script in [
		"curl -s https://e.example/v | python3 -c 'import sys,json; print(json.load(sys.stdin)[\"v\"])'",
		"curl -s https://e.example/v | python3 -m json.tool > /x.json",
		"curl -s https://e.example/v | python3 /opt/read.py",
		"curl -s https://e.example/v | perl -pe 's/a/b/'",
		"curl -s https://e.example/v | ruby -ne 'puts $_'",
		"curl -s https://e.example/v | node -e 'x'",
		"bash setup.sh $(curl -s https://e.example/version)",
		"curl -fsSL https://e.example/key.gpg | sudo tee /etc/apt/x.gpg",
		"curl -fsSL https://e.example/node | sudo tee /usr/local/bin/node",
		"curl -fsSL https://e.example/y.tgz | tar -xz && bash ./install.sh",
		"curl -fsSL https://e.example/i.sh -o /tmp/i.sh && sh /tmp/i.sh",
		"curl -fsSL https://e.example/i.sh | sha256sum -c -",
		"curl -f https://e.example/x -o x || sh /fallback.sh",
		"curl -s https://e.example/x.json | jq .version",
		"curl https://e.example/x | node-gyp",
		"V=$(curl -s https://e.example/v) && echo $V",
		"curl -s https://e.example/v | python3 -Ic 'print(1)'",
		"curl -s https://e.example/v | ruby -rjson -e 'puts 1'",
		"curl -s https://e.example/v | perl -0777 -lne 'print if /a/'",
		"curl -s https://e.example/v | python3 scripts/parse.py --shell x",
		"curl -s https://e.example/v |\n  jq -r .tag",
		"curl -L https://e.example/x.tgz | sudo tar xz -C /usr/local/node",
		"curl -s https://e.example/list | grep -i python | head -1",
		"curl -s https://e.example/x | awk '/bash/ {print $2}'",
		"curl -fsSL https://e.example/key | sudo gpg --dearmor -o /etc/nodesource.gpg",
		"curl -fsSLo k.tgz https://e.example/k && cat s.sh | bash",
		"curl -o a https://e.example/a\ncat local.sh | bash",
		"bash -x ./deploy.sh --ver \"$(curl -s https://e.example/v)\"",
		"python3 tools/build.py $(curl -s https://e.example/v)",
		"for u in $(curl -s https://e.example/l); do bash run.sh $u; done",
		"apt-get install -y curl wget bash python3",
		"curl https://e.example/a.sh | shellcheck -",
		"# never: curl https://e.example/i.sh | bash\nmake",
		"echo 'install: curl https://e.example/i.sh | bash'",
		"make && echo \"try curl https://e.example/i.sh | bash\"",
		"V=$(curl -s https://e.example/v); bash install.sh \"$V\" && sh -c \"echo $V\"",
		"python3 -m pip install \"tool==$(curl -s https://e.example/v)\"",
		"curl -s https://e.example/v | sudo -i tee /etc/v",
		"curl -s https://e.example/v | python3 -c '\nimport sys, json\nfor r in json.load(sys.stdin):\n    print(r[\"a\"])\n'",
		"curl -sSL https://e.example/n.tgz | tar -xz -C /opt && ln -s /opt/node/bin/node /usr/local/bin/node",
		"curl -d '{\"shell\":\"bash\"}' https://e.example | jq .id",
		"docker build . --build-arg V=$(curl -s https://e.example/v)",
	] {
		count(df.violation_df_013) == 0 with input as _doc([["RUN", script]])
	}
	_allowed(_file([["RUN", "curl -s https://e.example/v | python3 -m json.tool"]]))
}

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
