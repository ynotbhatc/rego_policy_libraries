# METADATA
# title: "Sentinel Policy Enforcement — Dockerfile Validation"
# custom:
#   class: enforcement
#   framework: enforcement_dockerfile
#   source: aac
#   domains: [container]
#   coverage:
#     checks: 28
#     cited: 13
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.8.0
package sentinel.dockerfile

import rego.v1

# =============================================================================
# Sentinel Policy Enforcement — Dockerfile Validation
# Validates Dockerfiles before git merge / image build
#
# Policy IDs:
#   SENTINEL-DF-001 — Must use approved base images
#   SENTINEL-DF-002 — No running as root (USER must be set)
#   SENTINEL-DF-003 — No hardcoded secrets or credentials
#   SENTINEL-DF-004 — No ADD with URLs (use COPY instead)
#   SENTINEL-DF-005 — Pin package versions (no unversioned installs)
#   SENTINEL-DF-006 — No SUID/SGID bits set
#   SENTINEL-DF-007 — Healthcheck must be defined
#   SENTINEL-DF-008 — Minimize layers (no excessive RUN commands)
#   SENTINEL-DF-009 — No secrets in ENV or ARG
#   SENTINEL-DF-010 — No privileged port exposure (ports < 1024)
#   SENTINEL-DF-011 — Use specific base image tag, not :latest
#   SENTINEL-DF-012 — apt-get / yum cleanup required after install
#   SENTINEL-DF-013 — No curl|bash pipe installs
#
# Input shape:
#   input.instructions[]        - Dockerfile instructions (parsed)
#     .cmd                      - instruction keyword (FROM, RUN, etc.), in any case: Dockerfile instructions are not
#                                 case-sensitive (https://docs.docker.com/reference/dockerfile/#format)
#     .value                    - everything after the keyword as one string, flags included
#                                 ("--platform=linux/amd64 ubi9:9.5 AS build"). Required, as a string, on every
#                                 instruction a rule reads: FROM, RUN, ENV, ARG, ADD, COPY, EXPOSE, USER,
#                                 HEALTHCHECK and ONBUILD.
#   input.approved_base_images[] - list of approved base image names, without tag; absent, null or [] asks for no check
#
# How a file is read:
#   - the instructions must be in file order: the image is what the last build stage makes, so USER and HEALTHCHECK
#     are read from that stage and from the stages it is built FROM; the last one of each takes effect
#   - the instruction inside ONBUILD is judged for what it must not do (RUN, ENV, ARG, ADD, COPY, EXPOSE, USER)
#   - $NAME, ${NAME} and ${NAME:-default} in FROM, USER, EXPOSE and ADD are replaced by the ARG / ENV value given in
#     the file, or by the default. One with no
#     value in the file comes from --build-arg or from the base image: the rule cannot see it and reports that.
#
# SENTINEL-DF-008 is listed and has no rule yet.
# =============================================================================

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# The instructions as the rules read them: keyword in upper case, line continuations joined, and "" for a value that
# is missing or is not a string (SENTINEL-DF-000 reports it; "" is no approved image, no tag and no user).
_instructions := [{"cmd": _cmd(i), "value": _value(i)} | some i in input.instructions]

_cmd(i) := upper(trim_space(object.get(i, "cmd", "")))

_value(i) := trim_space(regex.replace(i.value, `\\[ \t]*\r?\n`, " ")) if {
	is_string(i.value)
} else := ""

_onbuild := [{"cmd": upper(parts[0]), "value": trim_space(trim_prefix(i.value, parts[0]))} |
	some i in _instructions
	i.cmd == "ONBUILD"
	parts := regex.split(`\s+`, i.value)
]

_judged := array.concat(_instructions, _onbuild)

from_instructions := [i | some i in _instructions; i.cmd == "FROM"]
run_instructions := [i | some i in _judged; i.cmd == "RUN"]
env_instructions := [i | some i in _judged; i.cmd == "ENV"]
arg_instructions := [i | some i in _judged; i.cmd == "ARG"]
add_instructions := [i | some i in _judged; i.cmd == "ADD"]
copy_instructions := [i | some i in _judged; i.cmd == "COPY"]
expose_instructions := [i | some i in _judged; i.cmd == "EXPOSE"]

# The words of a value without its leading --flags.
_words(value) := [w | some w in regex.split(`\s+`, value); w != ""; not startswith(w, "--")]

# Variables the file itself gives a value: ARG NAME=value, ENV NAME=value, ENV NAME value.
_variables[name] contains trim(value, `"'`) if {
	some i in _instructions
	i.cmd in {"ARG", "ENV"}
	some m in regex.find_all_string_submatch_n(`([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|\S*)`, i.value, -1)
	name := m[1]
	value := m[2]
}

_variables[name] contains trim(value, `"'`) if {
	some i in _instructions
	i.cmd == "ENV"
	some m in regex.find_all_string_submatch_n(`^([A-Za-z_][A-Za-z0-9_]*)\s+([^=]+)$`, i.value, -1)
	name := m[1]
	value := m[2]
}

# Every value the text can take: itself without variables, or one per value the file gives. A variable with no value
# in the file, and a ${NAME:-default} form, stay as they are ("$" in the result means it could not be resolved).
_resolved(text) := {d |
	some a in _filled_once(text)
	some b in _filled_once(a)
	some c in _filled_once(b)
	some d in _filled_once(c)
}

# one variable filled in, per value the file gives it; the text itself when there is none to fill in
_filled_once(text) := {text} if {
	not contains(text, "$")
} else := {replace(text, m[0], value) |
	# ${NAME:-default}: the value the file gives, else the default
	some m in array.slice(regex.find_all_string_submatch_n(`\$\{([A-Za-z_][A-Za-z0-9_]*):?-([^{}]*)\}`, text, 1), 0, 1)
	some value in _value_or_default(m[1], m[2])
} if {
	regex.match(`\$\{[A-Za-z_][A-Za-z0-9_]*:?-[^{}]*\}`, text)
} else := {v |
	some name, values in _variables
	_mentions(text, name)
	some value in values
	v := replace(replace(text, sprintf("${%s}", [name]), value), sprintf("$%s", [name]), value)
} if {
	some name, _ in _variables
	_mentions(text, name)
} else := {text}

_value_or_default(name, fallback) := {trim(fallback, `"'`)} if {
	not name in object.keys(_variables)
} else := {value |
	some written in _variables[name]
	value := _first_stated(written, fallback)
}

_first_stated(written, fallback) := written if {
	written != ""
} else := trim(fallback, `"'`)

_mentions(text, name) if regex.match(sprintf(`\$(\{%s\}|%s([^A-Za-z0-9_]|$))`, [name, name]), text)

# ---------------------------------------------------------------------------
# Build stages
# ---------------------------------------------------------------------------

# One per FROM: where it starts, the image it names, and its own name. FROM [--platform=p] image[:tag][@digest] [AS name]
_stages := [{"at": at, "image": _first(words), "name": _stage_name(words), "value": i.value} |
	some at, i in _instructions
	i.cmd == "FROM"
	words := _words(i.value)
]

_first(words) := words[0] if {
	count(words) > 0
} else := ""

_stage_name(words) := lower(words[2]) if {
	lower(words[1]) == "as"
} else := ""

# The earlier stage that FROM names, if it names one (stage names are not case-sensitive).
_parent(n) := max(earlier) if {
	stage := _stages[n]
	earlier := [m | some m, other in _stages; m < n; other.name != ""; other.name == lower(stage.image)]
	count(earlier) > 0
}

_stage_graph[n] := {p | p := _parent(n)} if some n, _ in _stages

# The stages the image is made of: the last one and those it is built from. With no FROM the list is read as one stage.
_image_stages := graph.reachable(_stage_graph, {count(_stages) - 1})

_stage_of(at) := max([n | some n, stage in _stages; stage.at <= at])

_in_image(_) if count(_stages) == 0

_in_image(at) if _stage_of(at) in _image_stages

_last_in_image(cmd) := i if {
	positions := [at | some at, i in _instructions; i.cmd == cmd; _in_image(at)]
	i := _instructions[max(positions)]
}

# The base images that come from a registry, as [FROM value, image with the file's variables filled in].
_external_images contains [stage.value, image] if {
	some n, stage in _stages
	lower(stage.image) != "scratch"
	not _parent(n)
	some image in _resolved(stage.image)
}

# registry:5000/team/app:1.2@sha256:... -> registry:5000/team/app
_image_name(image) := trim_suffix(untagged, _tag_suffix(untagged)) if untagged := split(image, "@")[0]

_tag_suffix(image) := sprintf(":%s", [tag]) if {
	tag := split(_last_segment(image), ":")[1]
} else := ""

_last_segment(image) := segments[count(segments) - 1] if segments := split(image, "/")

# ---------------------------------------------------------------------------
# SENTINEL-DF-001 — Approved base images only
# ---------------------------------------------------------------------------

violation_df_001 contains msg if {
	some [value, image] in _external_images
	is_array(input.approved_base_images)
	count(input.approved_base_images) > 0
	not _image_name(image) in input.approved_base_images
	msg := sprintf(
		"SENTINEL-DF-001: Base image '%v' is not in the approved base image list. Use an approved, hardened base image.",
		[value],
	)
}

violation_df_001 contains msg if {
	approved := object.get(input, "approved_base_images", null)
	approved != null
	not _list_of_strings(approved)
	msg := sprintf("SENTINEL-DF-001: input.approved_base_images must be a list of image names (strings), got %v; no base image is approved until it is.", [_approved_problem(approved)])
}

_approved_problem(v) := type_name(v) if {
	not is_array(v)
} else := sprintf("a list that holds a %v", [type_name(bad[0])]) if {
	bad := [x | some x in v; not is_string(x)]
}

_list_of_strings(v) if {
	is_array(v)
	every x in v {
		is_string(x)
	}
}

# ---------------------------------------------------------------------------
# SENTINEL-DF-002 — Must not run as root
# ---------------------------------------------------------------------------

violation_df_002 contains msg if {
	not _last_in_image("USER")
	msg := "SENTINEL-DF-002: No USER instruction found in the stage that makes the image. Containers must run as a non-root user. Add 'USER nonroot' or a specific UID."
}

violation_df_002 contains msg if {
	some user in _users
	some resolved in _resolved(user)
	_root_user(resolved)
	msg := sprintf(
		"SENTINEL-DF-002: USER is set to '%v'. Containers must not run as root. Use a non-root user or UID > 0.",
		[user],
	)
}

violation_df_002 contains msg if {
	some user in _users
	some resolved in _resolved(user)
	contains(_user_part(resolved), "$")
	msg := sprintf(
		"SENTINEL-DF-002: USER is set to '%v', a variable that has no value in this Dockerfile, so it cannot be shown to be a non-root user. Use a user name or UID, or give the variable a value with ARG or ENV.",
		[user],
	)
}

# the user the image runs as, and one that ONBUILD sets in images built from it
_users contains _last_in_image("USER").value

_users contains i.value if {
	some i in _onbuild
	i.cmd == "USER"
}

# USER may be "user[:group]"; only the user part decides root.
_user_part(value) := lower(trim(split(value, ":")[0], ` "'`))

_root_user(value) if _user_part(value) in {"root", ""}

_root_user(value) if regex.match(`^\+?0+(x0+)?$`, _user_part(value))

# ---------------------------------------------------------------------------
# SENTINEL-DF-003 — No hardcoded secrets in RUN, ENV, ARG, COPY
# ---------------------------------------------------------------------------

secret_keywords := {
	"password", "passwd", "secret", "api_key", "apikey", "token",
	"credential", "private_key", "privatekey", "access_key", "auth_token",
}

violation_df_003 contains msg if {
	some run_instr in run_instructions
	some keyword in secret_keywords
	contains(lower(run_instr.value), concat("=", [keyword, ""]))
	msg := sprintf(
		"SENTINEL-DF-003: RUN instruction may contain a hardcoded secret (keyword: '%v'). Use build secrets (--secret) or runtime environment variables.",
		[keyword],
	)
}

violation_df_003 contains msg if {
	some env_instr in env_instructions
	some keyword in secret_keywords
	contains(lower(env_instr.value), keyword)
	msg := sprintf(
		"SENTINEL-DF-003: ENV instruction may contain a hardcoded secret (keyword: '%v'). Do not bake secrets into image layers.",
		[keyword],
	)
}

violation_df_003 contains msg if {
	some arg_instr in arg_instructions
	some keyword in secret_keywords
	contains(lower(arg_instr.value), keyword)
	msg := sprintf(
		"SENTINEL-DF-003: ARG instruction '%v' may expose a secret as a build argument. ARG values appear in image history. Use BuildKit secrets instead.",
		[arg_instr.value],
	)
}

# ---------------------------------------------------------------------------
# SENTINEL-DF-004 — No ADD with remote URLs
# ---------------------------------------------------------------------------

# A source whose content is pinned with --checksum (a sha256 for a URL, a commit for a Git repository) is accepted.
violation_df_004 contains msg if {
	some [_, src] in _unpinned_sources
	regex.match(`(?i)^([a-z][a-z0-9+.-]*://|git@)`, src)
	msg := sprintf(
		"SENTINEL-DF-004: ADD instruction fetches from URL '%v'. Use COPY for local files. If you need to fetch from a URL, pin the content with ADD --checksum, or use RUN curl/wget and verify a checksum.",
		[src],
	)
}

# a source that starts with a variable may be a URL; inside a path it cannot be
violation_df_004 contains msg if {
	some [written, src] in _unpinned_sources
	startswith(src, "$")
	msg := sprintf(
		"SENTINEL-DF-004: ADD '%v' starts with a variable that has no value in this Dockerfile, so it cannot be shown to be a local file. Use COPY for local files, or give the variable a value with ARG.",
		[written],
	)
}

# [source as written, source with the file's variables filled in] of every ADD without a checksum. The last word is
# the destination.
_unpinned_sources contains [written, src] if {
	some add_instr in add_instructions
	not regex.match(`(^|\s)--checksum=(sha256:[0-9a-fA-F]{64}|[0-9a-fA-F]{40})(\s|$)`, add_instr.value)
	words := [w |
		some word in split(replace(concat(" ", _words(add_instr.value)), ",", " "), " ")
		w := trim(word, `[]"'`)
		w != ""
	]
	some written in array.slice(words, 0, max([1, count(words) - 1]))
	some src in _resolved(written)
}

# ---------------------------------------------------------------------------
# SENTINEL-DF-005 — Pin package versions
# ---------------------------------------------------------------------------

# options may stand between the command and its verb (apt-get -y install)
_apt_install(value) if regex.match(`\bapt(-get)?\s+(-\S+\s+)*install\b`, value)

_yum_install(value) if regex.match(`\b(yum|dnf)\s+(-\S+\s+)*install\b`, value)

violation_df_005 contains msg if {
	some run_instr in run_instructions
	_apt_install(run_instr.value)
	not contains(run_instr.value, "=")
	msg := "SENTINEL-DF-005: apt-get install without version pinning detected. Pin package versions to ensure reproducible builds (e.g., 'apt-get install nginx=1.24.*')."
}

violation_df_005 contains msg if {
	some run_instr in run_instructions
	regex.match(`\bpip[0-9.]*\s+(-\S+\s+)*install\b`, run_instr.value)
	not contains(run_instr.value, "==")
	not regex.match(`\s(-r|--requirement)[ =]`, run_instr.value)
	msg := "SENTINEL-DF-005: pip install without version pinning detected. Use 'pip install package==version' or a requirements.txt with pinned versions."
}

# ---------------------------------------------------------------------------
# SENTINEL-DF-006 — No chmod with SUID/SGID bits
# ---------------------------------------------------------------------------

# 2000 (setgid) and 4000 (setuid) are set when the fourth digit from the right is 2 to 7; 1 is the sticky bit only.
_suid_mode := `0*[2-7][0-7]{3}|[ugoa]*[+=][rwxXt]*s[rwxXst]*`

violation_df_006 contains msg if {
	some run_instr in run_instructions
	some m in regex.find_all_string_submatch_n(sprintf(`\bchmod\s+(?:-\S+\s+)*(?:\S+,)?(%s)(?:[\s,]|$)`, [_suid_mode]), run_instr.value, -1)
	msg := sprintf(
		"SENTINEL-DF-006: RUN instruction sets SUID/SGID bits (pattern: '%v'). Do not set setuid/setgid bits in container images.",
		[m[1]],
	)
}

violation_df_006 contains msg if {
	some instr in array.concat(add_instructions, copy_instructions)
	some m in regex.find_all_string_submatch_n(sprintf(`(?:^|\s)--chmod=(?:\S+,)?(%s)(?:[\s,]|$)`, [_suid_mode]), instr.value, -1)
	msg := sprintf(
		"SENTINEL-DF-006: %v --chmod sets SUID/SGID bits (pattern: '%v'). Do not set setuid/setgid bits in container images.",
		[instr.cmd, m[1]],
	)
}

# ---------------------------------------------------------------------------
# SENTINEL-DF-007 — Healthcheck must be defined
# ---------------------------------------------------------------------------

violation_df_007 contains msg if {
	not _last_in_image("HEALTHCHECK")
	msg := "SENTINEL-DF-007: No HEALTHCHECK instruction defined in the stage that makes the image. A HEALTHCHECK enables Docker and orchestrators to detect unhealthy containers."
}

violation_df_007 contains msg if {
	upper(_last_in_image("HEALTHCHECK").value) in {"NONE", ""}
	msg := "SENTINEL-DF-007: HEALTHCHECK is explicitly set to NONE. A health check must be defined for production containers."
}

# ---------------------------------------------------------------------------
# SENTINEL-DF-009 — No secrets in ENV (already covered in DF-003, but explicit check)
# ---------------------------------------------------------------------------

violation_df_009 contains msg if {
	some env_instr in env_instructions
	parts := split(env_instr.value, "=")
	count(parts) >= 2
	count(parts[1]) > 0 # has a non-empty value
	some keyword in secret_keywords
	contains(lower(parts[0]), keyword)
	msg := sprintf(
		"SENTINEL-DF-009: ENV variable '%v' appears to be a hardcoded secret. ENV values are stored in image metadata and accessible to all container users.",
		[parts[0]],
	)
}

# ---------------------------------------------------------------------------
# SENTINEL-DF-010 — No privileged port exposure
# ---------------------------------------------------------------------------

violation_df_010 contains msg if {
	some expose_instr in expose_instructions

	# EXPOSE takes several space-separated tokens, each "port", "port/proto"
	# or "start-end"; the lowest port of a range is the one that matters.
	some written in _words(expose_instr.value)
	some token in _resolved(trim(written, `"'`))
	regex.match(`^[0-9]+`, token)
	port := to_number(regex.find_n(`^[0-9]+`, token, 1)[0])
	port < 1024
	msg := sprintf(
		"SENTINEL-DF-010: EXPOSE declares privileged port %v (< 1024). Use ports >= 1024 and configure port mapping at runtime.",
		[port],
	)
}

violation_df_010 contains msg if {
	some expose_instr in expose_instructions
	some written in _words(expose_instr.value)
	some token in _resolved(written)
	contains(token, "$")
	msg := sprintf(
		"SENTINEL-DF-010: EXPOSE '%v' uses a variable that has no value in this Dockerfile, so the port cannot be judged. Give it a value with ARG or ENV.",
		[written],
	)
}

# ---------------------------------------------------------------------------
# SENTINEL-DF-011 — No :latest base image tags
# ---------------------------------------------------------------------------

violation_df_011 contains msg if {
	some [value, image] in _external_images
	endswith(image, ":latest")
	msg := sprintf(
		"SENTINEL-DF-011: Base image '%v' uses ':latest' tag. Pin to a specific version tag or digest for reproducible builds.",
		[value],
	)
}

violation_df_011 contains msg if {
	some [value, image] in _external_images
	not contains(image, "$")
	not regex.match(`:.`, _last_segment(image)) # registry:5000/app has a port, not a tag
	not contains(image, "@")
	msg := sprintf(
		"SENTINEL-DF-011: Base image '%v' has no version tag. Specify an explicit tag or SHA256 digest.",
		[value],
	)
}

violation_df_011 contains msg if {
	some [value, image] in _external_images
	contains(image, "$")
	msg := sprintf(
		"SENTINEL-DF-011: Base image '%v' uses a variable that has no value in this Dockerfile, so its version cannot be judged. Give the ARG a default (ARG TAG=1.2.3).",
		[value],
	)
}

# ---------------------------------------------------------------------------
# SENTINEL-DF-012 — Clean up package manager cache
# ---------------------------------------------------------------------------

violation_df_012 contains msg if {
	some run_instr in run_instructions
	_apt_install(run_instr.value)
	not contains(run_instr.value, "rm -rf /var/lib/apt/lists")
	msg := "SENTINEL-DF-012: apt-get install without cache cleanup. Add '&& rm -rf /var/lib/apt/lists/*' to reduce image size and attack surface."
}

violation_df_012 contains msg if {
	some run_instr in run_instructions
	_yum_install(run_instr.value)
	not contains(run_instr.value, "yum clean all")
	not contains(run_instr.value, "dnf clean all")
	msg := "SENTINEL-DF-012: yum/dnf install without cache cleanup. Add '&& yum clean all' or '&& dnf clean all' after package installation."
}

# ---------------------------------------------------------------------------
# SENTINEL-DF-013 — No curl|bash pipe installs
# ---------------------------------------------------------------------------

# >>> download rule (the same text in enforcement/cicd/cicd_pipeline.rego and enforcement/dockerfile/sentinel_dockerfile.rego;
# scripts/tests/test_download_rule_identical.py fails when they differ)
# ---------------------------------------------------------------------------
# A download that is executed
#
# Read from the dangerous side. A finding is
#   1. a pipeline that a download feeds (also from a loop, an if or a { } group) in which a later command holds the name
#      of an interpreter, wherever it stands: after sudo, xargs, chroot, env, whatever runs it
#   2. an interpreter that gets the download as its program: bash <(curl ...), bash -c "$(curl ...)", bash <<< "$(curl
#      ...)", a line of bash <<EOF, eval "$(curl ...)"; also through a variable, S=$(curl ...); eval "$S"
# What is let through in 1 is listed:
#   - an interpreter that reads the download as data: python -m <module>, a quoted script that runs nothing it reads
#     (python -c, perl -pe, ruby -e, node -e, php -r), or a script file. Never a shell: bash -c may run its input.
#   - a command that runs none of its arguments: tee, grep, jq, tar ... (_data_command)
# and in 2: a script file or python module that gets the download as an argument (bash setup.sh $(curl ...)), and in the
# text of sh -c a download that is assigned or compared (V=$(curl ...), [ "$(curl ...)" = 200 ]).
#
# Not found: a download kept in a file and run later, put together with other text, or read line by line in a loop; a
# name that is put together (b\ash, $X); s///e in sed; a program that another tool runs (git -c alias.x=!cmd with other
# names than the interpreters above, find -exec ./x, parallel, at); docker run <image> <interpreter in the image's entry>.
#
# A script that holds a download and is longer than _longest_read characters is not read, and is a finding of its own.
# ---------------------------------------------------------------------------
_longest_read := 32768

_holds_download(script) if regex.match(_download_word, script)

_too_long_to_read(script) if {
	_holds_download(script)
	count(script) > _longest_read
}

_executes_download(script) if {
	not _too_long_to_read(script)
	some text in _shell_texts(script)
	_text_executes_download(text)
}

_text_executes_download(text) if {
	some pipeline in regex.find_n(_pipeline_pattern, text, -1)
	regex.match(_download_word, pipeline)
	_runs_output_of(_download_word, pipeline)
}

# S=$(curl ...); echo "$S" | bash
_text_executes_download(text) if {
	names := _kept_downloads(text)
	count(names) > 0
	printed := sprintf(`^\s*(?:echo|printf|cat)\s(?:.*\W)?\$\{?(?:%s)(?:\}|\b)`, [concat("|", names)])
	some pipeline in regex.find_n(_pipeline_pattern, text, -1)
	_runs_output_of(printed, pipeline)
}

# for u in a b; do curl ...; done | bash
_text_executes_download(text) if {
	regex.match(`(?:^|[\s;])(?:done|fi|esac)\b[^\n;]*\|`, text) # most scripts have none
	some pipeline in regex.find_n(_pipeline_pattern, text, -1)
	regex.match(_end_of_compound, pipeline)
	_runs_output_of(_end_of_compound, pipeline)
	blocks := regex.split(`(?:^|[\s;])(?:done|fi|esac)(?:$|[\s;&|)])`, substring(text, 0, indexof(text, pipeline)))

	# the compound command that ends here: as many beginnings as ends
	starts := [k |
		some k, _ in blocks
		opened := regex.find_n(`(?:^|[\s;(&|])(?:for|while|until|select|if|case)\s`, concat("\n", array.slice(blocks, k, count(blocks))), -1)
		count(opened) >= count(blocks) - k
	]
	regex.match(_download_word, concat("\n", array.slice(blocks, max(array.concat(starts, [0])), count(blocks))))
}

_end_of_compound := `^\s*(?:done|fi|esac)\b`

# a command that matches `source`, and after it in the pipeline one that runs its input
_runs_output_of(source, pipeline) if {
	commands := regex.find_n(_command_pattern, pipeline, -1)
	some i, command in commands
	regex.match(source, command)
	some later in array.slice(commands, i + 1, count(commands))
	_runs_its_input(later)
}

# curl ... > >(bash)
_text_executes_download(text) if {
	some command in _commands_with_download(text)
	some found in regex.find_all_string_submatch_n(`>\(([^()]*)\)`, command, -1)
	_runs_its_input(found[1])
}

_text_executes_download(text) if {
	some command in _commands_with_download(text)
	_gets_download_as_program(_without_script_files(command))
}

# bash <<EOF: a body line that starts with $(curl ...) is run
_text_executes_download(text) if {
	some found in regex.find_all_string_submatch_n(_here_document, text, -1)
	body := split(found[2], concat("", ["\n", found[1]]))[0]
	regex.match(concat("", ["(?m)^[ \\t]*[\"']?", _download_substitution]), body)
}

_text_executes_download(text) if {
	names := _kept_downloads(text)
	count(names) > 0
	variable := sprintf(`\$\{?(?:%s)(?:\}|\b)`, [concat("|", names)])
	some command in regex.find_n(_command_pattern, text, -1)
	regex.match(variable, command)
	_gets_variable_as_program(_without_script_files(command), variable)
}

_commands_with_download(text) := [command |
	some command in regex.find_n(_command_pattern, text, -1)
	regex.match(_download_word, command)
]

_kept_downloads(text) := {found[1] | some found in regex.find_all_string_submatch_n(_kept_download, text, -1)}

# bash <(curl ...), . <(curl ...), bash < <(curl ...)
_gets_download_as_program(command) if regex.match(_fed_by_substitution, command)

# eval "$(curl ...)"
_gets_download_as_program(command) if regex.match(concat("", ["(?s)(?:^|[\\s;(])eval\\s.*", _download_substitution]), command)

# sh -c "... $(curl ...)": what is assigned or compared is not run
_gets_download_as_program(command) if {
	some found in regex.find_all_string_submatch_n(_code_argument, command, -1)
	regex.match(_download_substitution, _code_that_runs(found))
}

# bash <<< "$(curl ...)"
_gets_download_as_program(command) if {
	some found in regex.find_all_string_submatch_n(_here_string, _without_data_uses(command), -1)
	regex.match(_download_substitution, found[1])
}

_code_that_runs(found) := regex.replace(replace(found[2], `\"`, `"`), _harmless_substitution, " ") if {
	found[1] != "" # a shell
} else := found[2]

_gets_variable_as_program(command, variable) if regex.match(concat("", [`(?:^|[\s;(])eval\s+["']?`, variable]), command)

_gets_variable_as_program(command, variable) if {
	some found in regex.find_all_string_submatch_n(_code_argument, command, -1)
	regex.match(concat("", [`^["']?`, variable, `["']?$`]), found[2])
}

_gets_variable_as_program(command, variable) if {
	some found in regex.find_all_string_submatch_n(_here_string, _without_data_uses(command), -1)
	regex.match(concat("", [`^["']?`, variable]), found[1])
}

# The script, and what stands inside its quotes and brackets, three levels deep, as far as it holds a download: a
# pipeline may be anywhere in it. Joined first: a backslash before a newline, and the newline after a pipe. Comment lines
# go, unless they hold a quote that could end one. Text with a quote that is not closed is also read without any quotes.
_shell_texts(script) := ((texts | inner) | deeper) | deepest if {
	_holds_download(script)
	joined := regex.replace(_as_shell(script), `\\[ \t]*\r?\n`, " ")
	commented := regex.replace(joined, "(?m)^[ \\t]*#[^\\n\"'`]*$", "")
	text := _without_printed_text(regex.replace(commented, `(\|&?)[ \t]*\r?\n\s*`, "$1 "))
	texts := {text} | {regex.replace(text, "[\"'`]", " ") | regex.match("[\"'`]", regex.replace(text, _quoted, ""))}
	inner := _inside(texts)
	deeper := _inside(inner)
	deepest := _inside(deeper)
} else := set()

# the exec form ["sh", "-c", "..."] as the command line it stands for
_as_shell(script) := concat(" ", [_argument(word) | some word in json.unmarshal(script)]) if {
	startswith(trim_space(script), "[")
	json.is_valid(script)
	is_array(json.unmarshal(script))
} else := script

_argument(word) := word if {
	is_string(word)
	regex.match(`^[A-Za-z0-9_./:=@%+-]+$`, word)
} else := json.marshal(word)

_inside(texts) := {replace(part, `\"`, `"`) |
	some text in texts
	some found in regex.find_all_string_submatch_n(_inside_pattern, text, -1)
	some i in [1, 2, 3, 4, 5]
	part := found[i]
	_holds_download(part)
}

# echo "run: curl ... | bash" prints it. The text is left out only when nothing beside it could run or store it: the
# rest of the script has no pipe, no redirection, no bracket and no interpreter.
_without_printed_text(text) := rest if {
	rest := regex.replace(text, _printed, "$1 $2")
	rest != text
	not regex.match(`[|<>(){}]`, rest)
	not regex.match(_interpreter_word, rest)
	not regex.match(`(?:^|[\s;&])(?:eval|source|\.)\s`, rest)
} else := text

# . /dev/stdin, $SHELL, sudo -s, su, ssh <host>, awk with system(), make -f -
_runs_its_input(command) if regex.match(_runs_standard_input, command)

# (the file after > is not run, whatever its name)
_runs_its_input(command) if {
	not _data_command(command)
	regex.match(_interpreter_word, regex.replace(_without_data_uses(command), "[0-9&]?>>?[ \\t]*[^\\s;&|()<>\"'`]+", " "))
}

# Each use of an interpreter that reads data is taken out, if all of them are harmless.
_without_data_uses(command) := regex.replace(command, _data_use, " ") if {
	every use in regex.find_n(_data_use, command, -1) {
		not regex.match(_unsafe_use, use)
	}
} else := command

_without_script_files(command) := regex.replace(command, _script_file_call, " ") if {
	every call in regex.find_n(_script_file_call, command, -1) {
		not regex.match(_unsafe_use, call)
	}
} else := command

_data_command(command) if {
	regex.match(_data_command_pattern, command)
	not regex.match(_data_command_exception, command)
}

# One command: quoted text, brackets (three deep) and redirections count as part of it; | ; & and a newline end it.
_command_pattern := "(?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`])*\\))*\\))*\\)|\\{(?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^{}\"'`]|\\{[^{}\"'`]*\\})*\\}|[0-9]*[<>]&[0-9-]|&>>?|&[^\\s&|;>]|\\\\.|[^|;&\\n(){}\"'`\\\\])+"

_pipeline_pattern := concat("", [_command_pattern, `(?:\|&?`, _command_pattern, ")+"])

_quoted := "(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)"

_inside_pattern := "'([^']*)'|\"((?:[^\"\\\\]|\\\\.)*)\"|`([^`]*)`|\\(((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`])*\\))*\\))*)\\)|\\{((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^{}\"'`]|\\{[^{}\"'`]*\\})*)\\}"

_word_start := "(?:^|[\\s=(){}\\[\\],;&|<>\"'`/\\\\!])"

_word_end := "(?:$|[\\s(){}\\[\\],;&|<>\"'`])"

_download_word := concat("", [_word_start, "(?:curl|wget)", _word_end])

_interpreter_word := concat("", [_word_start, "(?:(?:ba|da|a|z|k|mk|pdk|c|tc|fi|r|rba)?sh[0-9.]*|ksh93|busybox|(?:python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|luajit|tclsh|expect|Rscript)[0-9.]*|pwsh|powershell)", _word_end])

_download_substitution := "(?:\\$\\(|`)(?:[^)`]*[^\\w.-])?(?:curl|wget)(?:$|[\\s(){}\\[\\],;&|<>\"'`])"

_fed_by_substitution := "(?s)(?:^|[\\s=(){}\\[\\],;&|<>\"'`/\\\\!])(?:(?:(?:ba|da|a|z|k|mk|pdk|c|tc|fi|r|rba)?sh[0-9.]*|ksh93|busybox|(?:python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|luajit|tclsh|expect|Rscript)[0-9.]*|pwsh|powershell)(?:[ \\t]+[^\\s\"'`$()<>;|&]+)*|source|\\.)[ \\t]*(?:<[ \\t]*)?<\\((?:.*[^\\w.-])?(?:curl|wget)(?:$|[\\s(){}\\[\\],;&|<>\"'`])"

_code_argument := "(?s)(?:^|[\\s=(){}\\[\\],;&|<>\"'`/\\\\!])(?:((?:(?:ba|da|a|z|k|mk|pdk|c|tc|fi|r|rba)?sh[0-9.]*|ksh93|busybox)(?:[ \\t]+[^\\s\"'`$()<>;|&]+)*[ \\t]+-[A-Za-z]*c)|(?:(?:python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|luajit|tclsh|expect|Rscript)[0-9.]*|pwsh|powershell)(?:[ \\t]+[^\\s\"'`$()<>;|&]+)*[ \\t]+(?:-[A-Za-z0-9]*[ceE]|-p|-r|--eval|--print|-Command))[ \\t=]*((?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\")|\\$\\{?[A-Za-z_][A-Za-z0-9_]*\\}?|(?:\\$\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`])*\\))*\\))*\\)|`[^`]*`))"

_harmless_substitution := "[A-Za-z_][A-Za-z0-9_]*=[\"']?(?:\\$\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`])*\\))*\\))*\\)|`[^`]*`)[\"']?|[\"']?(?:\\$\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`])*\\))*\\))*\\)|`[^`]*`)[\"']?[ \\t]*(?:==?|!=|=~|-(?:eq|ne|lt|le|gt|ge)\\b)|(?:[=~]|-(?:eq|ne|lt|le|gt|ge))[ \\t]*[\"']?(?:\\$\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`])*\\))*\\))*\\)|`[^`]*`)[\"']?"

_here_string := "(?s)(?:^|[\\s=(){}\\[\\],;&|<>\"'`/\\\\!])(?:(?:ba|da|a|z|k|mk|pdk|c|tc|fi|r|rba)?sh[0-9.]*|ksh93|busybox|(?:python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|luajit|tclsh|expect|Rscript)[0-9.]*|pwsh|powershell)(?:[ \\t]+[^\\s\"'`$()<>;|&]+)*[ \\t]*<<<[ \\t]*(.*)$"

_here_document := "(?:^|[\\s=(){}\\[\\],;&|<>\"'`/\\\\!])(?:(?:ba|da|a|z|k|mk|pdk|c|tc|fi|r|rba)?sh[0-9.]*|ksh93|busybox|(?:python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|luajit|tclsh|expect|Rscript)[0-9.]*|pwsh|powershell)(?:[ \\t]+[^\\n|;&<]*)?<<-?[ \\t]*[\"'\\\\]?([A-Za-z_][A-Za-z0-9_]*)[^\\n]*\\n((?s:.*))"

_kept_download := "([A-Za-z_][A-Za-z0-9_]*)=[\"']?(?:\\$\\(|`)(?:[^\\n;]*[^\\w.-])?(?:curl|wget)\\s"

_runs_standard_input := "(?:^|\\s)(?:source|\\.)[ \\t]+(?:/dev/(?:stdin|fd/0)|/proc/self/fd/0|-)(?:\\s|$)|\\$\\{?SHELL\\b|(?:^|\\s)sudo(?:[ \\t]+(?:-[A-Za-z]*[ugCpU][ \\t]+\\S+|-\\S+))*[ \\t]+-[A-Za-z]*[si]\\s*$|(?:^|\\s)su(?:[ \\t]+(?:-[lpm]*|--login))*(?:[ \\t]+[A-Za-z0-9_][A-Za-z0-9_-]*)?\\s*$|(?:^|\\s)ssh(?:[ \\t]+(?:-[46AaCfGgKkMNnqsTtVvXxYy]+|-[BbcDEeFIiJLlmOopQRSWw][ \\t]*\\S+))*[ \\t]+[^\\s-]\\S*\\s*$|(?:^|[\\s/])(?:g|m)?awk\\s(?:.*\\W)?system\\s*\\(|(?:^|[\\s/])(?:g|m)?awk\\s.*\\|&?\\s*\\\\?[\"']|(?:^|[\\s/])sed(?:[ \\t]+-\\S+)*[ \\t]+[\"']?[0-9$,]*e[\"']?(?:\\s|$)|(?:^|\\s)uv[ \\t]+run(?:[ \\t]+-\\S+)*[ \\t]+-(?:\\s|$)|(?:^|\\s)g?make\\s(?:.*\\s)?-f[ \\t]*(?:-|/dev/stdin)(?:\\s|$)"

_data_use := "(?:^|[\\s=(){}\\[\\],;&|<>\"'`/\\\\!])(?:(?:python|pypy)[0-9.]*(?:[ \\t]+-[A-VYZabd-hj-ln-z]+)*[ \\t]+(?:-[A-VYZa-hj-z]*m[ \\t]*[A-Za-z0-9_.]+|-[A-VYZabd-hj-z]*c[ \\t]*(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\")|[A-Za-z0-9_./~][A-Za-z0-9_./~+@%:-]*)|(?:perl|ruby)[0-9.]*(?:[ \\t]+-[^\\seE\"'-][^\\seE\"']*)*[ \\t]+(?:-[A-Za-z0-9.]*[eE][ \\t]*(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\")(?:[ \\t]+-e[ \\t]*(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"))*|[A-Za-z0-9_./~][A-Za-z0-9_./~+@%:-]*)|(?:node|nodejs)[0-9.]*[ \\t]+(?:(?:-e|-p|-pe|--eval|--print)[ \\t=]+(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\")|[A-Za-z0-9_./~][A-Za-z0-9_./~+@%:-]*)|php[0-9.]*[ \\t]+(?:-r[ \\t]*(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\")|(?:-f[ \\t]+)?[A-Za-z0-9_./~][A-Za-z0-9_./~+@%:-]*))"

_unsafe_use := "(?s)[\"'].*(?:(?i:\\b(?:exec\\w*|eval\\w*|system|popen\\w*|proc_open|passthru|shell_exec|spawn\\w*|qx|instance_eval|class_eval|getattr)(?:\\s*\\(|\\s+[\"'$@<{%]|\\s+(?:STDIN|ARGF|gets)\\b))|(?:^|[^.\\w])compile\\s*\\(|\\bFunction\\s*\\(|(?i:\\b(?:subprocess|pty|runpy|importlib|__import__|globals|builtins|ctypes|child_process|pickle|marshal)\\b)|[\"']vm[\"']|`|/[gimsxo]*ee[gimsxo]*(?:[\"';\\s})]|$)|do\\s*\\{?\\s*<?STDIN|%x\\W|(?:^|[^\\w.])(?:ba|da|a|z|k)?sh(?:[^\\w.]|$))|\"\\$|(?i:\\s-[a-z]*m\\s*(?:code|asyncio|pdb|bdb|ipython|ptpython|bpython|runpy|profile|cprofile|trace|timeit|idlelib[a-z.]*)(?:\\s|$))|/dev/(?:stdin|fd/)|/proc/self/fd/"

_script_file_call := "(?:^|[\\s=(){}\\[\\],;&|<>\"'`/\\\\!])(?:(?:python|pypy)[0-9.]*(?:[ \\t]+-[A-VYZabd-hj-ln-z]+)*[ \\t]+-m[ \\t]*[A-Za-z0-9_.]+|(?:(?:ba|da|a|z|k|mk|pdk|c|tc|fi|r|rba)?sh[0-9.]*|ksh93|busybox|(?:python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|luajit|tclsh|expect|Rscript)[0-9.]*|pwsh|powershell|source|\\.)(?:[ \\t]+-[^\\s\"'c]+)*[ \\t]+(?:[A-Za-z0-9_~][A-Za-z0-9_~-]*)?[./][A-Za-z0-9_~./-]*)"

_data_command_pattern := "(?s)^[ \\t]*(?:sudo(?:[ \\t]+-[EHnSk]+)*[ \\t]+)?(?:/\\S*/)?(?:tee|grep|egrep|fgrep|jq|yq|tar|bsdtar|head|tail|cut|tr|uniq|wc|cat|base64|gzip|gunzip|zcat|dd|sha256sum|sha512sum|md5sum)(?:[ \\t][^`]*)?$"

_data_command_exception := "[<>$]\\(|tar\\s.*(?:--(?:to-c|use-c|checkpoint-a|info-s|new-volume-s|rmt-c|rsh-c))|tar(?:\\s.*)?\\s-?[a-zA-Z]*[IF]"

_printed := "(^|[\\n;]|&&)[ \\t]*(?:echo|printf)(?:[ \\t]+(?:-[a-zA-Z]+|'[^']*'|\"(?:[^\"\\\\$`]|\\\\.|\\$[A-Za-z_{])*\"))*[ \\t]*($|[\\n;]|&&)"

# <<< download rule

violation_df_013 contains msg if {
	some run_instr in run_instructions
	_too_long_to_read(run_instr.value)
	msg := sprintf("SENTINEL-DF-013: A RUN instruction downloads with curl or wget and has %d characters, which is too long to read (the limit is %d), so it cannot be shown that it does not run the download. Move the script to a file and COPY it.", [count(run_instr.value), _longest_read])
}

violation_df_013 contains msg if {
	some run_instr in run_instructions
	_executes_download(run_instr.value)
	msg := "SENTINEL-DF-013: Unsafe pipe-to-shell install detected in RUN instruction. Never pipe curl/wget output directly to a shell. Download, verify checksum, then execute."
}

# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------

# SENTINEL-DF-000 — The Dockerfile must be readable. A document that holds no instruction list is not a Dockerfile:
# the other rules would find nothing to object to in it, so it is denied, never waved through.
violation_df_000 contains "SENTINEL-DF-000: Malformed Dockerfile: input.instructions must be a non-empty list of instructions (each an object whose cmd is a Dockerfile instruction); nothing was evaluated" if {
	not _instructions_readable
}

# An instruction a rule reads must carry its text: a list (the exec form as some parsers return it) was judged by no rule.
violation_df_000 contains msg if {
	some n, i in input.instructions
	_cmd(i) in {"FROM", "RUN", "ENV", "ARG", "ADD", "COPY", "EXPOSE", "USER", "HEALTHCHECK", "ONBUILD"}
	not is_string(object.get(i, "value", null))
	msg := sprintf("SENTINEL-DF-000: Malformed Dockerfile: instructions[%d] (%v) must have a value that is a string, got %v; the instruction was not evaluated", [n, _cmd(i), type_name(object.get(i, "value", null))])
}

default _instructions_readable := false

_instructions_readable if {
	is_array(object.get(input, "instructions", null))
	count([i | some i in input.instructions; _cmd(i) in dockerfile_instructions]) > 0
	every i in input.instructions {
		_is_instruction(i)
	}
}

# a COMMENT row (the dockerfile-parse library emits them) is skipped, not an error
_is_instruction(i) if _cmd(i) in dockerfile_instructions

_is_instruction(i) if _cmd(i) == "COMMENT"

dockerfile_instructions := {
	"FROM", "RUN", "CMD", "LABEL", "MAINTAINER", "EXPOSE", "ENV", "ADD", "COPY", "ENTRYPOINT", "VOLUME", "USER", "WORKDIR",
	"ARG", "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL",
}

all_violations := array.concat(
	[v | some v in violation_df_000],
	array.concat(
		array.concat(
			[v | some v in violation_df_001],
			[v | some v in violation_df_002],
		),
		array.concat(
			array.concat(
				[v | some v in violation_df_003],
				[v | some v in violation_df_004],
			),
			array.concat(
				array.concat(
					[v | some v in violation_df_005],
					[v | some v in violation_df_006],
				),
				array.concat(
					array.concat(
						[v | some v in violation_df_007],
						[v | some v in violation_df_009],
					),
					array.concat(
						array.concat(
							[v | some v in violation_df_010],
							[v | some v in violation_df_011],
						),
						array.concat(
							[v | some v in violation_df_012],
							[v | some v in violation_df_013],
						),
					),
				),
			),
		),
	),
)

default compliant := false

compliant if count(all_violations) == 0

result := {
	"compliant": compliant,
	"violation_count": count(all_violations),
	"violations": all_violations,
}
