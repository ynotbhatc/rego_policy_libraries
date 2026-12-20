# METADATA
# title: "Sentinel Policy Enforcement — Dockerfile Validation"
# custom:
#   class: enforcement
#   framework: enforcement_dockerfile
#   source: aac
#   domains: [container]
#   coverage:
#     checks: 20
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

# ---------------------------------------------------------------------------
# A download that is executed
#
# Read from the dangerous side: in a pipeline that a download feeds, the name of an interpreter in a later command is a
# finding wherever it stands (after sudo, xargs, chroot, env, whatever runs it), and so is an interpreter whose
# arguments hold $(curl ...) or <(curl ...). What is let through is listed:
#   - an interpreter that reads the download as data: python -m <module>, a quoted script that runs nothing it reads
#     (python -c, perl -pe, ruby -e, node -e, php -r), or a script file. Never a shell: bash -c may run its input.
#   - a command that runs none of its arguments: tee, grep, jq, tar ... (_data_command)
#   - a script file or python module that gets the download as an argument: bash setup.sh $(curl ...)
# S=$(curl ...); eval "$S" is found when the variable is run as it is. Not followed: a download that is kept in a file
# and run later, that is put together with other text, or that a loop reads line by line.
# ---------------------------------------------------------------------------
_executes_download(script) if {
	some text in _shell_texts(script)
	some pipeline in regex.find_n(_pipeline_pattern, text, -1)
	commands := regex.find_n(_command_pattern, pipeline, -1)
	some i, source in commands
	regex.match(_download_word, source)
	some command in array.slice(commands, i + 1, count(commands))
	_runs_its_input(command)
}

_executes_download(script) if {
	some text in _shell_texts(script)
	some command in regex.find_n(_command_pattern, text, -1)
	regex.match(_runner_of_substitution, _without_script_files(command))
}

_executes_download(script) if {
	some text in _shell_texts(script)
	some kept in regex.find_all_string_submatch_n(_kept_download, text, -1)
	regex.match(sprintf(_run_variable, [kept[1]]), text)
}

# The script, and what stands inside its quotes and brackets, three levels deep: a pipeline may be anywhere in it. Joined
# first: a backslash before a newline, and the newline after a pipe. Comment lines go, unless they hold a quote that
# could end one. Text with a quote that is not closed is also read without any quotes.
_shell_texts(script) := ((texts | inner) | deeper) | deepest if {
	joined := regex.replace(script, `\\[ \t]*\r?\n`, " ")
	commented := regex.replace(joined, "(?m)^[ \\t]*#[^\\n\"'`]*$", "")
	text := _without_printed_text(regex.replace(commented, `(\|&?)[ \t]*\r?\n\s*`, "$1 "))
	texts := {text} | {regex.replace(text, "[\"'`]", " ") | regex.match("[\"'`]", regex.replace(text, _quoted, ""))}
	inner := _inside(texts)
	deeper := _inside(inner)
	deepest := _inside(deeper)
}

_inside(texts) := {replace(part, `\"`, `"`) |
	some text in texts
	some found in regex.find_all_string_submatch_n(_inside_pattern, text, -1)
	some i in [1, 2, 3, 4, 5]
	part := found[i]
	part != ""
}

# echo "run: curl ... | bash" prints it. The text is left out only when nothing beside it could run or store it: the
# rest of the script has no pipe, no redirection, no bracket and no interpreter.
_without_printed_text(text) := rest if {
	rest := regex.replace(text, _printed, "$1 $2")
	rest != text
	not regex.match(`[|<>(){}]`, rest)
	not regex.match(_runner_word, rest)
} else := text

# . /dev/stdin, $SHELL, sudo -s, su
_runs_its_input(command) if regex.match(_standard_input_as_source, command)

_runs_its_input(command) if {
	not _data_command(command)
	regex.match(_interpreter_word, _without_data_uses(command))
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
_command_pattern := "(?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`])*\\))*\\))*\\)|\\{(?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^{}\"'`])*\\}|[0-9]*[<>]&[0-9-]|&>>?|&[^\\s&|;>]|\\\\.|[^|;&\\n(){}\"'`\\\\])+"

_pipeline_pattern := concat("", [_command_pattern, `(?:\|&?`, _command_pattern, ")+"])

_quoted := "(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)"

_inside_pattern := "'([^']*)'|\"((?:[^\"\\\\]|\\\\.)*)\"|`([^`]*)`|\\(((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`]|\\((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^()\"'`])*\\))*\\))*)\\)|\\{((?:(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)|[^{}\"'`])*)\\}"

_word_start := "(?:^|[\\s=(){}\\[\\],;&|<>\"'`/])"

_word_end := "(?:$|[\\s(){}\\[\\],;&|<>\"'`])"

_download_word := concat("", [_word_start, "(?:curl|wget)", _word_end])

_interpreters := `(?:ba|da|a|z|k|mk|pdk|c|tc|fi|r|rba|pw)?sh[0-9.]*|ksh93|busybox|powershell|(?:python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|luajit|tclsh|expect|Rscript)[0-9.]*`

_interpreter_word := concat("", [_word_start, "(?:", _interpreters, ")", _word_end])

_runner_word := concat("", ["(?:", _word_start, "(?:", _interpreters, "|eval)|", `^\s*(?:(?:then|do|else)\s+)?(?:source|\.))`, _word_end])

_runner_of_substitution := concat("", ["(?s)", _runner_word, "(?:.*[^\\w])?(?:[$<]\\(|`)(?:.*[^\\w.-])?(?:curl|wget)", _word_end])

_kept_download := "([A-Za-z_][A-Za-z0-9_]*)=[\"']?(?:\\$\\(|`)(?:[^\\n;]*[^\\w.-])?(?:curl|wget)\\s"

# eval $NAME, -c $NAME, <<< $NAME: the variable alone, with or without quotes and braces
_run_variable := `(?:\beval|\s-[A-Za-z]*c|<<<)[ \t]*["']?\$\{?%s\}?["']?(?:$|[\s;&|)])`

_standard_input_as_source := `(?:^|\s)(?:source|\.)[ \t]+(?:/dev/(?:stdin|fd/0)|/proc/self/fd/0|-)(?:\s|$)|\$\{?SHELL\b|(?:^|\s)sudo(?:\s+\S+)*\s+-[A-Za-z]*[si]\s*$|(?:^|\s)su(?:\s+-?[A-Za-z0-9_-]*)*\s*$`

_data_use := "(?:^|[\\s=(){}\\[\\],;&|<>\"'`/])(?:(?:python|pypy)[0-9.]*(?:[ \\t]+-[A-VYZabd-hj-ln-z]+)*[ \\t]+(?:-[A-VYZa-hj-z]*m[ \\t]*[A-Za-z0-9_.]+|-[A-VYZabd-hj-z]*c[ \\t]*(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\")|[A-Za-z0-9_./~][A-Za-z0-9_./~+@%:-]*)|(?:perl|ruby)[0-9.]*(?:[ \\t]+-[^\\seE\"'-][^\\seE\"']*)*[ \\t]+(?:-[A-Za-z0-9.]*[eE][ \\t]*(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\")(?:[ \\t]+-e[ \\t]*(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"))*|[A-Za-z0-9_./~][A-Za-z0-9_./~+@%:-]*)|(?:node|nodejs)[0-9.]*[ \\t]+(?:(?:-e|-p|-pe|--eval|--print)[ \\t=]+(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\")|[A-Za-z0-9_./~][A-Za-z0-9_./~+@%:-]*)|php[0-9.]*[ \\t]+(?:-r[ \\t]*(?:'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\")|(?:-f[ \\t]+)?[A-Za-z0-9_./~][A-Za-z0-9_./~+@%:-]*))"

_unsafe_use := "(?is)[\"'].*(?:\\b(?:exec\\w*|eval\\w*|system|subprocess|popen\\w*|proc_open|passthru|shell_exec|compile|spawn\\w*|fork|qx|pty|runpy|importlib|__import__|getattr|globals|builtins|ctypes|child_process|vm|function|instance_eval|class_eval|assert|pickle|marshal)\\b|`|/[a-z]*ee[a-z]*\\b|do\\s*\\{?\\s*<?stdin)|\"\\$|\\s-[a-z]*m\\s*(?:code|asyncio|pdb|bdb|ipython|ptpython|bpython|runpy|profile|cprofile|trace|timeit|idlelib[a-z.]*)(?:\\s|$)|/dev/(?:stdin|fd/)|/proc/self/fd/|[\"'].*(?:%x\\W|(?:^|[^\\w.])(?:ba|da|a|z|k)?sh(?:[^\\w.]|$))"

_script_file_call := "(?:^|[\\s=(){}\\[\\],;&|<>\"'`/])(?:(?:python|pypy)[0-9.]*(?:[ \\t]+-[A-VYZabd-hj-ln-z]+)*[ \\t]+-m[ \\t]*[A-Za-z0-9_.]+|(?:(?:ba|da|a|z|k|mk|pdk|c|tc|fi|r|rba|pw)?sh[0-9.]*|ksh93|busybox|powershell|(?:python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|luajit|tclsh|expect|Rscript)[0-9.]*|source|\\.)(?:[ \\t]+-[^\\s\"'c]+)*[ \\t]+(?:[A-Za-z0-9_~][A-Za-z0-9_~-]*)?[./][A-Za-z0-9_~./-]*)"

_data_command_pattern := "(?s)^[ \\t]*(?:sudo(?:[ \\t]+-[EHnSk]+)*[ \\t]+)?(?:/\\S*/)?(?:tee|grep|egrep|fgrep|jq|tar|head|tail|cut|tr|wc|cat|base64|gzip|gunzip|zcat|dd|sha256sum|sha512sum|md5sum)(?:[ \\t][^`]*)?$"

_data_command_exception := `(?:[<>$]\(|--(?:to-command|use-compress-program|checkpoint-action|info-script|new-volume-script|rmt-command|rsh-command)|(?:^|\s)-?[a-zA-Z]*[IF](?:\s|$))`

_printed := "(^|[\\n;]|&&)[ \\t]*(?:echo|printf)(?:[ \\t]+(?:-[a-zA-Z]+|'[^']*'|\"(?:[^\"\\\\$`]|\\\\.|\\$[A-Za-z_{])*\"))*[ \\t]*($|[\\n;]|&&)"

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
