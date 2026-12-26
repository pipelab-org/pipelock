# Tool-call policy argument sources

Tool-call policy rules can match a tool name and, optionally, strings in its arguments. Use `arg_source: patch_targets` when a rule should inspect the files named by a patch instead of matching text in the patch body.

For example, this rule blocks a patch that targets a shell startup file even when the patch body contains no mention of that file:

```yaml
mcp_tool_policy:
  enabled: true
  action: warn
  rules:
    - name: Block shell startup file edits
      tool_pattern: '^apply_patch$'
      arg_pattern: '\.bashrc$'
      arg_source: patch_targets
      action: block
```

`patch_targets` extracts paths from recognized Git diffs, unified diffs, and `apply_patch` headers. It checks the extracted target paths, so a path mentioned only in patch content does not match this rule. If an argument looks like a patch but Pipelock cannot reliably inspect its targets, the rule is treated as a match and its action applies.

`arg_source` accepts only `patch_targets` and requires `arg_pattern`. Add `arg_key` to scope structured path values alongside the parsed patch targets. Pipelock still inspects patch headers regardless of their argument key; descriptions and replacement content outside matching keys are excluded. Calls without patch headers use the scoped values. If a rule omits `action`, it inherits `mcp_tool_policy.action`.

Built-in credential destination rules cover recognized file writes, edits, moves, copies and patches, including NTFS stream destinations. They inspect target fields and patch headers, preserving each preset's configured credential action. Ordinary `.env` writes and document content that mentions a credential path remain allowed by these rules. Custom tool names, custom credential locations and a remote server's filesystem aliases need operator-specific rules or filesystem containment.

The shipped Credential File Access rule skips four exact template filenames (`.env.example`, `.env.sample`, `.env.template` and `.env.dist`) only for single-path structured file-read tools, and only when Pipelock can inspect the file in its own host filesystem view and verify it is an existing regular file. A symlink stays blocked. So does a file with more than one hard link (not checked on Windows), a file that does not exist, an unreadable base directory, and a path Pipelock cannot resolve, such as one on another machine. A path a reader might expand into a different one also stays blocked: one containing `*`, `?`, `[`, `{`, `$`, `%` or a backtick, or starting with `~` but not `~/`. Percent escapes in a `file://` URI are decoded and checked instead. A relative path is looked up in the directories Pipelock knows; if the server uses a different working directory or mount namespace, Pipelock may check a different file, so name the server's directory in its arguments, use absolute paths on a shared filesystem, and enforce access at the reader when filesystems differ. Directory prefixes (such as `.env/.env.example`), suffixed or prefixed names (`prod.env.example`, `.env.local.example`), shell commands, file copy/move/link tools, remote MCP listeners without local path identity, and argument keys keep their ordinary matching. Verbatim copies of the shipped rule name, tool pattern and argument pattern receive the same treatment; a rule with a different name, tool scope or argument pattern keeps ordinary matching. Structured code-search tools (`Grep`) are outside Credential File Access and can search for `process.env` directly.

The shipped persistence-path, shell-profile, and agent control file-write rules distinguish scalar document and replacement text from destinations in recognized file-write/edit calls. A flat argument object must name a nonempty pathname through a recognized target field such as `path`, `file_path`, `target` or `destination`. Scalar `content`, `document`, `body`, `text`, `old_text`, `new_text`, `old_string`, `new_string`, `oldText` and `newText` then count as data for these rules. Unknown fields, nested objects, arrays and calls without a recognized target retain their existing checks. Custom rules and credential-read rules keep inspecting their configured argument set. Shell tools keep command scanning, including persistence writes through redirection, `tee`, `cp`, `mv`, `install`, `ln`, `sed -i` and `dd of=`.

See the [MCP development listener guide](mcp-inspector-front.md) for a reverse proxy example and the [false-positive tuning guide](false-positive-tuning.md) for DLP warn-mode patterns.

## Shell command text

On the shell hooks, a URL named in a command goes through the same URL checks as WebFetch. The hook doesn't expand variables. Some text isn't a valid URL until the shell or another program finishes it. The hook reads these common shapes and checks the host they name: a variable port (`http://localhost:${PORT}/health`), a variable host or `{name}` placeholder, a variable in the user part, a format verb in the path, `${BASE_URL:-https://api.vendor.example}`, and a link inside JSON or a `sed` expression. It refuses other text that isn't a valid URL, including brace lists such as `https://{a,b}.vendor.example/`. In strict mode, which allows listed hosts only, all such text is refused.

The shipped destructive-Git and reverse-shell patterns require a command-word start, so names such as `stack::push` and `async` do not match `push` or `nc`. Path-qualified commands remain covered.

On the shell execution hook path, the shipped Destructive Git Operation, Reverse Shell, Destructive File Delete and Recursive Permission Change patterns can exclude fully quoted literal arguments to read-only printing and search commands when the entire script uses the supported read-only command set. Verbatim custom copies of these patterns receive the same treatment. Rules with a different pattern, an `arg_key` or an `arg_source` keep inspecting the original text. Credential rules keep inspecting literal paths. Pipelines, redirections, expansions, functions and unknown commands retain ordinary whole-script matching.

The destructive-Git rule also recognizes literal `git clean -n` and `git clean --dry-run` previews. Every `git clean` occurrence must be a preview, with literal operands and no visible command-resolution override. A literal directory change alone is allowed; dynamic directory targets, modified `PATH`, shell setup files, aliases and Git functions retain conservative matching. These checks inspect submitted command text; they do not establish which executable an inherited environment will run. Generic MCP tool arguments keep their existing text-matching behavior.

Built-in rules protect agent control files: `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/`, `.mcp.json`, `.cursor/mcp.json`, `.gemini/settings.json`, `.codex/config.toml`, `.config/opencode/`, `.envrc` and `.git/hooks/`. A recognized file tool that writes, edits, patches, moves, copies to, deletes, links or changes the mode or owner of one of these paths is blocked; a copy is checked on its `destination` argument. Tool names and argument names the built-in rules do not recognize need operator-specific rules. That covers Claude Code's Write, Edit and NotebookEdit through the Pipelock hook, and the file tools of MCP servers behind the Pipelock MCP proxy. Reading these files, and writing files whose names only resemble them (`.claude/settings.json.bak`, `docs/mcp.json`), stays allowed. The `generic-agent` preset keeps its `warn` default for these rules, so it logs matches without blocking them. A refusal under this rule or Destructive File Delete says why and what the agent can do next, in the hooks and in the MCP error message.

These rules check file-tool calls only. A shell command, a script or an interpreter that writes one of these files is not checked by them, and neither are editors that make changes without a Pipelock hook call before the write. To keep a hostile model away from these files, run the agent under `pipelock contain` in an isolated agent-owned clone and bring changes back as a reviewed `git bundle`.
