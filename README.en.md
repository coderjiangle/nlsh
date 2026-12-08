# nlsh — Natural Language Shell

[中文](README.md) | English

`nlsh` is a single-binary Go CLI tool that translates natural-language tasks into Linux shell commands via OpenAI-compatible LLM APIs, then performs local static auditing, preview rendering, and explicit user confirmation before execution.

- **Zero-Trust Execution**: Displays the command, explanation, and risk level before running anything; `dangerous` commands ignore `--yes` and require typing full `yes` or `--force`.
- **Privacy by Default**: Sends only your prompt and minimal read-only host metadata (OS, distro/kernel, `$SHELL`, `cwd`, and visible non-hidden directory entry names); never reads or uploads `.env`, file contents, or other environment variables.
- **Low Latency & Static Binary**: No `init()` probing, lazy config and HTTP client initialization, and `CGO_ENABLED=0` static single-binary builds.

## Installation & Build

Requires Go 1.24+:

```bash
git clone https://gitee.com/jiang-le/nlsh.git
cd nlsh
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/nlsh ./cmd/nlsh
sudo install -m 755 ./bin/nlsh /usr/local/bin/nlsh
```

Cross-compile (e.g., building Linux amd64/arm64 from Windows PowerShell):

```powershell
$env:GOOS = 'linux'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
go build -ldflags='-s -w' -o bin/nlsh-linux-amd64 ./cmd/nlsh
```

## Configuration

Precedence (highest to lowest): **CLI Flags** > **Environment Variables** > **Config File** > **Defaults**.

- Config file: `$XDG_CONFIG_HOME/nlsh/config.yaml` (defaults to `~/.config/nlsh/config.yaml`)

```yaml
api_key: "sk-your-api-key"
base_url: "https://api.openai.com/v1" # default
model: "gpt-4o-mini"                  # default
dry_run: false
```

- Environment variables: `NLSH_API_KEY`, `NLSH_BASE_URL`, `NLSH_MODEL`

```bash
export NLSH_API_KEY="sk-your-api-key"
```

## Usage & Flags

```text
nlsh [task description...] [flags]
```

| Flag | Description |
| --- | --- |
| `--model <name>` | Override the LLM model name |
| `--base-url <url>` | Override the API base URL (`http` / `https`) |
| `--dry-run` | Audit and preview only, never execute (overrides `--yes` and `--force`) |
| `--yes` | Skip confirmation for `safe` / `moderate` commands (ignored for `dangerous`) |
| `--force` | Skip confirmation for `dangerous` commands (does not bypass normal confirmation) |
| `-h`, `--help` | Show help |

### Interactive Actions & Examples

- Prompt actions: `[Y/E]` execute, `[C]` copy to clipboard, `[M]` modify manually (discards the old model explanation and re-audits), `[A/n]` abort (empty input or `EOF` never executes).
- `dangerous` commands display a red warning banner, reject `y`/`e`, and require typing full `yes`.

```bash
# Preview only without executing
nlsh --dry-run "find .log files larger than 100MB in the current directory"

# Normal confirmation
nlsh "show disk usage of each subdirectory here"

# Dangerous command: --yes is ignored and full 'yes' is still required
nlsh --yes "delete temporary root directory"
```

## Safety Boundaries

`internal/safety` statically checks commands offline without executing them or expanding runtime variables, catching high-risk patterns (`rm -rf /|~|*`, `--no-preserve-root`, `dd`/`mkfs.*`/`fdisk`/`parted`/`> /dev/sd*`, recursive `chmod`/`chown` on critical system paths, `curl|sh`, fork bombs, `shutdown`/`reboot`/`init 0`, and variants) while issuing conservative warnings for dynamic constructs. Static analysis cannot replace full shell runtime semantics—always review commands before confirming.

## Development & Checks

```bash
make check
# Equivalent: gofmt -s -w . / go build / go test -race -v ./... / go vet ./... / golangci-lint run ./...
```

## License

[MIT License](LICENSE)
