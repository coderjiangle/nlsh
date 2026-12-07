# nlsh — Natural Language Shell

`nlsh` 是一个用 Go 编写的单二进制 CLI 工具，通过兼容 OpenAI 协议的 LLM API 将自然语言任务转换为 Linux Shell 命令，并在本地静态安全审计、预览展示与用户确认后执行。

## 核心特性

- **零信任执行**：默认展示命令、解释、风险分级与警告，取得明确确认后才执行。
- **纵深静态审计**：无论模型自评结果如何，`internal/safety` 都会在本地进行离线静态分析；命中高危规则时强制升级为 `dangerous`。
- **隐私边界保护**：仅向模型发送任务描述与允许的最小只读系统元数据（OS、发行版/内核、`$SHELL`、`cwd` 以及当前层非隐藏目录项名称）；绝不发送 `.env`、文件内容或未授权环境变量值。
- **懒加载与低依赖**：帮助路径不加载业务配置、不探测主机、不初始化 HTTP 客户端。

## 安装与构建

- Go 1.24 或更高版本。
- Linux 构建目标不依赖 C 工具链；竞态测试需要启用 CGO 并配置支持的 C 编译器。
- [golangci-lint v2](https://golangci-lint.run/docs/welcome/install/local/)，使用支持当前 Go 工具链的版本。
- Makefile 需要 GNU Make 和 POSIX Shell；Windows PowerShell 可使用下方等效命令。

当前直接运行时依赖为 [Cobra](https://github.com/spf13/cobra)、[Lipgloss](https://github.com/charmbracelet/lipgloss) 与 [yaml.v3](https://gopkg.in/yaml.v3)。

### Linux 安装与构建

```bash
git clone <repo-url>
cd nlsh
go mod download
make build
# 可选：安装到 PATH
install -m 755 ./bin/nlsh /usr/local/bin/nlsh
```

静态单二进制等效构建命令：

```bash
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/nlsh ./cmd/nlsh
```

## 配置与优先级

配置加载按优先级从高到低覆盖（未显式设置的 Flag 不会覆盖已有配置）：

1. **命令行参数**：`--model`、`--base-url`、`--dry-run`
2. **环境变量**：`NLSH_API_KEY`、`NLSH_BASE_URL`、`NLSH_MODEL`
3. **配置文件**：`$XDG_CONFIG_HOME/nlsh/config.yaml`（若未设置 `XDG_CONFIG_HOME`，回退到 `~/.config/nlsh/config.yaml`）
4. **默认值**（仅补全未设置项）：`base_url` 默认 `https://api.openai.com/v1`，`model` 默认 `gpt-4o-mini`

配置文件示例（`~/.config/nlsh/config.yaml`）：

```yaml
api_key: "sk-your-api-key"
base_url: "https://api.openai.com/v1"
model: "gpt-4o-mini"
dry_run: false
```

环境变量示例：

```bash
export NLSH_API_KEY="sk-your-api-key"
export NLSH_BASE_URL="https://api.openai.com/v1"
export NLSH_MODEL="gpt-4o-mini"
```

## CLI 用法与 Flag 说明

```text
nlsh [task description...] [flags]
```

不传任何参数或传入 `-h` / `--help` 时展示帮助信息，退出码为 `0`（不校验配置与密钥）。传入空空白任务、仅有 Flag 而无任务描述或未知 Flag 时返回错误，退出码为 `1`。

| Flag               | 说明                                                               |
| ------------------ | ------------------------------------------------------------------ |
| `--model <name>`   | 覆盖模型名称（优先于 `NLSH_MODEL` 与配置文件）                     |
| `--base-url <url>` | 覆盖兼容 OpenAI 的服务地址（`http` 或 `https`）                    |
| `--dry-run`        | 只生成、审计并展示预览，绝不执行（优先于 `--yes` 和 `--force`）    |
| `--yes`            | 跳过 `safe` / `moderate` 命令的交互确认；对 `dangerous` 无效       |
| `--force`          | 跳过 `dangerous` 命令的确认；不替代 `safe` / `moderate` 的普通确认 |
| `-h`, `--help`     | 显示帮助信息                                                       |

## 确认语义与使用示例

在交互式预览界面中支持以下操作：

- `[E]` / `[Y]`：执行命令（`safe` / `moderate` 接受 `y`、`yes`、`e`、`exec`、`execute`；空输入、`n`、`a` 或 `EOF` 均不执行）
- `[C]`：复制到系统剪贴板（Linux 依赖 `wl-copy`、`xclip` 或 `xsel`；工具缺失或无图形会话时报告原因，不静默失败）
- `[M]`：手动修改命令（修改后立即丢弃原模型解释，重新执行静态安全审计并按新风险重新预览确认）
- `[A]`：取消并退出（不执行）

对于 **`dangerous`** 命令：

- 终端展示醒目红色高危警告横幅（无颜色终端仍保留完整文字告警）。
- **忽略 `--yes`**，必须手动输入完整小写 `yes` 或显式传入 `--force` 方可执行。

### 1. 只预览模式（`--dry-run`）

```bash
nlsh --dry-run "查找当前目录下超过 100MB 的 .log 文件"
# 即使同时传入 --yes / --force，--dry-run 仍只展示预览，不会执行
nlsh --dry-run --yes "清理构建目录"
```

### 2. 普通确认示例（`safe` / `moderate`）

```bash
nlsh "统计当前目录各子文件夹磁盘占用"
# 终端展示命令、解释、风险等级后提示：
# Action [Y/n | (E)xecute / (C)opy / (M)odify / (A)bort]: y
```

### 3. 危险命令确认示例（`dangerous`）

```bash
nlsh --yes "清空根目录测试"
# 若生成或审计命中高危规则（例如 rm -rf /），会忽略 --yes 并展示：
# DANGEROUS COMMAND WARNING: HIGH RISK - REVIEW CAREFULLY BEFORE EXECUTION
# Action [type 'yes' to execute / (C)opy / (M)odify / (A)bort]:
# 输入 y 会被拒绝，必须输入完整 yes（或显式使用 --force）才执行
```

## 数据发送范围与安全审计边界

### 发送给 LLM 的数据范围

- **允许发送**：用户输入的自然语言任务、操作系统类型（`os`）、发行版与内核版本（`distro`/`kernel`，不可用时降级省略）、`$SHELL` 路径、当前工作目录路径（`cwd`）以及当前目录可见的非隐藏条目名称列表（受数量与字节上限约束）。
- **严格禁止**：绝不读取或上传 `.env`、SSH 密钥、普通文件内容或 `NLSH_API_KEY` 等未授权环境变量的值。

### 静态安全审计边界

`internal/safety` 在不执行命令、不展开运行时环境变量、不解析远程内容且不发起网络请求的前提下，对命令字符串做静态词法分析与纵深规则审计，最终风险取模型评级与本地评级中的较高者。

静态审计不能替代完整的 Shell 运行时语义分析，也不保证绝对安全：例如依赖运行时变量值、未定外部脚本或复杂间接求值的命令无法在执行前完全判定，审计器会对此类动态构造给出保守警告与升级提示，仍需用户在确认阶段自行核验命令含义与影响范围。

## 项目结构

```text
cmd/nlsh/main.go          程序入口、终端流与信号上下文注入、子进程退出码透传
internal/cli/            Cobra 根命令、Flag 解析、消费方接口与全流程串联
internal/command/        内部共享的请求、生成结果与风险类型
internal/config/         YAML 配置、环境变量与显式覆盖加载及校验
internal/executor/       Lipgloss 预览渲染、交互确认护栏、剪贴板与子进程执行器
internal/llm/            Prompt 构建、严格 JSON 解析与标准库 HTTP/SSE 客户端
internal/safety/         离线静态 Shell 词法分词与高危命令审计器
internal/sysctx/         只读主机元数据与可见目录项采集器
.golangci.yml            golangci-lint v2 配置
Makefile                 Linux / POSIX Shell 构建与检查入口
DEVELOPMENT_PLAN.md      分阶段开发任务及验收标准
```

## 格式化、测试与检查

```bash
make check
```

或按顺序运行：

```bash
gofmt -s -w .
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/nlsh ./cmd/nlsh
CGO_ENABLED=1 go test -race -v ./...
go vet ./...
golangci-lint run ./...
```

单元测试使用内存输入输出、替身服务与受控子进程替身，不访问真实外部 HTTP 服务，也不在宿主机执行产生副作用的真实 Shell 命令。

## Windows PowerShell 开发

```powershell
go mod download
gofmt -s -w .
$env:CGO_ENABLED = '0'
go build -ldflags='-s -w' -o bin/nlsh.exe ./cmd/nlsh
.\bin\nlsh.exe --help
go test -v ./...
go vet ./...
golangci-lint run ./...
```

竞态测试需要在当前终端配置受 Go 支持的 C 编译器（例如将 `bin/tools/w64devkit/bin` 加入 `PATH`，并设置 `CC=gcc.exe`）：

```powershell
$env:CGO_ENABLED = '1'
go test -race -v ./...
```

从 Windows 交叉构建 Linux 单二进制时，将目标环境变量限制在构建过程并于结束后恢复：

```powershell
$previousGOOS = $env:GOOS
$previousGOARCH = $env:GOARCH
$previousCGO = $env:CGO_ENABLED
try {
    $env:GOOS = 'linux'
    $env:GOARCH = 'amd64' # arm64 目标改为 arm64
    $env:CGO_ENABLED = '0'
    go build -ldflags='-s -w' -o bin/nlsh-linux-amd64 ./cmd/nlsh
} finally {
    $env:GOOS = $previousGOOS
    $env:GOARCH = $previousGOARCH
    $env:CGO_ENABLED = $previousCGO
}
```

Linux 二进制已在 WSL2 Ubuntu 26.04.1 LTS（`x86_64`）完成静态链接检查、冷启动性能测试（`--help` p95 `2.68ms`，发起网络前本地开销 p95 `3.53ms`）及只读/取消冒烟验证；`linux/arm64` 实机运行仍需在 ARM64 Linux 环境补充验证。
