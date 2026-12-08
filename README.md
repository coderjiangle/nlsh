# nlsh — Natural Language Shell

中文 | [English](README.en.md)

`nlsh` 是一个单二进制 Go CLI 工具，通过兼容 OpenAI 协议的 LLM API 将自然语言转换为 Linux Shell 命令，并在本地静态审计、预览确认后执行。

- **零信任执行**：默认展示命令、解释与风险级别，确认后执行；`dangerous` 命令忽略 `--yes`，需输入完整 `yes` 或 `--force`。
- **隐私保护**：仅发送任务描述与最小只读元数据（OS、发行版/内核、`$SHELL`、`cwd` 及可见非隐藏目录项名），不读取或上传 `.env`、文件内容及其他环境变量。
- **低延迟与静态分发**：无 `init()` 探测、配置与 HTTP 客户端懒加载；支持 `CGO_ENABLED=0` 静态单二进制构建。

## 安装与构建

需要 Go 1.24+：

```bash
git clone https://gitee.com/jiang-le/nlsh.git
cd nlsh
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/nlsh ./cmd/nlsh
sudo install -m 755 ./bin/nlsh /usr/local/bin/nlsh
```

交叉编译（例如 Windows PowerShell 构建 Linux amd64/arm64）：

```powershell
$env:GOOS = 'linux'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
go build -ldflags='-s -w' -o bin/nlsh-linux-amd64 ./cmd/nlsh
```

## 配置

优先级从高到低：**CLI 参数** > **环境变量** > **配置文件** > **默认值**。

- 配置文件路径：`$XDG_CONFIG_HOME/nlsh/config.yaml`（默认 `~/.config/nlsh/config.yaml`）

```yaml
api_key: "sk-your-api-key"
base_url: "https://api.openai.com/v1" # 默认值
model: "gpt-4o-mini"                  # 默认值
dry_run: false
```

- 环境变量：`NLSH_API_KEY`、`NLSH_BASE_URL`、`NLSH_MODEL`

```bash
export NLSH_API_KEY="sk-your-api-key"
```

## 用法与参数

```text
nlsh [task description...] [flags]
```

| Flag | 说明 |
| --- | --- |
| `--model <name>` | 覆盖模型名称 |
| `--base-url <url>` | 覆盖服务地址（`http` / `https`） |
| `--dry-run` | 仅预览与审计，绝不执行（优先于 `--yes` / `--force`） |
| `--yes` | 跳过 `safe` / `moderate` 确认（对 `dangerous` 无效） |
| `--force` | 跳过 `dangerous` 确认（不替代普通确认） |
| `-h`, `--help` | 显示帮助 |

### 交互操作与示例

- 预览提示操作：`[Y/E]` 执行、`[C]` 复制到剪贴板、`[M]` 手动修改（丢弃原解释并重新审计）、`[A/n]` 取消（空输入或 `EOF` 均不执行）。
- `dangerous` 命令会展示红色高危横幅，拒绝 `y`/`e`，必须输入完整 `yes`。

```bash
# 只预览不执行
nlsh --dry-run "查找当前目录下大于 100MB 的 .log 文件"

# 普通确认执行
nlsh "统计当前目录各子文件夹磁盘占用"

# 危险命令：即使传入 --yes，仍会强制要求输入完整 yes
nlsh --yes "删除临时根目录"
```

## 安全与边界

`internal/safety` 在不执行命令、不展开运行时变量且不联网的前提下，对常见高危模式（`rm -rf /|~|*`、`--no-preserve-root`、`dd`/`mkfs.*`/`fdisk`/`parted`/`> /dev/sd*`、关键路径递归 `chmod`/`chown`、`curl|sh`、Fork 炸弹、`shutdown`/`reboot`/`init 0` 等）及其变形进行静态拦截，并对动态构造给出保守警告。静态审计无法替代完整的 Shell 运行时语义分析，执行前仍需自行核验。

## 开发与检查

```bash
make check
# 等效：gofmt -s -w . / go build / go test -race -v ./... / go vet ./... / golangci-lint run ./...
```

## 开源协议

[MIT License](LICENSE)
