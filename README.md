# DualGate Lab

**A local-first SQL injection and XSS assessment lab — dual-panel web console, CLI and intentionally vulnerable practice targets in one zero-dependency Node.js project.**

> 本项目是一个面向授权测试与本地练习的轻量安全评估工具：只做**受控的信号检测与修复提示**，不导出数据、不写数据库，也不在浏览器里执行探针。内置靶场故意存在漏洞，仅用于本机教学。

![License: MIT](https://img.shields.io/badge/license-MIT-f5b84b)
![Node.js >= 22.13](https://img.shields.io/badge/node-%3E%3D22.13-5eead4)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-f5b84b)

![DualGate Lab SQL 注入检测台](docs/console-sql.png)

## 功能

| 模块 | 做什么 | 明确的边界 |
| --- | --- | --- |
| **SQL 注入检测** | 对带查询参数的 GET URL 发送基线、错误签名探针和布尔响应差异探针；汇总参数、技术类型、置信度、证据、响应摘录与修复建议 | 不是 sqlmap 替代品：不排序/枚举数据、不跑堆叠查询、不使用延时盲注、不绕过 WAF |
| **XSS 反射检测** | 用唯一标记的探针检查输入是否未转义地出现在 HTML 正文、带引号属性、SVG 与脚本字符串上下文；报告每处未转义的反射上下文 | 只做服务端响应文本对比，不启动无头浏览器、不证明脚本可执行、不检测存储型 XSS、不维护 payload 库 |
| **DOM 静态提示** | 对反射页面做启发式 DOM 提示：仅指出存在 URL source → 危险 sink 的代码模式，单独标注为低置信度 | 静态提示不等同于已确认的 DOM XSS，需要人工复核 |
| **练习靶场** | 内置 5 个本机路由：SQL 易受攻击/安全对照、XSS 易受攻击/安全对照、DOM 提示样本 | `/lab/*` 故意不安全，只绑定回环地址使用 |
| **双通道控制台** | 无构建步骤的原生前端；SQL 琥珀色、XSS 青色两套工作区，带实时扫描日志、状态、报告、复制 JSON 摘要、练习靶场一键填充 | 无账号、无遥测、无外部 CDN、无第三方运行时依赖 |
| **范围与限速** | 默认只允许回环；私网需显式开启；公网 origin 只能通过精确白名单明确放行；元数据/链路本地地址始终拒绝；限制参数数量、请求总数、超时、请求体大小并逐请求限速 | 见 [范围与安全设计](#范围与安全设计) |

项目 **v1.0.0** 使用 Node.js 内置模块（`node:http`、`fetch`、`node:test` 等），`npm install` 不是启动前提。需要 Node.js `>=22.13.0`。

## 快速开始

```bash
git clone https://github.com/<your-account>/dualgate-lab.git
cd dualgate-lab

node --version      # v22.13.0 或更高
npm start           # 等价于 node src/cli.js serve
```

打开 <http://127.0.0.1:5000>：

1. 在左侧选择 **SQL 注入检测** 或 **XSS 检测**。
2. SQL 页面点击「填入易受攻击靶场」，或 XSS 页面点击同名按钮；也可以在 **练习靶场** 里选择安全对照样本。
3. 点击启动按钮，观察右侧终端日志与下方的结构化报告。每次扫描都是新的请求，不保存历史。

想指定端口或监听地址：

```bash
node src/cli.js serve --port 5099
node src/cli.js serve --port 5000 --host 127.0.0.1
```

服务监听地址与扫描目标范围是两件事：即使把控制台绑定到其他网卡，扫描器仍默认只访问回环目标。

## CLI

```text
DualGate Lab 1.0.0 — local SQLi / XSS practice scanner

Usage:
  dualgate serve [--port 5000] [--host 127.0.0.1] [--allow-private]
  dualgate scan-sql <url> [options]
  dualgate scan-xss <url> [options]
  dualgate --help | --version

Options:
  --json                 Print the full machine-readable report
  --cookie <value>       Single-line disposable lab session cookie
  --param <name>         Test only this query parameter (repeatable)
  --allow-private        Explicitly allow RFC 1918 / IPv6 ULA lab targets
  --allowed-origin <url> Explicit exact origin allowlist entry (repeatable)
  --timeout <ms>         Per-request timeout, 200..15000 (default 5000)
  --delay <ms>           Delay between requests, 0..5000 (default 70)
```

示例（先在一个终端运行 `npm start`）：

```bash
# SQL：故意存在注入，返回退出码 1
node src/cli.js scan-sql "http://127.0.0.1:5000/lab/sqli?id=1"

# SQL：参数化查询 + 固定错误响应的安全对照，返回退出码 0
node src/cli.js scan-sql "http://127.0.0.1:5000/lab/sqli-safe?id=1"

# XSS：原样反射易受攻击，返回退出码 1
node src/cli.js scan-xss "http://127.0.0.1:5000/lab/xss?q=hello"

# XSS：HTML 转义的安全对照，返回退出码 0
node src/cli.js scan-xss "http://127.0.0.1:5000/lab/xss-safe?q=hello"

# 机器可读输出，便于接入自己的测试脚本
node src/cli.js scan-xss "http://127.0.0.1:5000/lab/xss?q=hello" --json
```

扫描完成后的退出码：`0` 未发现确认信号，`1` 发现至少一项确认信号，`2` 用法错误、范围拒绝或请求失败。低置信度 DOM 提示单独列出，不改变退出码。`--allow-private` 只放行显式指定的私网实验网段；公网地址默认拒绝，仅 `--allowed-origin` 的精确 origin 可以明确放行，元数据/链路本地地址和带凭据的 URL 始终拒绝。

![DualGate Lab XSS 反射检测台](docs/console-xss.png)

## 内置练习靶场

先运行 `npm start`，再在控制台或 CLI 里使用这些地址：

| 路由 | 预期行为 |
| --- | --- |
| `/lab/sqli?id=1` | 错误型 SQL 注入样本；引号探针后返回数据库错误，布尔探针有响应差异 |
| `/lab/sqli-safe?id=1` | 参数化查询且统一错误响应，不产生错误型或布尔型信号 |
| `/lab/xss?q=hello` | 将 `q` 原样拼入 HTML，反射探针未转义地出现 |
| `/lab/xss-safe?q=hello` | 对 `q` 做 HTML 转义，探针以编码形式返回 |
| `/lab/xss-dom` | 静态响应本身安全，但含 URL fragment → `innerHTML` 的启发式模式；控制台会显示低置信度 DOM 提示 |

靶场不保存用户输入。`/lab/*` 只应在本机回环地址上练习，切勿把带有这些路由的进程暴露到公网或不可信网络。

## HTTP API

控制台使用的接口同样可以直接调用。请求体必须为 `Content-Type: application/json`，大小不超过 16 KiB。

```http
GET /api/health
```

返回版本、运行时、当前扫描范围与靶场路径。

```http
POST /api/sql/scan
Content-Type: application/json

{
  "url": "http://127.0.0.1:5000/lab/sqli?id=1",
  "params": ["id"],
  "cookie": "session=disposable-lab-only"
}
```

```http
POST /api/xss/scan
Content-Type: application/json

{
  "url": "http://127.0.0.1:5000/lab/xss?q=hello",
  "includeDom": true
}
```

- `url` 必填；`params`、`cookie` 可选；XSS 另有 `includeDom`（默认开启）。
- `url` 必须是带查询参数的 HTTP(S) GET 目标。控制台和 CLI 不会替用户补 `http://`，也不跟随到范围外的重定向。
- `cookie` 仅适用于可丢弃的本地实验会话；控制台只把它保留在本次页面内存，不写入本地存储或遥测。
- 方法不匹配返回 `405`，未知路径返回 `404`；范围拒绝、输入错误和请求失败会以 JSON `error.code` / `error.message` 返回。

小型调用示例（服务运行在默认端口时）：

```bash
curl -sS -X POST http://127.0.0.1:5000/api/xss/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"http://127.0.0.1:5000/lab/xss?q=hello","includeDom":false}'
```

## 范围与安全设计

这些限制是产品行为的一部分，不是可选装饰：

- **目标范围**：默认仅 `localhost`、其子域、`127.0.0.0/8`、`::1`。RFC 1918 / IPv6 ULA 私网实验段需由服务启动参数、CLI 的 `--allow-private` 或环境变量 `DUALGATE_ALLOW_PRIVATE=1` 显式开启，且只接受 IP 字面量。公网地址默认拒绝；如需评估自有站点，用可重复的 `--allowed-origin https://your-app.example` 精确加入（协议、主机、端口必须完全一致）。
- **始终拒绝**：链路本地/云元数据地址、带用户名密码等凭据的 URL、非 HTTP(S) 协议；重定向逐跳检查，跨出允许 origin 即停止。
- **只读、非破坏性探测**：仅发送 GET；每轮每个参数至多 15 个探针，默认总请求预算 120、最多 8 个自动发现的参数；请求间隔默认 70 ms、单请求超时默认 5000 ms。响应默认最多读取 1,000,000 字节。
- **不泄露报告中注入的标记**：响应摘录和控制台日志只作为纯文本渲染；报告中的 payload 仅用于说明触发信号的位置。
- **不运行您提供的代码**：XSS 扫描只对比响应字节/文本；项目没有浏览器自动化、OSINT、暴力口令或持久化功能。

如果发现扫描器/服务器本身的问题，请按 [SECURITY.md](SECURITY.md) 私下报告，不要在公开 issue 里附带真实会话或敏感数据。

## 测试

```bash
npm test          # node:test：核心、HTTP 客户端、扫描器、CLI、服务器与内置靶场
npm run smoke     # 启动临时端口，端到端验证易受攻击/安全对照/DOM 提示/范围拒绝
```

当前版本发布前验证结果：**16/16 自动化测试通过**，smoke **7/7 通过**。测试全部在本机回环地址与临时端口上进行，不依赖外部网络或第三方包。GitHub Actions 工作流会对 Node.js 22 与 24 重跑这些检查。

## 项目结构

```text
dualgate-lab/
├─ src/
│  ├─ cli.js              # serve / scan-sql / scan-xss，参数解析、终端报告、退出码
│  ├─ server.js           # 静态控制台 + JSON API + 安全响应头
│  ├─ demo.js             # 故意易受攻击/安全的练习靶场
│  └─ core/
│     ├─ scope.js         # 回环/私网/精确 origin 范围判定
│     ├─ http.js          # 限速、预算、超时、同源重定向与字节上限
│     ├─ scan-sql.js      # 错误签名 + TRUE/FALSE 布尔差异检测
│     └─ scan-xss.js      # 反射上下文探针 + 静态 DOM 低置信度提示
├─ public/                # index.html / app.js / styles.css / favicon.svg
├─ scripts/smoke.mjs      # 无依赖端到端冒烟脚本
├─ test/                  # node:test 单元/集成/CLI 测试
├─ docs/                  # 实际控制台截图
└─ .github/workflows/ci.yml
```

核心扫描 API 可从 `src/core/scan-sql.js` 的 `scanSql` 与 `src/core/scan-xss.js` 的 `scanXss` 导入；返回值均为结构化报告对象。浏览器端不需要打包器，修改 `public/` 后刷新页面即可。

## 贡献

欢迎补充新的**非破坏性检测签名**、提高误报/漏报的回归样本或改进可访问性。请先读 [CONTRIBUTING.md](CONTRIBUTING.md)：新增检测需附带正反例测试，新增靶场路由必须保持本机练习定位。

## License

[MIT](LICENSE) © 2026 YG
