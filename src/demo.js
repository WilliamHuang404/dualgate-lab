import { DatabaseSync } from 'node:sqlite';

/**
 * INTENTIONALLY VULNERABLE TEACHING TARGETS.
 * These routes exist only so the scanner can be demonstrated offline against
 * a real database error, a boolean response oracle, and raw HTML reflection.
 * Never mount this handler on a public or untrusted interface.
 */
const db = new DatabaseSync(':memory:');
db.exec(`
  CREATE TABLE accounts (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    role TEXT NOT NULL
  );
`);
const insert = db.prepare('INSERT INTO accounts (id, username, role) VALUES (?, ?, ?)');
for (const row of [
  [1, 'alice', 'analyst'],
  [2, 'bob', 'auditor'],
  [3, 'carol', 'viewer'],
]) insert.run(...row);

const escapeHtml = (value) => String(value).replace(/[&<>"']/g, (char) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[char]));

const page = (title, body, extraHead = '') => `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
${extraHead}
<style>
  :root { color-scheme: dark; font-family: ui-monospace, "Cascadia Code", Consolas, monospace; }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; color: #dbe7e6; background: radial-gradient(circle at 15% 0%, #17343a 0, transparent 40%), #090d12; }
  main { width: min(820px, 92vw); margin: 0 auto; padding: 46px 0 72px; }
  .tag { display: inline-block; padding: 5px 10px; border: 1px solid #ffb84d66; border-radius: 3px; color: #ffcf86; background: #ffb84d12; font-size: 12px; letter-spacing: .1em; }
  h1 { margin: 20px 0 10px; font-size: clamp(28px, 5vw, 44px); letter-spacing: -.03em; }
  p { line-height: 1.75; color: #9eb1b8; }
  a { color: #6ee7d8; text-decoration: none; }
  a:hover { text-decoration: underline; }
  .panel { margin-top: 26px; padding: 24px; background: #0e151de8; border: 1px solid #263746; border-radius: 12px; box-shadow: 0 24px 70px #0008; }
  .result { margin-top: 18px; padding: 16px; border-left: 3px solid #5da9ff; background: #081018; color: #d8ecff; white-space: pre-wrap; overflow-wrap: anywhere; min-height: 50px; }
  form { display: flex; gap: 10px; margin-top: 18px; }
  input { flex: 1; min-width: 0; padding: 12px 14px; color: #e9f3f4; background: #091118; border: 1px solid #2b4050; border-radius: 6px; font: inherit; }
  input:focus { outline: 2px solid #38bdf866; outline-offset: 2px; }
  button, .back { display: inline-flex; align-items: center; padding: 11px 16px; font: inherit; color: #051014; background: #62e6d2; border: 0; border-radius: 6px; cursor: pointer; font-weight: 700; }
  .back { margin-top: 24px; }
  .hint { font-size: 13px; color: #7f95a0; margin-top: 22px; }
  .role { color: #ffce7a; }
</style>
</head>
<body><main><span class="tag">INTENTIONALLY INSECURE · LOCAL DEMO ONLY</span>${body}</main></body>
</html>`;

function send(res, status, body, type = 'text/html; charset=utf-8') {
  res.writeHead(status, {
    'content-type': type,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

function labIndex() {
  return page('DualGate Lab · 靶场首页', `
    <h1>练习靶场 <span class="role">/ 故意留下漏洞</span></h1>
    <p>这些路由由本机服务内存中的教学数据驱动，只用于验证 DualGate 扫描器和学习修复方法。请勿把靶场暴露到公网。</p>
    <div class="panel">
      <p><a href="/lab/sqli?id=1">01 /lab/sqli?id=1</a> — 字符串拼接 SQL，真实 SQLite 报错与布尔差异。</p>
      <p><a href="/lab/sqli-safe?id=1">01F /lab/sqli-safe?id=1</a> — 参数化查询修复版，扫描结果应为未检出。</p>
      <p><a href="/lab/xss?q=hello">02 /lab/xss?q=hello</a> — 未转义反射，含可执行标记的探针会原样回到响应里。</p>
      <p><a href="/lab/xss-safe?q=hello">02F /lab/xss-safe?q=hello</a> — HTML 上下文转义修复版，扫描结果应为未检出。</p>
      <p><a href="/lab/xss-dom#hello">03 /lab/xss-dom#hello</a> — 仅提供 DOM 静态启发式示例，不发送浏览器执行。</p>
    </div>
    <a class="back" href="/">← 返回扫描控制台</a>
  `);
}

function sqliPage(rawId, safe) {
  const label = safe ? '参数化查询 / 安全对照' : '字符串拼接 / 故意易受攻击';
  let result;
  let status = 200;
  try {
    const row = safe
      // SAFE: request data is bound separately from SQL syntax.
      ? db.prepare('SELECT id, username, role FROM accounts WHERE id = ?').get(rawId)
      // VULNERABLE BY DESIGN: raw request data becomes SQL syntax.
      : db.prepare(`SELECT id, username, role FROM accounts WHERE id = ${rawId}`).get();
    result = row
      ? `Account: ${row.username} | Role: ${row.role} | ID: ${row.id}`
      : 'No account found for that id.';
  } catch (error) {
    if (safe) {
      result = 'No account found for that id.';
    } else {
      status = 500;
      // VULNERABLE BY DESIGN: database error text is disclosed.
      result = `Demo SQL error: ${error.message}`;
    }
  }
  return {
    status,
    html: page(`SQLi Lab · ${safe ? 'Safe' : 'Vulnerable'}`, `
      <h1>SQL 查询实验 <span class="role">/ ${label}</span></h1>
      <p>用 <code>id</code> 查询教学账户。此页面的响应由本机内存 SQLite 实时生成。</p>
      <form method="get" action="${safe ? '/lab/sqli-safe' : '/lab/sqli'}">
        <input name="id" value="${escapeHtml(rawId)}" aria-label="Account ID" maxlength="200">
        <button type="submit">Query</button>
      </form>
      <div class="result">${escapeHtml(result)}</div>
      <p class="hint">${safe ? '这里使用 ? 占位符绑定值，注入尝试只会被当作普通 ID。' : '此页面是漏洞样本，不是扫描器的一部分。请只用 DualGate 指向本机靶场。'}</p>
      <a class="back" href="/">← 返回扫描控制台</a>
    `),
  };
}

export function handleDemo(req, res, url) {
  if (!url.pathname.startsWith('/lab')) return false;
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    send(res, 405, 'Method Not Allowed', 'text/plain; charset=utf-8');
    return true;
  }
  const finish = (status, html, type) => {
    if (req.method === 'HEAD') {
      res.writeHead(status, { 'content-type': type ?? 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      res.end();
    } else send(res, status, html, type);
  };

  if (url.pathname === '/lab' || url.pathname === '/lab/') {
    finish(200, labIndex());
    return true;
  }

  if (url.pathname === '/lab/sqli' || url.pathname === '/lab/sqli-safe') {
    const safe = url.pathname.endsWith('-safe');
    const rawId = url.searchParams.get('id') ?? '1';
    if (rawId.length > 200) {
      finish(414, 'id is too long for the demo.', 'text/plain; charset=utf-8');
      return true;
    }
    const { status, html } = sqliPage(rawId, safe);
    finish(status, html);
    return true;
  }

  if (url.pathname === '/lab/xss' || url.pathname === '/lab/xss-safe') {
    const safe = url.pathname.endsWith('-safe');
    const q = url.searchParams.get('q') ?? 'hello';
    if (q.length > 1500) {
      finish(414, 'q is too long for the demo.', 'text/plain; charset=utf-8');
      return true;
    }
    const rendered = safe ? escapeHtml(q) : q; // VULNERABLE BY DESIGN on the non-safe route.
    const html = page(`XSS Lab · ${safe ? 'Safe' : 'Vulnerable'}`, `
      <h1>反射型输出实验 <span class="role">/ ${safe ? 'HTML 转义 / 安全对照' : '原样拼接 / 故意易受攻击'}</span></h1>
      <p>查询词会被回显在下方结果面板。扫描器只检查响应文本，不打开浏览器、不执行其中的脚本。</p>
      <form method="get" action="${safe ? '/lab/xss-safe' : '/lab/xss'}">
        <input name="q" value="${escapeHtml(q)}" aria-label="Reflection input" maxlength="1500">
        <button type="submit">Reflect</button>
      </form>
      <div class="result">${rendered}</div>
      <p class="hint">${safe ? '这里按 HTML 上下文转义，&lt;、&gt;、引号都会变成字符实体。' : '此页故意不转义回显。不要直接打开带攻击载荷的结果 URL；让本机扫描器安全地检查它。'}</p>
      <a class="back" href="/">← 返回扫描控制台</a>
    `);
    finish(200, html);
    return true;
  }

  if (url.pathname === '/lab/xss-dom') {
    const html = page('XSS Lab · DOM heuristic demo', `
      <h1>DOM 风险对照 <span class="role">/ 静态启发式示例</span></h1>
      <p>下面的内联脚本把地址栏片段写入 <code>innerHTML</code>。它只用于展示扫描器如何发现 source → sink 模式。</p>
      <div class="panel">
        <div id="dom-output" class="result">在地址后加 #一些文字 再回车。</div>
      </div>
      <p class="hint">扫描器只读取 HTML 并标记风险点，不会把地址片段作为脚本执行。</p>
      <a class="back" href="/">← 返回扫描控制台</a>
    `, `<script>
      // DOM LAB ONLY: untrusted URL fragment intentionally reaches a dangerous sink.
      const fragment = decodeURIComponent(location.hash.slice(1));
      if (fragment) {
        const output = document.querySelector('#dom-output');
        output.innerHTML = fragment;
      }
    </script>`);
    finish(200, html);
    return true;
  }

  finish(404, page('404 · DualGate Lab', '<h1>404 <span class="role">/ 靶场路由不存在</span></h1><p>返回靶场首页查看全部练习。</p><a class="back" href="/lab">← 靶场首页</a>'));
  return true;
}
