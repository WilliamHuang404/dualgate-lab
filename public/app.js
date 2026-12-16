/* DualGate Lab — progressive enhancement for the local-only console.
 * All server data is rendered with DOM text nodes (never HTML interpolation).
 * Cookies stay in form memory for one request and are never persisted. */
(() => {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const ORIGIN = window.location.origin;
  const VIEW_INFO = {
    sql: 'SQL RECON',
    xss: 'XSS RECON',
    labs: 'PRACTICE RANGE',
    about: 'SCOPE & ARCHITECTURE',
  };
  const KIND_INFO = {
    sql: {
      title: 'SQL 注入检测',
      endpoint: '/api/sql/scan',
      demo: '/lab/sqli?id=1',
      buttonLabel: '启动 SQL 注入检测',
      runLabel: '正在探测查询参数…',
      startMessage: 'Loading SQL probes — GET only · bounded requests · loopback default',
      findingMessage: (n) => `检测完成：发现 ${n} 项高置信度信号。请查看下方证据与修复建议。`,
      cleanMessage: '检测完成：本轮 error-based / boolean-based 探针未发现注入信号。',
    },
    xss: {
      title: 'XSS 检测',
      endpoint: '/api/xss/scan',
      demo: '/lab/xss?q=hello',
      buttonLabel: '启动 XSS 检测',
      runLabel: '正在检查反射上下文…',
      startMessage: 'Loading XSS probes — inert response checks · no browser launched',
      findingMessage: (n) => `检测完成：发现 ${n} 处未转义的可执行上下文。请查看下方证据与修复建议。`,
      cleanMessage: '检测完成：本轮未发现原样回显的可执行探针。请同时查看提示与说明。',
    },
  };

  const state = {
    reports: { sql: null, xss: null },
    busy: { sql: false, xss: false },
    toastTimer: null,
  };

  /* ---------- Safe DOM helpers ---------- */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function append(parent, ...children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      parent.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return parent;
  }

  function clear(node) {
    node.replaceChildren();
  }

  function toast(message, isError = false) {
    const box = $('#toast');
    if (!box) return;
    box.textContent = message;
    box.classList.toggle('error', Boolean(isError));
    box.classList.add('show');
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => box.classList.remove('show'), 3000);
  }

  /* ---------- Views ---------- */
  function setView(view, { syncHash = true } = {}) {
    if (!Object.prototype.hasOwnProperty.call(VIEW_INFO, view)) view = 'sql';
    for (const button of $$('.nav-item')) {
      const active = button.dataset.view === view;
      button.classList.toggle('active', active);
      if (active) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    }
    for (const section of $$('.view')) {
      const active = section.id === `view-${view}`;
      section.classList.toggle('active', active);
      section.hidden = !active;
    }
    const crumb = $('#crumb');
    if (crumb) crumb.textContent = VIEW_INFO[view];
    if (syncHash) history.replaceState(null, '', `#${view}`);
  }

  function viewFromHash() {
    const name = window.location.hash.replace(/^#/, '').toLowerCase();
    if (Object.prototype.hasOwnProperty.call(VIEW_INFO, name)) setView(name, { syncHash: false });
  }

  /* ---------- Terminal ---------- */
  function terminalReset(kind) {
    const log = $(`#${kind}-log`);
    if (!log) return;
    clear(log);
    const welcome = el('div', 'term-welcome');
    append(welcome, el('span', 'prompt', 'dualgate@local'), ' : ', el('span', 'welcome-brand', kind === 'sql' ? '~/sql-recon' : '~/xss-recon'), ' $ ');
    append(welcome, el('span', 'term-muted', kind === 'sql' ? './scan --engine error,boolean --method GET' : './scan --engine reflected,dom-hints --method GET'));
    const welcome2 = el('div', 'term-welcome');
    const ready = el('span', 'term-muted', kind === 'sql'
      ? '# 等待目标 URL。探针只观察数据库报错与真假响应差异。'
      : '# 等待目标 URL。只比较响应文本，不打开浏览器、不执行探针。');
    append(welcome2, ready);
    append(log, welcome, welcome2);
  }

  function logLine(kind, { label = '', url = '', status = '', statusClass = '', tone = 'accent', message = '' }) {
    const log = $(`#${kind}-log`);
    if (!log) return;
    const line = el('div', 'log-line');
    const tag = el('span', 'log-tag', `[${label}]`);
    if (tone === 'muted') tag.style.color = '#7a90a9';
    if (tone === 'bad') tag.style.color = 'var(--danger)';
    if (tone === 'ok') tag.style.color = 'var(--safe)';
    append(line, tag);
    if (url) append(line, ' ', el('span', 'log-url', url));
    if (status) append(line, ' ', el('span', `log-status ${statusClass}`, status));
    if (message) append(line, el('div', 'log-msg', message));
    append(log, line);
    log.scrollTop = log.scrollHeight;
  }

  function setStatus(kind, tone, label) {
    const pill = $(`#${kind}-status`);
    if (!pill) return;
    pill.className = `status-pill ${tone}`;
    const text = $('b', pill);
    if (text) text.textContent = label;
  }

  /* ---------- Probe requests ---------- */
  async function requestScan(kind, url, cookie) {
    const payload = { url };
    if (cookie.trim()) payload.cookie = cookie.trim();
    if (kind === 'xss') {
      const domBox = $('#xss-dom');
      payload.includeDom = Boolean(domBox && domBox.checked);
    }
    const response = await fetch(KIND_INFO[kind].endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(payload),
      credentials: 'same-origin',
    });
    let data = null;
    const text = await response.text();
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    if (!response.ok) {
      const detail = data && data.error && data.error.message ? data.error.message : `HTTP ${response.status}`;
      const error = new Error(detail);
      error.code = data && data.error ? data.error.code : `HTTP_${response.status}`;
      throw error;
    }
    if (!data || typeof data !== 'object') throw new Error('服务端返回了无法识别的响应。');
    return data;
  }

  function traceTone(status) {
    if (status >= 400) return 'bad';
    if (status >= 300) return 'warn';
    return 'ok';
  }

  function renderTrace(kind, report) {
    for (const item of report.trace || []) {
      logLine(kind, {
        label: item.label,
        url: item.url,
        status: `${item.status} · ${item.durationMs} ms`,
        statusClass: traceTone(item.status),
      });
    }
  }

  /* ---------- Report rendering ---------- */
  function addMetrics(root, report) {
    const grid = el('div', 'metrics-grid');
    const cells = [
      ['REQUEST COUNT', String(report.requestCount ?? 0), 'GET'],
      ['DURATION', String(report.durationMs ?? 0), 'ms'],
      ['VERDICT', report.verdict === 'vulnerable' ? 'VULNERABLE' : 'NOT DETECTED', ''],
    ];
    for (const [label, value, unit] of cells) {
      const metric = el('div', 'metric');
      const strong = el('b', '', value);
      if (unit) append(strong, ' ', el('small', '', unit));
      append(metric, el('small', '', label), strong);
      append(grid, metric);
    }
    append(root, grid);
  }

  function addFinding(root, finding) {
    const card = el('article', 'finding alert');
    const header = el('div', 'finding-head');
    append(header, el('span', 'finding-id', finding.id), el('span', 'finding-title', finding.title));
    append(card, header);

    const meta = el('div', 'finding-meta');
    const hot = el('span', 'hot', `confidence: ${finding.confidence || 'unknown'}`);
    append(meta, el('span', '', `parameter: ${finding.parameter ?? 'n/a'}`), el('span', '', `technique: ${finding.technique ?? 'n/a'}`), hot);
    if (finding.category === 'sqli') {
      const ev = finding.evidence || {};
      if (finding.technique === 'error-based') {
        append(meta, el('span', 'hot', `HTTP ${ev.baselineStatus ?? '—'} → ${ev.probeStatus ?? '—'}`));
      } else {
        append(meta, el('span', 'hot', `TRUE ${ev.truthyStatus ?? '—'} / FALSE ${ev.falsyStatus ?? '—'}`));
      }
    }
    append(card, meta);

    if (finding.payload) {
      const row = el('div', 'payload-row');
      append(row, el('label', '', finding.category === 'sqli' ? 'PROBE PAYLOAD · 仅用于确认注入信号，不导出数据' : 'PROBE PAYLOAD · 固定测试探针，不是完整利用载荷'), el('code', 'payload-code', finding.payload));
      append(card, row);
    }

    if (Array.isArray(finding.variants) && finding.variants.length) {
      const list = el('div', 'variant-list');
      for (const variant of finding.variants) {
        const box = el('div', 'variant');
        append(box, el('b', '', `${variant.variant} · ${variant.context}`), el('code', '', variant.payload));
        append(list, box);
      }
      append(card, list);
    }

    if (finding.evidence && finding.evidence.excerpt) {
      append(card, el('div', 'evidence-label', 'RESPONSE EXCERPT · 仅展示响应文本摘录，不执行其中的标记'), el('code', 'evidence-code', finding.evidence.excerpt));
    }

    if (finding.remediation) {
      const fix = el('div', 'remediation');
      append(fix, el('b', '', 'FIX'), el('span', '', finding.remediation));
      append(card, fix);
    }
    append(root, card);
  }

  function addDomHints(root, hints) {
    if (!Array.isArray(hints) || !hints.length) return;
    const list = el('div', 'dom-hints');
    for (const hint of hints.slice(0, 8)) {
      const box = el('div', 'dom-hint');
      const head = el('div', 'dom-hint-head');
      append(head, el('span', '', hint.source), '→', el('b', '', hint.sink), el('em', '', '低置信度 · 静态提示'));
      append(box, head, el('code', '', hint.excerpt));
      append(box, el('p', '', '只发现 URL source 流向危险 sink 的静态模式；未启动浏览器，也未确认执行。请在隔离靶场人工复核。'));
      append(list, box);
    }
    append(root, list);
  }

  function addNotes(root, notes) {
    if (!Array.isArray(notes) || !notes.length) return;
    const list = el('ul', 'notes-list');
    for (const note of notes) append(list, el('li', '', note));
    append(root, list);
  }

  function renderReport(kind, report) {
    const root = $(`#${kind}-result`);
    if (!root) return;
    clear(root);
    const vulnerable = report.verdict === 'vulnerable';
    const count = Array.isArray(report.findings) ? report.findings.length : 0;
    const hintCount = Array.isArray(report.domHints) ? report.domHints.length : 0;

    const banner = el('div', `report-banner ${vulnerable ? 'vulnerable' : 'clean'}`);
    const mark = el('span', 'banner-mark', vulnerable ? '!' : '✓');
    const text = el('div', 'banner-text');
    let title;
    if (vulnerable) {
      title = kind === 'sql' ? '检测到 SQL 注入信号' : '检测到未转义反射（疑似 XSS）';
    } else {
      title = kind === 'sql' ? '未检出 SQL 注入信号' : (hintCount ? '未检出反射型 XSS · 存在 DOM 提示' : '未检出反射型 XSS 信号');
    }
    const subtitle = vulnerable
      ? `${count} finding${count === 1 ? '' : 's'} · 高置信度探针信号 · 仍需结合上下文复核`
      : `not_detected · 本轮有界探针无确认发现${hintCount ? ` · ${hintCount} 条低置信度提示` : ''}`;
    append(text, el('b', '', title), el('small', '', subtitle));
    const copy = el('button', 'banner-copy', '复制摘要');
    copy.type = 'button';
    copy.setAttribute('aria-label', '复制本次扫描摘要');
    copy.addEventListener('click', () => copySummary(kind, copy));
    append(banner, mark, text, copy);
    append(root, banner);
    addMetrics(root, report);

    if (kind === 'xss') addDomHints(root, report.domHints);
    for (const finding of report.findings || []) addFinding(root, finding);
    if (!vulnerable && count === 0) {
      const calm = el('div', 'finding');
      const header = el('div', 'finding-head');
      append(header, el('span', 'finding-id', kind === 'sql' ? 'SQLI-00' : 'XSS-00'), el('span', 'finding-title', '没有确认发现 — 这不等于目标绝对安全'));
      append(calm, header);
      const message = kind === 'sql'
        ? '本次只测试了错误特征与布尔响应差异，且只观察 GET 查询参数。时间盲注、堆叠查询、其他上下文或业务逻辑不在本工具的检测范围；请结合人工审计。'
        : '本次只对 GET 查询参数发送了固定的反射探针。存储型 XSS、浏览器 DOM 实际执行、经过变形或编码的输出不在确认范围；DOM 区域仅是静态启发式。';
      const row = el('div', 'payload-row');
      append(row, el('label', '', 'SCOPE NOTE'), el('code', 'evidence-code', message));
      append(calm, row);
      append(root, calm);
    }
    addNotes(root, report.notes);
  }

  function renderFailure(kind, error) {
    const root = $(`#${kind}-result`);
    if (!root) return;
    clear(root);
    const banner = el('div', 'report-banner vulnerable');
    append(banner, el('span', 'banner-mark', '×'));
    const text = el('div', 'banner-text');
    append(text, el('b', '', '本轮扫描未完成'), el('small', '', error.code ? `${error.code} · ${error.message}` : error.message));
    append(banner, text);
    append(root, banner);
  }

  /* ---------- Copy a safe, compact report summary ---------- */
  async function copySummary(kind, button) {
    const report = state.reports[kind];
    if (!report) return;
    const summary = {
      tool: 'DualGate Lab',
      kind: report.kind,
      scanId: report.scanId,
      target: report.target,
      verdict: report.verdict,
      requestCount: report.requestCount,
      durationMs: report.durationMs,
      findings: (report.findings || []).map((finding) => ({
        id: finding.id,
        category: finding.category,
        parameter: finding.parameter,
        technique: finding.technique,
        confidence: finding.confidence,
        title: finding.title,
        payload: finding.payload,
      })),
      domHints: (report.domHints || []).map((hint) => ({ source: hint.source, sink: hint.sink, confidence: hint.confidence })),
    };
    const text = JSON.stringify(summary, null, 2);
    let copied = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        copied = true;
      }
    } catch { copied = false; }
    if (!copied) {
      const area = el('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.append(area);
      area.select();
      try { copied = document.execCommand('copy'); } catch { copied = false; }
      area.remove();
    }
    toast(copied ? '已复制扫描摘要 JSON（不包含 Cookie 或原始响应全文）。' : '复制流程未成功；请手动选择日志文本。', !copied);
    if (button) {
      const original = button.textContent;
      button.textContent = copied ? '已复制 ✓' : '复制未成功';
      setTimeout(() => { button.textContent = original; }, 1800);
    }
  }

  /* ---------- Scan lifecycle ---------- */
  async function runScan(kind) {
    if (state.busy[kind]) return;
    const info = KIND_INFO[kind];
    const form = $(`#${kind}-form`);
    const urlInput = $(`#${kind}-url`);
    const cookieInput = $(`#${kind}-cookie`);
    const button = $(`#${kind}-submit`);
    const label = $('.btn-label', button);
    const resultRoot = $(`#${kind}-result`);
    const raw = urlInput.value.trim();

    if (!raw) {
      setStatus(kind, 'error', '缺少目标');
      toast('请先填写本地靶场的完整 URL，例如 http://127.0.0.1:5000/lab/…', true);
      urlInput.focus();
      return;
    }
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new Error('protocol');
    } catch {
      setStatus(kind, 'error', 'URL 无效');
      toast('目标需要是完整的 http:// 或 https:// URL。', true);
      urlInput.focus();
      return;
    }

    state.busy[kind] = true;
    state.reports[kind] = null;
    button.disabled = true;
    button.classList.add('busy');
    label.textContent = info.runLabel;
    setStatus(kind, 'running', '探测中…');
    clear(resultRoot);
    terminalReset(kind);
    logLine(kind, { label: 'INIT', url: raw, status: 'starting', statusClass: 'warn', tone: 'accent' });
    logLine(kind, { label: 'SCOPE', message: info.startMessage, tone: 'muted' });

    try {
      const report = await requestScan(kind, raw, cookieInput ? cookieInput.value : '');
      state.reports[kind] = report;
      renderTrace(kind, report);
      renderReport(kind, report);
      const findings = Array.isArray(report.findings) ? report.findings : [];
      if (report.verdict === 'vulnerable') {
        setStatus(kind, 'vuln', `发现 ${findings.length} 项信号`);
        logLine(kind, { label: 'RESULT', message: info.findingMessage(findings.length), tone: 'bad' });
        toast(info.findingMessage(findings.length));
      } else {
        setStatus(kind, 'clean', '未检出信号');
        logLine(kind, { label: 'RESULT', message: info.cleanMessage, tone: 'ok' });
        if (kind === 'xss' && report.domHints && report.domHints.length) {
          logLine(kind, { label: 'HINT', message: `另有 ${report.domHints.length} 条 DOM source → sink 静态提示，置信度为 heuristic，不是已确认的 XSS。`, tone: 'muted' });
        }
        toast(info.cleanMessage);
      }
    } catch (error) {
      const message = error && error.message ? error.message : '未知错误';
      renderFailure(kind, error || { message });
      setStatus(kind, 'error', '本轮未完成');
      logLine(kind, { label: 'ERROR', message: `${error && error.code ? `${error.code}: ` : ''}${message}`, tone: 'bad' });
      toast(`扫描未完成：${message}`, true);
    } finally {
      state.busy[kind] = false;
      button.disabled = false;
      button.classList.remove('busy');
      label.textContent = info.buttonLabel;
    }
  }

  function resetScanView(kind) {
    state.reports[kind] = null;
    clear($(`#${kind}-result`));
    setStatus(kind, 'idle', '待命');
    terminalReset(kind);
  }

  function fillDemo(kind) {
    const info = KIND_INFO[kind];
    $(`#${kind}-url`).value = `${ORIGIN}${info.demo}`;
    const cookie = $(`#${kind}-cookie`);
    if (cookie) cookie.value = '';
    const open = $(`#${kind}-open-target`);
    if (open) open.href = info.demo;
    if (kind === 'xss') {
      const reflected = $('#xss-reflected');
      const dom = $('#xss-dom');
      if (reflected) reflected.checked = true;
      if (dom) dom.checked = true;
    }
    resetScanView(kind);
    toast(`已填入本机${info.title}靶场。点击「${info.buttonLabel}」开始有界探测。`);
  }

  /* ---------- Wiring ---------- */
  function bind() {
    for (const button of $$('.nav-item')) {
      button.addEventListener('click', () => setView(button.dataset.view));
    }
    for (const link of $$('[data-view-link]')) {
      link.addEventListener('click', (event) => {
        event.preventDefault();
        setView(link.dataset.viewLink);
      });
    }
    window.addEventListener('hashchange', viewFromHash);

    for (const kind of Object.keys(KIND_INFO)) {
      const form = $(`#${kind}-form`);
      if (form) form.addEventListener('submit', (event) => { event.preventDefault(); runScan(kind); });
      const fill = $(`#${kind}-fill-demo`);
      if (fill) fill.addEventListener('click', () => fillDemo(kind));
      terminalReset(kind);
      const urlInput = $(`#${kind}-url`);
      if (urlInput) {
        urlInput.addEventListener('keydown', (event) => {
          // Let the form's normal submit handler take over.
          if (event.key === 'Escape') urlInput.blur();
        });
      }
    }

    for (const button of $$('.lab-use')) {
      button.addEventListener('click', () => {
        const kind = button.dataset.kind;
        const info = KIND_INFO[kind];
        if (!info) return;
        setView(kind);
        const target = `${ORIGIN}${button.dataset.path || info.demo}`;
        if (kind === 'xss' && button.dataset.dom === 'true') {
          $('#xss-url').value = `${target}#<img src=x onerror=alert(1)>`;
          const dom = $('#xss-dom');
          const reflected = $('#xss-reflected');
          if (dom) dom.checked = true;
          if (reflected) reflected.checked = true;
          toast('已填入 DOM 静态提示对照。只读取 HTML 做启发式检查，片段不会在控制台执行。');
        } else {
          $(`#${kind}-url`).value = target;
          toast(`已填入${info.title}靶场。点击「${info.buttonLabel}」开始探测。`);
        }
        const cookie = $(`#${kind}-cookie`);
        if (cookie) cookie.value = '';
        resetScanView(kind);
        const panel = $(`#view-${kind}`);
        if (panel && panel.scrollIntoView) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    }
  }

  async function loadHealth() {
    const chip = $('#health-chip');
    const text = $('#health-text');
    const summary = $('#scope-summary');
    try {
      const response = await fetch('/api/health', { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      if (!data || !data.ok) throw new Error('unhealthy');
      if (chip) { chip.classList.remove('fail'); chip.classList.add('ok'); }
      if (text) text.textContent = `引擎在线 · v${data.version}`;
      if (summary) {
        const scope = data.scope || {};
        const extra = Array.isArray(scope.allowedOrigins) && scope.allowedOrigins.length ? `，另允许 ${scope.allowedOrigins.length} 个显式 origin` : '';
        summary.textContent = scope.loopbackOnly
          ? `默认仅允许 localhost、127.0.0.0/8 与 ::1${extra}。私有网段需显式开启，元数据地址始终拒绝。`
          : `已开启私有实验网段模式（RFC 1918 / ULA）${extra}；公网、链路本地与元数据地址始终拒绝。`;
      }
    } catch {
      if (chip) { chip.classList.remove('ok'); chip.classList.add('fail'); }
      if (text) text.textContent = '本机引擎离线';
      if (summary) summary.textContent = '尚未连接本机引擎。请先运行 npm start，再通过控制台打印的 127.0.0.1 地址打开页面。';
    }
  }

  bind();
  viewFromHash();
  loadHealth();
})();
