/* ==========================================================================
   NetShieldAI Chat Core (Phase 0 Foundation)
   Shared by desktop (chatbot.js) and mobile (chatbot_mobile.js):
     - Preloaded session JSON reader (CSP-safe, no inline script needed)
     - Strict DOMPurify HTML sanitizer (strips style/handlers/javascript:, forces noopener)
     - Plain-text helper for raw tool output
     - Legacy __ACTION__ / __SUGGESTION__ extractor
     - Finding schema normalization
     - Typed SSE stream parser with legacy plain-text fallback
   ========================================================================== */

(function (globalScope) {
  'use strict';

  const ALLOWED_TAGS = [
    'p', 'br', 'hr', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'ul', 'ol', 'li', 'blockquote', 'pre', 'code',
    'strong', 'b', 'em', 'i', 'u', 's', 'del', 'mark', 'span', 'div',
    'a', 'table', 'thead', 'tbody', 'tfoot', 'tr', 'th', 'td',
    'details', 'summary', 'kbd', 'img'
  ];

  const ALLOWED_ATTR = [
    'href', 'target', 'rel', 'class', 'id', 'title', 'alt', 'src',
    'role', 'aria-label', 'aria-hidden', 'data-prompt', 'data-suggestion'
  ];

  let _purifyHookRegistered = false;

  function _ensurePurifyHook(purify) {
    if (_purifyHookRegistered || !purify || typeof purify.addHook !== 'function') return;
    purify.addHook('afterSanitizeAttributes', function (node) {
      if (node.tagName === 'A') {
        const href = (node.getAttribute('href') || '').trim();
        if (/^(javascript|vbscript|data):/i.test(href)) {
          node.removeAttribute('href');
        } else if (href) {
          node.setAttribute('target', '_blank');
          node.setAttribute('rel', 'noopener noreferrer');
        }
      }
      if (node.tagName === 'IMG') {
        const src = (node.getAttribute('src') || '').trim();
        if (/^(javascript|vbscript):/i.test(src)) {
          node.removeAttribute('src');
        }
      }
    });
    _purifyHookRegistered = true;
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  /**
   * Sanitizes rendered HTML using DOMPurify with a strict allowlist:
   * - Strips `style`, inline event handlers, `<script>`, `<svg>`, `javascript:` URLs
   * - Forces `target="_blank" rel="noopener noreferrer"` on all links
   */
  function sanitizeHtml(rawHtml) {
    if (!rawHtml) return '';
    const purify = globalScope.DOMPurify;
    if (purify && typeof purify.sanitize === 'function') {
      _ensurePurifyHook(purify);
      return purify.sanitize(rawHtml, {
        ALLOWED_TAGS: ALLOWED_TAGS,
        ALLOWED_ATTR: ALLOWED_ATTR,
        ALLOW_DATA_ATTR: false,
        FORBID_TAGS: ['script', 'style', 'iframe', 'object', 'embed', 'svg', 'math', 'form', 'input', 'textarea', 'button'],
        FORBID_ATTR: ['style', 'onerror', 'onload', 'onclick', 'onmouseover', 'onfocus', 'onblur'],
        ALLOWED_URI_REGEXP: /^(?:(?:https?|mailto|tel):|\/(?!\/)|#)/i
      });
    }
    return escapeHtml(rawHtml);
  }

  /**
   * Inserts raw tool/terminal output safely via textContent (never innerHTML).
   */
  function setPlainText(el, text) {
    if (!el) return;
    el.textContent = text === null || text === undefined ? '' : String(text);
  }

  /**
   * Reads server-rendered <script type="application/json"> payloads safely
   * without requiring inline executable <script> tags.
   */
  function getPreloadedState() {
    let sessions = [];
    let activeSessionId = null;
    try {
      const sessEl = document.getElementById('preloaded-sessions-data');
      if (sessEl && sessEl.textContent) {
        sessions = JSON.parse(sessEl.textContent);
      }
    } catch (e) {
      sessions = [];
    }
    try {
      const activeEl = document.getElementById('active-session-id-data');
      if (activeEl && activeEl.textContent) {
        activeSessionId = JSON.parse(activeEl.textContent);
      }
    } catch (e) {
      activeSessionId = null;
    }
    globalScope.PRELOADED_SESSIONS = sessions;
    globalScope.ACTIVE_SESSION_ID = activeSessionId;
    return { sessions, activeSessionId };
  }

  /**
   * Extracts legacy __SUGGESTION__: and __ACTION__: lines cleanly before markdown parsing.
   */
  function extractLegacyTags(text) {
    const suggestions = [];
    const actions = [];
    if (!text) return { cleanText: '', suggestions, actions };

    let cleanText = String(text).replace(/(?:__|\*\*)*SUGGESTION(?:__|\*\*)*:\s*(.*?)(?=\n|$)/gi, function (_, sText) {
      const cleanStr = sText.replace(/<\/?[^>]+(>|$)/g, '').trim();
      if (cleanStr) suggestions.push(cleanStr);
      return '';
    });

    cleanText = cleanText.replace(/(?:__|\*\*)*ACTION(?:__|\*\*)*:\s*(.*?)\s*\|\s*(.*?)(?=\n|$)/gi, function (_, label, prompt) {
      const cleanLabel = label.replace(/<\/?[^>]+(>|$)/g, '').trim();
      const cleanPrompt = prompt.replace(/<\/?[^>]+(>|$)/g, '').trim();
      if (cleanLabel && cleanPrompt) actions.push({ label: cleanLabel, prompt: cleanPrompt });
      return '';
    });

    // Defense-in-depth: strip any leaked __METADATA_ACTION__:{...}, METADATA_ACTION:{...}, or [Executed tool: ...] markers
    cleanText = cleanText
      .replace(/(?:__|\*\*)?METADATA_ACTION(?:__|\*\*)?:\s*\{[^\n]*\}?/gi, '')
      .replace(/\[Executed tool:[^\]]*\]/gi, '')
      .trim();

    return { cleanText, suggestions, actions };
  }

  /**
   * Normalizes a structured Finding object per Phase 0.3 schema.
   */
  function normalizeFinding(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const validSev = new Set(['critical', 'high', 'medium', 'low', 'info']);
    const validStatus = new Set(['new', 'existing', 'fixed', 'regressed']);
    const sev = String(raw.severity || 'info').toLowerCase();
    const status = String(raw.status || 'new').toLowerCase();
    return {
      id: String(raw.id || ''),
      title: String(raw.title || 'Untitled Finding'),
      severity: validSev.has(sev) ? sev : 'info',
      cvss: typeof raw.cvss === 'number' ? raw.cvss : null,
      cwe: raw.cwe ? String(raw.cwe) : null,
      cve: Array.isArray(raw.cve) ? raw.cve.map(String) : [],
      asset: String(raw.asset || ''),
      evidence: String(raw.evidence || ''),
      remediation: String(raw.remediation || ''),
      status: validStatus.has(status) ? status : 'new'
    };
  }

  /**
   * Parses a streaming HTTP response supporting:
   *  1) Typed SSE events (`data: {"type": "...", ...}\n\n`)
   *  2) Legacy plain-text / `__METADATA_ACTION__:` streams (auto-adapted)
   *
   * Handlers:
   *  - onStage(event)
   *  - onToolStart(event)
   *  - onToolResult(event)
   *  - onToken(text)
   *  - onFollowups(items)
   *  - onDone(event)
   *  - onError(event)
   */
  async function parseStream(response, handlers) {
    const h = handlers || {};
    if (!response || !response.body) {
      throw new Error('ReadableStream not supported.');
    }

    const contentType = (response.headers && response.headers.get('content-type')) || '';
    const reader = response.body.getReader();
    const decoder = new TextDecoder();

    const META_MARKER = '__METADATA_ACTION__:';
    let mode = contentType.includes('text/event-stream') ? 'sse' : 'auto';
    let buffer = '';
    let legacyRaw = '';
    let legacyEmittedLen = 0;
    let legacyAction = null;
    let sawDone = false;

    function dispatchSseLine(rawEventBlock) {
      const dataLines = [];
      const lines = rawEventBlock.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trimStart());
        }
      }
      if (dataLines.length === 0) return;
      const payloadStr = dataLines.join('\n').trim();
      if (!payloadStr || payloadStr === '[DONE]') return;

      let evt;
      try {
        evt = JSON.parse(payloadStr);
      } catch (e) {
        if (typeof h.onToken === 'function') h.onToken(payloadStr);
        return;
      }

      if (!evt || typeof evt !== 'object' || !evt.type) return;

      switch (evt.type) {
        case 'stage':
          if (typeof h.onStage === 'function') h.onStage(evt);
          break;
        case 'tool_start':
          if (typeof h.onToolStart === 'function') h.onToolStart(evt);
          break;
        case 'tool_result':
          if (typeof h.onToolResult === 'function') {
            const normalizedFindings = Array.isArray(evt.findings)
              ? evt.findings.map(normalizeFinding).filter(Boolean)
              : [];
            h.onToolResult({ ...evt, findings: normalizedFindings });
          }
          break;
        case 'token':
          if (typeof h.onToken === 'function' && typeof evt.text === 'string') {
            h.onToken(evt.text);
          }
          break;
        case 'followups':
          if (typeof h.onFollowups === 'function' && Array.isArray(evt.items)) {
            h.onFollowups(evt.items);
          }
          break;
        case 'done':
          sawDone = true;
          if (typeof h.onDone === 'function') h.onDone(evt);
          break;
        case 'error':
          if (typeof h.onError === 'function') h.onError(evt);
          break;
        default:
          break;
      }
    }

    function processLegacyChunk(chunkText) {
      legacyRaw += chunkText;
      const metaIdx = legacyRaw.indexOf(META_MARKER);
      let safeLen;
      if (metaIdx !== -1) {
        safeLen = metaIdx;
      } else {
        safeLen = legacyRaw.length;
        for (let k = Math.min(META_MARKER.length - 1, legacyRaw.length); k > 0; k--) {
          if (META_MARKER.startsWith(legacyRaw.slice(-k))) {
            safeLen = legacyRaw.length - k;
            break;
          }
        }
      }
      if (safeLen > legacyEmittedLen) {
        const delta = legacyRaw.slice(legacyEmittedLen, safeLen);
        legacyEmittedLen = safeLen;
        if (typeof h.onToken === 'function' && delta) {
          h.onToken(delta);
        }
      }
    }

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = decoder.decode(value, { stream: true });
      if (!chunk) continue;

      if (mode === 'auto') {
        buffer += chunk;
        const trimmed = buffer.trimStart();
        if (trimmed.startsWith('data:')) {
          mode = 'sse';
        } else if (trimmed.length >= 5 || buffer.includes('\n')) {
          mode = 'legacy';
          processLegacyChunk(buffer);
          buffer = '';
          continue;
        } else {
          continue;
        }
      }

      if (mode === 'sse') {
        buffer += chunk;
        let sepIdx;
        while ((sepIdx = buffer.search(/\r?\n\r?\n/)) !== -1) {
          const eventBlock = buffer.slice(0, sepIdx);
          const matchLen = buffer.slice(sepIdx).match(/^\r?\n\r?\n/)[0].length;
          buffer = buffer.slice(sepIdx + matchLen);
          dispatchSseLine(eventBlock);
        }
      } else {
        processLegacyChunk(chunk);
      }
    }

    const tail = decoder.decode();
    if (mode === 'auto') {
      buffer += tail;
      if (buffer.trimStart().startsWith('data:')) {
        mode = 'sse';
      } else {
        mode = 'legacy';
        processLegacyChunk(buffer);
        buffer = '';
      }
    }

    if (mode === 'sse') {
      buffer += tail;
      if (buffer.trim()) {
        dispatchSseLine(buffer);
      }
      if (!sawDone && typeof h.onDone === 'function') {
        h.onDone({ type: 'done', message_id: null, usage: {} });
      }
    } else {
      if (tail) processLegacyChunk(tail);
      const finalMetaIdx = legacyRaw.indexOf(META_MARKER);
      if (finalMetaIdx !== -1) {
        const rawJson = legacyRaw.slice(finalMetaIdx + META_MARKER.length).trim();
        try {
          legacyAction = JSON.parse(rawJson);
          if (legacyAction && legacyAction.tool && typeof h.onToolStart === 'function') {
            h.onToolStart({
              type: 'tool_start',
              tool: legacyAction.tool,
              call_id: legacyAction.action_id || null,
              action_id: legacyAction.action_id || null,
              args: legacyAction.parameters || {},
              monitor_mode: legacyAction.monitor_mode || 'terminal'
            });
          }
        } catch (e) {
          console.error('Legacy metadata parse error:', e);
        }
      } else if (legacyRaw.length > legacyEmittedLen && typeof h.onToken === 'function') {
        h.onToken(legacyRaw.slice(legacyEmittedLen));
      }
      if (!sawDone && typeof h.onDone === 'function') {
        h.onDone({ type: 'done', message_id: null, usage: {} });
      }
    }
  }

  /**
   * Renders follow-up pill chips using DOM APIs (zero HTML string injection)
   * and marks any earlier pill trays inside `historyRoot` as historical.
   */
  function renderFollowupPills(items, onSelect, options) {
    const opts = options || {};
    if (!Array.isArray(items) || items.length === 0) return null;

    if (opts.historyRoot) {
      opts.historyRoot.querySelectorAll('.followup-pills').forEach(function (prev) {
        prev.classList.add('is-historical');
      });
    }

    const group = document.createElement('div');
    group.className = 'followup-pills' + (opts.isLatest === false ? ' is-historical' : '');
    group.setAttribute('role', 'group');
    group.setAttribute('aria-label', 'Suggested next steps');

    items.slice(0, 3).forEach(function (item) {
      if (!item || !item.label || !item.prompt) return;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'followup-pill';
      btn.title = String(item.prompt);
      btn.setAttribute('data-prompt', String(item.prompt));

      const icon = document.createElement('span');
      icon.className = 'material-symbols-outlined';
      icon.setAttribute('aria-hidden', 'true');
      icon.textContent = 'arrow_outward';

      const textSpan = document.createElement('span');
      textSpan.textContent = String(item.label);

      btn.appendChild(icon);
      btn.appendChild(textSpan);

      if (typeof onSelect === 'function') {
        btn.addEventListener('click', function () {
          onSelect(String(item.prompt), btn);
        });
      }

      group.appendChild(btn);
    });

    return group.children.length > 0 ? group : null;
  }

  /**
   * Formats internal LLM mode slugs into concise human-readable chip labels.
   */
  function formatModelLabel(mode) {
    if (!mode) return '';
    const m = String(mode).trim();
    const map = {
      'gemini-4-hydrogen': 'Gemini 4 Hydrogen',
      'gemini-4-carbon': 'Gemini 4 Carbon',
      'gemini-4-argon': 'Gemini 4 Argon',
      'gemini-3.8-flash': 'Gemini 3.8 Flash',
      'local': 'Local Qwen3 4B',
      'local-qwen3-4b': 'Local Qwen3 4B',
      'local-qwen3.5-4b': 'Local Qwen3.5 4B',
      'local-qwen2.5-coder-3b': 'Local Qwen2.5 3B'
    };
    if (map[m]) return map[m];
    return m.replace(/[-_]+/g, ' ').replace(/\b\w/g, function (c) { return c.toUpperCase(); });
  }

  /**
   * Builds a minimal inline AI identity badge (icon + NetShield AI + model chip).
   */
  function createAiIdentity(modelLabel) {
    const wrap = document.createElement('div');
    wrap.className = 'msg-identity ai-identity';

    const iconWrap = document.createElement('span');
    iconWrap.className = 'ai-identity-icon';
    iconWrap.setAttribute('aria-hidden', 'true');
    const icon = document.createElement('span');
    icon.className = 'material-symbols-outlined';
    icon.textContent = 'bolt';
    iconWrap.appendChild(icon);

    const name = document.createElement('span');
    name.className = 'ai-identity-name';
    name.textContent = 'NetShield AI';

    const chip = document.createElement('span');
    chip.className = 'ai-model-chip';
    chip.textContent = modelLabel ? formatModelLabel(modelLabel) : '';

    wrap.appendChild(iconWrap);
    wrap.appendChild(name);
    wrap.appendChild(chip);
    return wrap;
  }

  function _detectCodeLanguage(pre) {
    const code = pre.querySelector('code');
    if (code && code.className) {
      const classes = String(code.className).split(/\s+/);
      for (let i = 0; i < classes.length; i++) {
        const cls = classes[i];
        if (cls.startsWith('language-') || cls.startsWith('lang-')) {
          return cls.replace(/^(language-|lang-)/, '').toLowerCase() || 'text';
        }
      }
    }
    return 'output';
  }

  /**
   * Standardizes `<pre>` blocks with terminal header (language, wrap toggle, copy)
   * and collapses blocks longer than `collapseLines` (default 25) by default.
   */
  function enhanceCodeBlocks(rootEl, opts) {
    if (!rootEl) return;
    const collapseThreshold = (opts && typeof opts.collapseLines === 'number') ? opts.collapseLines : 25;

    rootEl.querySelectorAll('pre').forEach(function (pre) {
      if (pre.closest('.code-container')) return;

      const rawText = (pre.textContent || '').replace(/\n$/, '');
      const lineCount = rawText ? rawText.split('\n').length : 1;
      const lang = _detectCodeLanguage(pre);

      const container = document.createElement('div');
      container.className = 'code-container';

      const header = document.createElement('div');
      header.className = 'code-block-header';

      const langBadge = document.createElement('span');
      langBadge.className = 'code-lang-badge';
      langBadge.textContent = lang;

      const controls = document.createElement('div');
      controls.className = 'code-block-controls';

      const wrapBtn = document.createElement('button');
      wrapBtn.type = 'button';
      wrapBtn.className = 'code-wrap-btn';
      wrapBtn.title = 'Toggle line wrap';
      wrapBtn.setAttribute('aria-label', 'Toggle line wrap');
      wrapBtn.setAttribute('aria-pressed', 'false');
      const wrapIcon = document.createElement('span');
      wrapIcon.className = 'material-symbols-outlined';
      wrapIcon.setAttribute('aria-hidden', 'true');
      wrapIcon.textContent = 'wrap_text';
      const wrapText = document.createElement('span');
      wrapText.textContent = 'Wrap';
      wrapBtn.appendChild(wrapIcon);
      wrapBtn.appendChild(wrapText);

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'copy-code-btn';
      copyBtn.title = 'Copy code';
      copyBtn.setAttribute('aria-label', 'Copy code');
      const copyIcon = document.createElement('span');
      copyIcon.className = 'material-symbols-outlined';
      copyIcon.setAttribute('aria-hidden', 'true');
      copyIcon.textContent = 'content_copy';
      const copyText = document.createElement('span');
      copyText.textContent = 'Copy';
      copyBtn.appendChild(copyIcon);
      copyBtn.appendChild(copyText);

      controls.appendChild(wrapBtn);
      controls.appendChild(copyBtn);
      header.appendChild(langBadge);
      header.appendChild(controls);

      pre.parentNode.insertBefore(container, pre);
      container.appendChild(header);
      container.appendChild(pre);

      if (lineCount > collapseThreshold) {
        const extraLines = lineCount - collapseThreshold;
        container.classList.add('is-collapsible', 'is-collapsed');
        container.setAttribute('data-extra-lines', String(extraLines));

        const footer = document.createElement('div');
        footer.className = 'code-collapse-footer';
        const expandBtn = document.createElement('button');
        expandBtn.type = 'button';
        expandBtn.className = 'code-expand-btn';
        expandBtn.setAttribute('aria-expanded', 'false');
        const expandIcon = document.createElement('span');
        expandIcon.className = 'material-symbols-outlined';
        expandIcon.setAttribute('aria-hidden', 'true');
        expandIcon.textContent = 'unfold_more';
        const expandLabel = document.createElement('span');
        expandLabel.className = 'code-expand-label';
        expandLabel.textContent = 'Show ' + extraLines + ' more lines';
        expandBtn.appendChild(expandIcon);
        expandBtn.appendChild(expandLabel);
        footer.appendChild(expandBtn);
        container.appendChild(footer);
      }
    });
  }

  /**
   * Wraps standalone tables inside `.table-scroll-wrap` for horizontal scrolling
   * and sticky first-column presentation without clipping prose measure.
   */
  function enhanceTables(rootEl) {
    if (!rootEl) return;
    rootEl.querySelectorAll('table').forEach(function (table) {
      if (table.closest('.llm-table-panel') || table.closest('.table-scroll-wrap')) return;
      const wrap = document.createElement('div');
      wrap.className = 'table-scroll-wrap';
      table.parentNode.insertBefore(wrap, table);
      wrap.appendChild(table);
    });
  }

  let _codeControlsBound = false;

  /**
   * Attaches delegated document-level handlers for copy, line wrap, and expand/collapse
   * on `.code-container` elements (survives innerHTML re-renders safely).
   */
  function bindCodeBlockControls() {
    if (_codeControlsBound || typeof document === 'undefined' || typeof document.addEventListener !== 'function') return;
    _codeControlsBound = true;

    document.addEventListener('click', function (e) {
      if (!e || !e.target || typeof e.target.closest !== 'function') return;

      const copyBtn = e.target.closest('.copy-code-btn');
      if (copyBtn) {
        const container = copyBtn.closest('.code-container');
        const pre = container ? container.querySelector('pre') : null;
        if (pre && globalScope.navigator && globalScope.navigator.clipboard) {
          const codeText = pre.textContent || pre.innerText || '';
          globalScope.navigator.clipboard.writeText(codeText).then(function () {
            copyBtn.classList.add('copied');
            const spans = copyBtn.querySelectorAll('span');
            if (spans.length >= 2) {
              spans[0].textContent = 'check';
              spans[1].textContent = 'Copied!';
              setTimeout(function () {
                copyBtn.classList.remove('copied');
                spans[0].textContent = 'content_copy';
                spans[1].textContent = 'Copy';
              }, 2000);
            }
          }).catch(function () {});
        }
        return;
      }

      const wrapBtn = e.target.closest('.code-wrap-btn');
      if (wrapBtn) {
        const container = wrapBtn.closest('.code-container');
        if (container) {
          const isWrapped = container.classList.toggle('is-wrapped');
          wrapBtn.classList.toggle('is-active', isWrapped);
          wrapBtn.setAttribute('aria-pressed', isWrapped ? 'true' : 'false');
          const spans = wrapBtn.querySelectorAll('span');
          if (spans.length >= 2) {
            spans[1].textContent = isWrapped ? 'Wrapped' : 'Wrap';
          }
          const pre = container.querySelector('pre');
          const code = pre ? pre.querySelector('code') : null;
          if (pre) {
            pre.style.setProperty('white-space', isWrapped ? 'pre-wrap' : 'pre', 'important');
            pre.style.setProperty('overflow-wrap', isWrapped ? 'anywhere' : 'normal', 'important');
            pre.style.setProperty('overflow-x', isWrapped ? 'hidden' : 'auto', 'important');
          }
          if (code) {
            code.style.setProperty('white-space', isWrapped ? 'pre-wrap' : 'pre', 'important');
            code.style.setProperty('overflow-wrap', isWrapped ? 'anywhere' : 'normal', 'important');
            code.style.setProperty('word-break', isWrapped ? 'break-word' : 'normal', 'important');
            code.style.setProperty('overflow-x', isWrapped ? 'hidden' : 'auto', 'important');
          }
        }
        return;
      }

      const expandBtn = e.target.closest('.code-expand-btn');
      if (expandBtn) {
        const container = expandBtn.closest('.code-container');
        if (container) {
          const nowCollapsed = container.classList.toggle('is-collapsed');
          const expanded = !nowCollapsed;
          expandBtn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
          const extraLines = container.getAttribute('data-extra-lines') || '';
          const icon = expandBtn.querySelector('.material-symbols-outlined');
          const label = expandBtn.querySelector('.code-expand-label');
          if (icon) icon.textContent = expanded ? 'unfold_less' : 'unfold_more';
          if (label) {
            label.textContent = expanded
              ? 'Show less'
              : ('Show ' + extraLines + ' more lines');
          }
        }
      }
    });
  }

  /* ========================================================================
     Phase 3 — Bento Scanner Cards, Quick-Launch Bar & Authorization Safety
     ======================================================================== */
  const ALLOWLIST_STORAGE_KEY = 'ns_target_allowlist';
  const LAST_TARGET_PREFIX = 'ns_last_target_';
  const _seenAllowlistNotices = new Set();

  const TOOL_CATALOG = {
    nmap: {
      id: 'nmap',
      name: 'Nmap Scan',
      backendTool: 'nmap_scan',
      icon: 'radar',
      targetKind: 'ip_host',
      targetLabel: 'Target IP / Host / CIDR',
      targetPlaceholder: '192.168.1.50 or scanme.nmap.org',
      intrusive: false,
      intrusiveProfiles: ['aggressive', 'vuln', 'os', 'udp', 'xmas', 'fin', 'null'],
      fields: [
        { key: 'protocol', label: 'Protocol', type: 'toggle', options: ['TCP', 'UDP'], default: 'TCP' },
        {
          key: 'scan_type',
          label: 'Profile',
          type: 'select',
          options: [
            { value: 'tcp_syn', label: 'TCP SYN (Fast)' },
            { value: 'default', label: 'Default' },
            { value: 'aggressive', label: 'Aggressive (Intrusive)' },
            { value: 'vuln', label: 'Vulnerability NSE (Intrusive)' },
            { value: 'os', label: 'OS Detection (Intrusive)' },
            { value: 'ping_sweep', label: 'Ping Sweep' },
            { value: 'udp', label: 'UDP Scan (Intrusive)' }
          ],
          default: 'tcp_syn'
        },
        { key: 'timing', label: 'Timing', type: 'select', options: ['0', '1', '2', '3', '4', '5'], default: '4' }
      ]
    },
    zap: {
      id: 'zap',
      name: 'ZAP Scan',
      backendTool: 'zap_scan',
      icon: 'bug_report',
      targetKind: 'url',
      targetLabel: 'Target URL',
      targetPlaceholder: 'https://example.com',
      intrusive: true,
      fields: [
        { key: 'scan_mode', label: 'Scan Mode', type: 'select', options: ['Quick Scan', 'Full Scan', 'Deep Scan'], default: 'Quick Scan' },
        { key: 'ajax_spider', label: 'AJAX Spider', type: 'toggle', options: ['false', 'true'], default: 'false' }
      ]
    },
    ssl: {
      id: 'ssl',
      name: 'SSL/TLS Scan',
      backendTool: 'ssl_scan',
      icon: 'lock_reset',
      targetKind: 'ip_host',
      targetLabel: 'Target Host / IP',
      targetPlaceholder: 'example.com',
      intrusive: false,
      fields: []
    },
    sqli: {
      id: 'sqli',
      name: 'SQL Injection Scan',
      backendTool: 'sql_injection_scan',
      icon: 'database',
      targetKind: 'url',
      targetLabel: 'Target URL',
      targetPlaceholder: 'https://example.com/item?id=1',
      intrusive: true,
      fields: [
        { key: 'scan_mode', label: 'Mode', type: 'select', options: ['quick', 'full', 'deep'], default: 'quick' },
        { key: 'risk', label: 'Risk', type: 'select', options: ['1', '2', '3'], default: '2' },
        { key: 'check_waf', label: 'Check WAF', type: 'toggle', options: ['true', 'false'], default: 'true' }
      ]
    },
    sniffer: {
      id: 'sniffer',
      name: 'Packet Sniffer',
      backendTool: 'packet_sniffer',
      icon: 'settings_input_antenna',
      targetKind: 'ip_host',
      targetLabel: 'Target IP / Host',
      targetPlaceholder: '192.168.1.50',
      intrusive: false,
      fields: [
        { key: 'duration', label: 'Duration (s)', type: 'select', options: ['30', '60', '120'], default: '60' },
        { key: 'max_packets', label: 'Max Packets', type: 'select', options: ['500', '1000', '5000'], default: '1000' }
      ]
    },
    api: {
      id: 'api',
      name: 'API Security Scan',
      backendTool: 'api_security_scan',
      icon: 'api',
      targetKind: 'url',
      targetLabel: 'Base API URL',
      targetPlaceholder: 'https://api.example.com',
      intrusive: true,
      fields: [
        { key: 'definition_url', label: 'OpenAPI / Swagger URL', type: 'text', placeholder: 'https://api.example.com/openapi.json', default: '' }
      ]
    },
    killchain: {
      id: 'killchain',
      name: 'Kill Chain Audit',
      backendTool: 'killchain_audit',
      icon: 'account_tree',
      targetKind: 'any',
      targetLabel: 'Target Domain or URL',
      targetPlaceholder: 'https://example.com',
      intrusive: true,
      fields: [
        { key: 'profile', label: 'Profile', type: 'select', options: ['Recon Only', 'Network Audit', 'Web Audit', 'Full Scan'], default: 'Full Scan' },
        { key: 'aggression', label: 'Aggression', type: 'select', options: ['Normal', 'Stealth', 'Attack'], default: 'Normal' }
      ]
    },
    semgrep: {
      id: 'semgrep',
      name: 'Semgrep SAST Scan',
      backendTool: 'semgrep_sast_scan',
      icon: 'terminal',
      targetKind: 'url',
      targetLabel: 'Git Repository URL',
      targetPlaceholder: 'https://github.com/org/repo.git',
      intrusive: false,
      fields: []
    }
  };

  function detectToolId(labelText) {
    const l = String(labelText || '').toLowerCase();
    if (l.includes('nmap')) return 'nmap';
    if (l.includes('zap')) return 'zap';
    if (l.includes('ssl') || l.includes('tls')) return 'ssl';
    if (l.includes('sql')) return 'sqli';
    if (l.includes('sniffer') || l.includes('packet')) return 'sniffer';
    if (l.includes('api')) return 'api';
    if (l.includes('killchain') || l.includes('kill chain')) return 'killchain';
    if (l.includes('semgrep') || l.includes('sast')) return 'semgrep';
    return null;
  }

  function _makeBentoCard(iconName, labelText, descText, options) {
    const opts = options || {};
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'freq-option';
    if (opts.toolId) btn.setAttribute('data-tool-id', opts.toolId);
    if (opts.scheduleLabel) btn.setAttribute('data-schedule-label', opts.scheduleLabel);

    const iconWrap = document.createElement('span');
    iconWrap.className = 'freq-icon-wrap';
    iconWrap.setAttribute('aria-hidden', 'true');
    const icon = document.createElement('span');
    icon.className = 'material-symbols-outlined';
    icon.textContent = iconName || 'security';
    iconWrap.appendChild(icon);

    const body = document.createElement('span');
    body.className = 'freq-body';

    const titleRow = document.createElement('span');
    titleRow.className = 'freq-title-row';

    const labelEl = document.createElement('span');
    labelEl.className = 'freq-label';
    labelEl.textContent = labelText;
    titleRow.appendChild(labelEl);

    if (opts.intrusive) {
      const badge = document.createElement('span');
      badge.className = 'freq-intrusive-badge';
      badge.textContent = 'Intrusive';
      titleRow.appendChild(badge);
    }

    body.appendChild(titleRow);

    if (descText) {
      const descEl = document.createElement('span');
      descEl.className = 'freq-desc';
      descEl.textContent = descText;
      body.appendChild(descEl);
    }

    const chevron = document.createElement('span');
    chevron.className = 'material-symbols-outlined freq-chevron';
    chevron.setAttribute('aria-hidden', 'true');
    chevron.textContent = 'chevron_right';

    btn.appendChild(iconWrap);
    btn.appendChild(body);
    btn.appendChild(chevron);
    return btn;
  }

  function buildSchedulingGrid(rootEl) {
    if (!rootEl) return;
    rootEl.querySelectorAll('p, div, h4').forEach(function (el) {
      const text = (el.textContent || '').trim();
      if (!text.includes('[MISSION_PRESETS]')) return;

      let ul = el.nextElementSibling;
      while (ul && ul.tagName !== 'UL' && ul.tagName !== 'OL') {
        if (['H2', 'H3', 'DIV'].includes(ul.tagName) && (ul.className || '').includes('divider')) break;
        ul = ul.nextElementSibling;
      }

      if (ul && (ul.tagName === 'UL' || ul.tagName === 'OL')) {
        const grid = document.createElement('div');
        grid.className = 'scheduling-grid';

        ul.querySelectorAll('li').forEach(function (li) {
          const liText = (li.textContent || '').trim();
          const idx = liText.indexOf(':');
          const label = (idx !== -1 ? liText.slice(0, idx) : liText).trim();
          const desc = idx !== -1 ? liText.slice(idx + 1).trim() : '';

          let icon = 'schedule';
          const l = label.toLowerCase();
          if (l.includes('daily')) icon = 'event_repeat';
          if (l.includes('weekly')) icon = 'calendar_view_week';
          if (l.includes('monthly')) icon = 'calendar_month';
          if (l.includes('once') || l.includes('shot')) icon = 'timer_10_alt_1';
          if (l.includes('periodic')) icon = 'update';

          grid.appendChild(_makeBentoCard(icon, label, desc, { scheduleLabel: label }));
        });

        el.style.display = 'none';
        ul.replaceWith(grid);
      }
    });
  }

  function buildSecurityToolsGrid(rootEl) {
    if (!rootEl) return;
    rootEl.querySelectorAll('p, div, h4').forEach(function (el) {
      const text = (el.textContent || '').trim();
      if (!text.includes('[SCAN_PRESETS]')) return;

      let next = el.nextElementSibling;
      const groups = [];
      let currentCategory = null;

      const markerLines = text.split('\n').map(function (s) { return s.trim(); }).filter(Boolean);
      const extraLines = markerLines.filter(function (l) { return !l.includes('[SCAN_PRESETS]'); });
      if (extraLines.length === 1 && extraLines[0].length < 60 && !extraLines[0].includes(':')) {
        currentCategory = extraLines[0].replace(/^\*+|\*+$/g, '').trim();
      }

      while (next) {
        const inner = (next.textContent || '').trim();
        if (next.tagName === 'HR' ||
            next.tagName === 'H2' ||
            (next.tagName === 'H3' && /Tactical Scanner Configuration/i.test(inner)) ||
            (next.tagName === 'DIV' && ((next.className || '').includes('divider') || (next.className || '').includes('msg-actions')))) {
          break;
        }
        if (!inner) {
          next = next.nextElementSibling;
          continue;
        }

        if ((next.tagName === 'P' && next.querySelector('strong') && inner.length < 60) ||
            ['H3', 'H4', 'H5', 'H6'].includes(next.tagName)) {
          currentCategory = inner.replace(/^\*+|\*+$/g, '').trim();
          next.style.display = 'none';
        } else if (next.tagName === 'UL' || next.tagName === 'OL') {
          groups.push({ category: currentCategory, ul: next });
          currentCategory = null;
          next.style.display = 'none';
        } else if (inner.includes('[SCAN_PRESETS]')) {
          next.style.display = 'none';
        } else if (next.tagName === 'P' && inner.length < 50 && !inner.includes(':')) {
          currentCategory = inner.replace(/^\*+|\*+$/g, '').trim();
          next.style.display = 'none';
        } else {
          break;
        }
        next = next.nextElementSibling;
      }

      if (groups.length > 0) {
        const container = document.createElement('div');
        container.className = 'security-tools-container';

        groups.forEach(function (group) {
          if (group.category) {
            const catHeader = document.createElement('div');
            catHeader.className = 'tool-category-header';
            catHeader.textContent = group.category;
            container.appendChild(catHeader);
          }

          const grid = document.createElement('div');
          grid.className = 'scheduling-grid security-tools-grid';

          group.ul.querySelectorAll('li').forEach(function (li) {
            const liText = (li.textContent || '').trim();
            const colonIdx = liText.indexOf(':');
            const label = (colonIdx !== -1 ? liText.slice(0, colonIdx) : liText).replace(/^\*+|\*+$/g, '').trim();
            const desc = colonIdx !== -1 ? liText.slice(colonIdx + 1).trim() : '';
            const toolId = detectToolId(label);
            const meta = toolId ? TOOL_CATALOG[toolId] : null;
            const icon = meta ? meta.icon : 'security';
            const isIntrusive = !!(meta && meta.intrusive);

            grid.appendChild(_makeBentoCard(icon, label, desc, {
              toolId: toolId,
              intrusive: isIntrusive
            }));
          });

          container.appendChild(grid);
        });

        el.style.display = 'none';
        if (typeof el.after === 'function') {
          el.after(container);
        } else if (el.parentNode) {
          el.parentNode.insertBefore(container, el.nextSibling);
        }
      }
    });
  }

  function _readStorage(key, fallback) {
    try {
      if (!globalScope.localStorage) return fallback;
      const raw = globalScope.localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (e) {
      return fallback;
    }
  }

  function _writeStorage(key, val) {
    try {
      if (!globalScope.localStorage) return;
      globalScope.localStorage.setItem(key, JSON.stringify(val));
    } catch (e) { /* storage unavailable or quota exceeded */ }
  }

  function normalizeTargetHost(rawTarget) {
    let val = String(rawTarget || '').trim();
    if (!val) return '';
    if (/^https?:\/\//i.test(val)) {
      try {
        return new URL(val).hostname.toLowerCase();
      } catch (e) { /* fallback below */ }
    }
    val = val.replace(/^https?:\/\//i, '').split('/')[0];
    if (!val.includes('/')) {
      val = val.split(':')[0];
    }
    return val.toLowerCase();
  }

  function isPrivateIpOrHost(rawTarget) {
    const host = normalizeTargetHost(rawTarget).split('/')[0];
    if (!host) return false;
    if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return true;
    if (/^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host)) return true;
    const m172 = host.match(/^172\.(\d{1,3})\./);
    if (m172) {
      const oct = parseInt(m172[1], 10);
      if (oct >= 16 && oct <= 31) return true;
    }
    return false;
  }

  function validateTargetInput(kind, rawValue) {
    const value = String(rawValue || '').trim();
    if (!value) {
      return { valid: false, value: '', error: 'Please enter a target before launching.' };
    }
    const ipv4Re = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\/(?:[0-9]|[1-2][0-9]|3[0-2]))?$/;
    const hostRe = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
    const urlRe = /^https?:\/\/[a-zA-Z0-9.-]+(?::\d{1,5})?(?:\/[^\s]*)?$/i;

    if (kind === 'url') {
      if (!urlRe.test(value)) {
        return { valid: false, value, error: 'Enter a valid URL starting with http:// or https://.' };
      }
      return { valid: true, value, error: '' };
    }
    if (kind === 'ip_host') {
      if (!ipv4Re.test(value) && !hostRe.test(value)) {
        return { valid: false, value, error: 'Enter a valid IPv4 address, CIDR block, or hostname.' };
      }
      return { valid: true, value, error: '' };
    }
    if (!urlRe.test(value) && !ipv4Re.test(value) && !hostRe.test(value)) {
      return { valid: false, value, error: 'Enter a valid domain, IP address, CIDR, or URL.' };
    }
    return { valid: true, value, error: '' };
  }

  function getAllowlist() {
    const arr = _readStorage(ALLOWLIST_STORAGE_KEY, []);
    return Array.isArray(arr) ? arr : [];
  }

  function addToAllowlist(rawTarget) {
    const host = normalizeTargetHost(rawTarget);
    if (!host) return getAllowlist();
    const list = getAllowlist();
    if (!list.includes(host)) {
      list.push(host);
      _writeStorage(ALLOWLIST_STORAGE_KEY, list);
    }
    return list;
  }

  function removeFromAllowlist(rawTarget) {
    const host = normalizeTargetHost(rawTarget);
    const next = getAllowlist().filter(function (x) { return x !== host; });
    _writeStorage(ALLOWLIST_STORAGE_KEY, next);
    return next;
  }

  function isTargetAllowlisted(rawTarget, allowlistOverride) {
    const host = normalizeTargetHost(rawTarget);
    if (!host) return false;
    const list = Array.isArray(allowlistOverride) ? allowlistOverride : getAllowlist();
    return list.some(function (entry) {
      const e = String(entry || '').toLowerCase();
      return host === e || host.endsWith('.' + e);
    });
  }

  function getLastTarget(toolId) {
    const val = _readStorage(LAST_TARGET_PREFIX + toolId, '');
    return typeof val === 'string' ? val : '';
  }

  function saveLastTarget(toolId, target) {
    if (!toolId || !target) return;
    _writeStorage(LAST_TARGET_PREFIX + toolId, String(target).trim());
  }

  function isToolLaunchIntrusive(toolId, values) {
    const meta = TOOL_CATALOG[toolId];
    if (!meta) return false;
    if (meta.intrusive) return true;
    const v = values || {};
    if (toolId === 'nmap' && meta.intrusiveProfiles && meta.intrusiveProfiles.includes(String(v.scan_type || '').toLowerCase())) {
      return true;
    }
    return false;
  }

  function evaluateAuthorizationRisk(toolId, values, rawTarget, allowlistOverride) {
    const intrusive = isToolLaunchIntrusive(toolId, values);
    if (!intrusive) {
      return { intrusive: false, onAllowlist: false, isPublic: false, warningLevel: 'none', requiresCheckbox: false, message: '' };
    }
    const host = normalizeTargetHost(rawTarget);
    const onAllowlist = host ? isTargetAllowlisted(host, allowlistOverride) : false;
    const isPrivate = host ? isPrivateIpOrHost(host) : false;
    const isPublic = !!(host && !isPrivate);

    if (onAllowlist) {
      return {
        intrusive: true,
        onAllowlist: true,
        isPublic: isPublic,
        warningLevel: 'notice',
        requiresCheckbox: false,
        message: 'Allowlisted target — intrusive test checks apply to ' + (host || 'this target') + '.'
      };
    }
    if (isPublic) {
      return {
        intrusive: true,
        onAllowlist: false,
        isPublic: true,
        warningLevel: 'strong',
        requiresCheckbox: true,
        message: 'External public target "' + host + '" is NOT on your allowlist. Active exploitation/fuzzing without written permission may violate law or policy.'
      };
    }
    return {
      intrusive: true,
      onAllowlist: false,
      isPublic: false,
      warningLevel: 'confirm',
      requiresCheckbox: true,
      message: 'This scan runs intrusive active checks' + (host ? ' against "' + host + '"' : '') + '. Confirm authorization before launching.'
    };
  }

  function buildLaunchPrompt(toolId, values) {
    const v = values || {};
    const target = String(v.target || '').trim();
    switch (toolId) {
      case 'nmap':
        return 'Run nmap_scan on ' + target + ' using ' + (v.protocol || 'TCP') + ', ' + (v.scan_type || 'tcp_syn') + ' scan, timing ' + (v.timing || '4') + '.';
      case 'zap':
        return 'Run zap_scan on ' + target + ' in ' + (v.scan_mode || 'Quick Scan') + ' mode with AJAX Spider ' + (v.ajax_spider || 'false') + '.';
      case 'ssl':
        return 'Run ssl_scan on ' + target + '.';
      case 'sqli':
        return 'Run sql_injection_scan on ' + target + ' in ' + (v.scan_mode || 'quick') + ' mode (risk level ' + (v.risk || '2') + ', check_waf=' + (v.check_waf || 'true') + ').';
      case 'sniffer':
        return 'Run packet_sniffer on ' + target + ' for ' + (v.duration || '60') + ' seconds with max_packets=' + (v.max_packets || '1000') + '.';
      case 'api':
        return 'Run api_security_scan on ' + target + (v.definition_url ? (' using OpenAPI spec ' + String(v.definition_url).trim()) : '') + '.';
      case 'killchain':
        return 'Run killchain_audit on ' + target + ' with profile "' + (v.profile || 'Full Scan') + '" and aggression "' + (v.aggression || 'Normal') + '".';
      case 'semgrep':
        return 'Run semgrep_sast_scan on repository ' + target + '.';
      default:
        return '';
    }
  }

  /**
   * Builds and manages an interactive Quick-Launch Bar (desktop inline or mobile sheet).
   */
  function createQuickLaunchController(config) {
    const cfg = config || {};
    const containerEl = cfg.containerEl;
    if (!containerEl) return null;

    let activeToolId = null;
    let currentValues = {};
    let isAuthorizedChecked = false;
    let showAllowlistDrawer = false;

    function close() {
      activeToolId = null;
      currentValues = {};
      isAuthorizedChecked = false;
      showAllowlistDrawer = false;
      containerEl.innerHTML = '';
      containerEl.style.display = 'none';
      if (typeof cfg.onClose === 'function') cfg.onClose();
    }

    function open(toolId) {
      const meta = TOOL_CATALOG[toolId];
      if (!meta) return;
      activeToolId = toolId;
      isAuthorizedChecked = false;
      showAllowlistDrawer = false;
      currentValues = { target: getLastTarget(toolId) || '' };
      (meta.fields || []).forEach(function (f) {
        currentValues[f.key] = f.default || '';
      });
      render();
      containerEl.style.display = 'block';
      const targetInput = containerEl.querySelector('.ql-target-input');
      if (targetInput && typeof targetInput.focus === 'function') targetInput.focus();
    }

    function render() {
      const meta = TOOL_CATALOG[activeToolId];
      if (!meta) return;
      containerEl.innerHTML = '';

      const bar = document.createElement('div');
      bar.className = 'quick-launch-bar' + (cfg.isSheet ? ' is-sheet-mode' : '');
      bar.setAttribute('data-tool-id', meta.id);

      // Header row: tool pill + allowlist button + close
      const header = document.createElement('div');
      header.className = 'ql-header';

      const pill = document.createElement('span');
      pill.className = 'ql-tool-pill';
      const pillIcon = document.createElement('span');
      pillIcon.className = 'material-symbols-outlined';
      pillIcon.setAttribute('aria-hidden', 'true');
      pillIcon.textContent = meta.icon;
      const pillText = document.createElement('span');
      pillText.textContent = meta.name;
      pill.appendChild(pillIcon);
      pill.appendChild(pillText);

      const hdrActions = document.createElement('div');
      hdrActions.className = 'ql-header-actions';

      const allowBtn = document.createElement('button');
      allowBtn.type = 'button';
      allowBtn.className = 'ql-allowlist-toggle';
      const allowIcon = document.createElement('span');
      allowIcon.className = 'material-symbols-outlined';
      allowIcon.setAttribute('aria-hidden', 'true');
      allowIcon.style.fontSize = '14px';
      allowIcon.textContent = 'verified_user';
      const allowCount = getAllowlist().length;
      const allowText = document.createElement('span');
      allowText.textContent = 'Allowlist (' + allowCount + ')';
      allowBtn.appendChild(allowIcon);
      allowBtn.appendChild(allowText);
      allowBtn.addEventListener('click', function () {
        showAllowlistDrawer = !showAllowlistDrawer;
        render();
      });

      const closeBtn = document.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'ql-close-btn';
      closeBtn.title = 'Close quick launch';
      closeBtn.setAttribute('aria-label', 'Close quick launch');
      const closeIcon = document.createElement('span');
      closeIcon.className = 'material-symbols-outlined';
      closeIcon.textContent = 'close';
      closeBtn.appendChild(closeIcon);
      closeBtn.addEventListener('click', close);

      hdrActions.appendChild(allowBtn);
      hdrActions.appendChild(closeBtn);
      header.appendChild(pill);
      header.appendChild(hdrActions);
      bar.appendChild(header);

      // Fields row
      const fieldsRow = document.createElement('div');
      fieldsRow.className = 'ql-fields';

      // Target input
      const targetWrap = document.createElement('div');
      targetWrap.className = 'ql-field ql-field-target';
      const targetLbl = document.createElement('label');
      const targetInputId = 'ql-target-' + meta.id + (cfg.isSheet ? '-m' : '-d');
      targetLbl.setAttribute('for', targetInputId);
      targetLbl.textContent = meta.targetLabel;
      const targetInput = document.createElement('input');
      targetInput.type = 'text';
      targetInput.id = targetInputId;
      targetInput.className = 'ql-input ql-target-input';
      targetInput.placeholder = meta.targetPlaceholder;
      targetInput.value = currentValues.target || '';
      targetWrap.appendChild(targetLbl);
      targetWrap.appendChild(targetInput);
      fieldsRow.appendChild(targetWrap);

      // Tool-specific compact controls
      (meta.fields || []).forEach(function (f) {
        const fw = document.createElement('div');
        fw.className = 'ql-field';
        const fl = document.createElement('label');
        fl.textContent = f.label;
        fw.appendChild(fl);

        if (f.type === 'toggle') {
          const seg = document.createElement('div');
          seg.className = 'ql-seg-toggle';
          f.options.forEach(function (optVal) {
            const b = document.createElement('button');
            b.type = 'button';
            b.className = 'ql-seg-btn' + (currentValues[f.key] === optVal ? ' is-active' : '');
            b.textContent = optVal;
            b.addEventListener('click', function () {
              currentValues[f.key] = optVal;
              seg.querySelectorAll('.ql-seg-btn').forEach(function (x) { x.classList.remove('is-active'); });
              b.classList.add('is-active');
              syncAuthAndValidation();
            });
            seg.appendChild(b);
          });
          fw.appendChild(seg);
        } else if (f.type === 'select') {
          const sel = document.createElement('select');
          sel.className = 'ql-select';
          f.options.forEach(function (optItem) {
            const opt = document.createElement('option');
            if (typeof optItem === 'object') {
              opt.value = optItem.value;
              opt.textContent = optItem.label;
            } else {
              opt.value = optItem;
              opt.textContent = optItem;
            }
            if (currentValues[f.key] === opt.value) opt.selected = true;
            sel.appendChild(opt);
          });
          sel.addEventListener('change', function () {
            currentValues[f.key] = sel.value;
            isAuthorizedChecked = false;
            syncAuthAndValidation();
          });
          fw.appendChild(sel);
        } else {
          const inp = document.createElement('input');
          inp.type = 'text';
          inp.className = 'ql-input';
          inp.placeholder = f.placeholder || '';
          inp.value = currentValues[f.key] || '';
          inp.addEventListener('input', function () {
            currentValues[f.key] = inp.value;
          });
          fw.appendChild(inp);
        }
        fieldsRow.appendChild(fw);
      });

      const launchBtn = document.createElement('button');
      launchBtn.type = 'button';
      launchBtn.className = 'ql-launch-btn';
      const launchIcon = document.createElement('span');
      launchIcon.className = 'material-symbols-outlined';
      launchIcon.setAttribute('aria-hidden', 'true');
      launchIcon.style.fontSize = '16px';
      launchIcon.textContent = 'rocket_launch';
      const launchTxt = document.createElement('span');
      launchTxt.textContent = 'Launch Scan';
      launchBtn.appendChild(launchIcon);
      launchBtn.appendChild(launchTxt);
      fieldsRow.appendChild(launchBtn);
      bar.appendChild(fieldsRow);

      const errorEl = document.createElement('div');
      errorEl.className = 'ql-error';
      errorEl.setAttribute('role', 'alert');
      bar.appendChild(errorEl);

      const authSlot = document.createElement('div');
      bar.appendChild(authSlot);

      // Optional allowlist drawer
      if (showAllowlistDrawer) {
        const drawer = document.createElement('div');
        drawer.className = 'ql-allowlist-panel';
        const dTitle = document.createElement('div');
        dTitle.style.fontSize = '0.74rem';
        dTitle.style.fontWeight = '600';
        dTitle.textContent = 'Authorised Target Allowlist';
        drawer.appendChild(dTitle);

        const chips = document.createElement('div');
        chips.className = 'ql-allowlist-chips';
        const list = getAllowlist();
        if (list.length === 0) {
          const empty = document.createElement('span');
          empty.style.fontSize = '0.72rem';
          empty.style.color = 'var(--text-muted)';
          empty.textContent = 'No targets saved yet.';
          chips.appendChild(empty);
        } else {
          list.forEach(function (hostItem) {
            const chip = document.createElement('span');
            chip.className = 'ql-allowlist-chip';
            const hSpan = document.createElement('span');
            hSpan.textContent = hostItem;
            const rm = document.createElement('button');
            rm.type = 'button';
            rm.setAttribute('aria-label', 'Remove ' + hostItem);
            rm.textContent = '×';
            rm.addEventListener('click', function () {
              removeFromAllowlist(hostItem);
              render();
            });
            chip.appendChild(hSpan);
            chip.appendChild(rm);
            chips.appendChild(chip);
          });
        }
        drawer.appendChild(chips);

        const addRow = document.createElement('div');
        addRow.className = 'ql-allowlist-add-row';
        const addInp = document.createElement('input');
        addInp.type = 'text';
        addInp.className = 'ql-input';
        addInp.style.flex = '1';
        addInp.placeholder = 'Add domain or IP (e.g. staging.example.com)';
        addInp.value = normalizeTargetHost(currentValues.target) || '';
        const addSaveBtn = document.createElement('button');
        addSaveBtn.type = 'button';
        addSaveBtn.className = 'ql-save-allowlist-btn';
        addSaveBtn.textContent = 'Add Host';
        addSaveBtn.addEventListener('click', function () {
          if (addInp.value.trim()) {
            addToAllowlist(addInp.value.trim());
            render();
          }
        });
        addRow.appendChild(addInp);
        addRow.appendChild(addSaveBtn);
        drawer.appendChild(addRow);
        bar.appendChild(drawer);
      }

      function syncAuthAndValidation() {
        const risk = evaluateAuthorizationRisk(meta.id, currentValues, currentValues.target);
        authSlot.innerHTML = '';

        if (risk.intrusive) {
          const hostKey = meta.backendTool + '::' + normalizeTargetHost(currentValues.target);
          if (risk.onAllowlist && _seenAllowlistNotices.has(hostKey)) {
            launchBtn.disabled = false;
            return;
          }

          const gate = document.createElement('div');
          gate.className = 'ql-auth-gate' +
            (risk.warningLevel === 'strong' ? ' is-strong-warning' : '') +
            (risk.warningLevel === 'notice' ? ' is-notice-only' : '');

          const title = document.createElement('div');
          title.className = 'ql-auth-title';
          const warnIcon = document.createElement('span');
          warnIcon.className = 'material-symbols-outlined';
          warnIcon.style.fontSize = '16px';
          warnIcon.setAttribute('aria-hidden', 'true');
          warnIcon.textContent = risk.onAllowlist ? 'verified_user' : 'warning';
          const titleTxt = document.createElement('span');
          titleTxt.textContent = risk.onAllowlist
            ? 'Intrusive Tool (Allowlisted Target)'
            : (risk.warningLevel === 'strong' ? 'External Intrusive Scan Warning' : 'Intrusive Tool Confirmation Required');
          title.appendChild(warnIcon);
          title.appendChild(titleTxt);

          const desc = document.createElement('div');
          desc.className = 'ql-auth-desc';
          desc.textContent = risk.message;

          gate.appendChild(title);
          gate.appendChild(desc);

          if (risk.requiresCheckbox) {
            const row = document.createElement('div');
            row.className = 'ql-auth-check-row';

            const chkLabel = document.createElement('label');
            chkLabel.className = 'ql-checkbox-label';
            const chk = document.createElement('input');
            chk.type = 'checkbox';
            chk.checked = isAuthorizedChecked;
            chk.addEventListener('change', function () {
              isAuthorizedChecked = chk.checked;
              launchBtn.disabled = !isAuthorizedChecked;
            });
            const chkText = document.createElement('span');
            chkText.textContent = 'I am authorised to test this target';
            chkLabel.appendChild(chk);
            chkLabel.appendChild(chkText);
            row.appendChild(chkLabel);

            const normHost = normalizeTargetHost(currentValues.target);
            if (normHost) {
              const saveAllowBtn = document.createElement('button');
              saveAllowBtn.type = 'button';
              saveAllowBtn.className = 'ql-save-allowlist-btn';
              saveAllowBtn.textContent = 'Trust & allowlist "' + normHost + '"';
              saveAllowBtn.addEventListener('click', function () {
                addToAllowlist(normHost);
                render();
              });
              row.appendChild(saveAllowBtn);
            }

            gate.appendChild(row);
            launchBtn.disabled = !isAuthorizedChecked;
          } else {
            launchBtn.disabled = false;
          }

          authSlot.appendChild(gate);
        } else {
          launchBtn.disabled = false;
        }
      }

      targetInput.addEventListener('input', function () {
        currentValues.target = targetInput.value;
        targetInput.classList.remove('is-invalid');
        errorEl.textContent = '';
        errorEl.classList.remove('is-visible');
        syncAuthAndValidation();
      });

      targetInput.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') {
          e.preventDefault();
          launchBtn.click();
        } else if (e.key === 'Escape') {
          close();
        }
      });

      launchBtn.addEventListener('click', async function () {
        const check = validateTargetInput(meta.targetKind, currentValues.target);
        if (!check.valid) {
          targetInput.classList.add('is-invalid');
          errorEl.textContent = check.error;
          errorEl.classList.add('is-visible');
          targetInput.focus();
          return;
        }

        currentValues.target = check.value;
        const risk = evaluateAuthorizationRisk(meta.id, currentValues, check.value);
        if (risk.requiresCheckbox && !isAuthorizedChecked) {
          return;
        }

        saveLastTarget(meta.id, check.value);
        if (risk.intrusive && risk.onAllowlist) {
          _seenAllowlistNotices.add(meta.backendTool + '::' + normalizeTargetHost(check.value));
        }

        if (risk.intrusive && typeof cfg.onAuthorizeLog === 'function') {
          try {
            await cfg.onAuthorizeLog({
              tool: meta.backendTool,
              target: check.value,
              profile: currentValues.scan_type || currentValues.scan_mode || currentValues.profile || '',
              allowlisted: risk.onAllowlist,
              confirmed: true
            });
          } catch (e) { /* do not block launch if audit logging fails */ }
        }

        const prompt = buildLaunchPrompt(meta.id, currentValues);
        close();
        if (prompt && typeof cfg.onLaunch === 'function') {
          cfg.onLaunch(prompt);
        }
      });

      containerEl.appendChild(bar);
      syncAuthAndValidation();
    }

    return {
      open: open,
      close: close,
      isOpen: function () { return activeToolId !== null; }
    };
  }

  /* ========================================================================
     Phase 4 — Shared ARIA Listbox, Slash Palette, @Mentions & Ctrl/Cmd+K
     ======================================================================== */
  const SLASH_COMMANDS = [
    { id: 'nmap', label: '/nmap', desc: 'Network discovery & port enumeration (Quick Launch)', icon: 'radar', badge: 'Scanner', kind: 'tool', toolId: 'nmap' },
    { id: 'zap', label: '/zap', desc: 'OWASP ZAP web application vulnerability scan', icon: 'bug_report', badge: 'Intrusive', kind: 'tool', toolId: 'zap' },
    { id: 'ssl', label: '/ssl', desc: 'SSL/TLS certificate & cipher suite audit', icon: 'lock_reset', badge: 'Scanner', kind: 'tool', toolId: 'ssl' },
    { id: 'sqli', label: '/sqli', desc: 'SQLMap database injection probe', icon: 'database', badge: 'Intrusive', kind: 'tool', toolId: 'sqli' },
    { id: 'sniffer', label: '/sniffer', desc: 'Real-time network packet capture', icon: 'settings_input_antenna', badge: 'Scanner', kind: 'tool', toolId: 'sniffer' },
    { id: 'api', label: '/api', desc: 'OpenAPI / REST endpoint security scan', icon: 'api', badge: 'Intrusive', kind: 'tool', toolId: 'api' },
    { id: 'killchain', label: '/killchain', desc: 'Multi-stage Kill Chain security audit', icon: 'account_tree', badge: 'Intrusive', kind: 'tool', toolId: 'killchain' },
    { id: 'semgrep', label: '/semgrep', desc: 'Static source code SAST repository audit', icon: 'terminal', badge: 'Scanner', kind: 'tool', toolId: 'semgrep' },
    { id: 'schedule', label: '/schedule', desc: 'Schedule a recurring automated security scan', icon: 'schedule', badge: 'Command', kind: 'prefill', text: 'Schedule a weekly recurring scan for nmap on target ' },
    { id: 'cve', label: '/cve', desc: 'Look up CVE/CWE advisory details and fixes', icon: 'shield', badge: 'KB', kind: 'prefill', text: 'Lookup CVE-' }
  ];

  const FALLBACK_STARTERS = [
    { title: 'Scan a target', desc: 'Run an Nmap discovery or ZAP audit on an IP, domain, or URL.', icon: 'radar', action: 'quicklaunch', toolId: 'nmap' },
    { title: 'Analyze latest report', desc: 'Summarize my latest vulnerability report and prioritize critical fixes.', icon: 'troubleshoot', action: 'prefill' },
    { title: 'Check CVE / CWE', desc: 'Explain CVE-2024-3094 impact, affected versions, and remediation steps.', icon: 'shield', action: 'prefill' },
    { title: 'Schedule recurring audit', desc: 'Schedule a weekly automated vulnerability scan on a target.', icon: 'schedule', action: 'prefill' }
  ];

  let _listboxCounter = 0;

  /**
   * Reusable accessible ARIA listbox component (`role="listbox"`, `aria-activedescendant`)
   * shared by `/` slash menu, `@` mention picker, and `Ctrl/Cmd+K` global palette.
   */
  function createCommandListbox(options) {
    const opts = options || {};
    const containerEl = opts.containerEl;
    const inputEl = opts.inputEl;
    if (!containerEl) return null;

    const uid = 'ns-lb-' + (++_listboxCounter);
    const listEl = document.createElement('div');
    listEl.className = 'command-listbox';
    listEl.id = uid;
    listEl.setAttribute('role', 'listbox');
    containerEl.innerHTML = '';
    containerEl.appendChild(listEl);

    if (inputEl && typeof inputEl.setAttribute === 'function') {
      inputEl.setAttribute('aria-controls', uid);
      inputEl.setAttribute('aria-expanded', 'false');
    }

    let items = [];
    let activeIndex = -1;
    let isOpenState = false;

    function syncActiveDom() {
      const btnNodes = listEl.querySelectorAll('.command-listbox-item');
      btnNodes.forEach(function (node, idx) {
        const isActive = idx === activeIndex;
        node.classList.toggle('is-active', isActive);
        node.setAttribute('aria-selected', isActive ? 'true' : 'false');
        if (isActive && inputEl && typeof inputEl.setAttribute === 'function') {
          inputEl.setAttribute('aria-activedescendant', node.id);
          if (typeof node.scrollIntoView === 'function') {
            node.scrollIntoView({ block: 'nearest' });
          }
        }
      });
      if ((activeIndex < 0 || btnNodes.length === 0) && inputEl && typeof inputEl.removeAttribute === 'function') {
        inputEl.removeAttribute('aria-activedescendant');
      }
    }

    function renderList(nextItems) {
      items = Array.isArray(nextItems) ? nextItems : [];
      listEl.innerHTML = '';

      if (items.length === 0) {
        activeIndex = -1;
        const empty = document.createElement('div');
        empty.className = 'command-listbox-empty';
        empty.textContent = opts.emptyText || 'No matching items';
        listEl.appendChild(empty);
        syncActiveDom();
        return;
      }

      activeIndex = 0;
      let lastGroup = null;

      items.forEach(function (item, idx) {
        if (item.group && item.group !== lastGroup) {
          lastGroup = item.group;
          const grp = document.createElement('div');
          grp.className = 'command-listbox-group';
          grp.textContent = item.group;
          listEl.appendChild(grp);
        }

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.id = uid + '-opt-' + idx;
        btn.className = 'command-listbox-item' + (idx === 0 ? ' is-active' : '');
        btn.setAttribute('role', 'option');
        btn.setAttribute('aria-selected', idx === 0 ? 'true' : 'false');

        const iconBox = document.createElement('span');
        iconBox.className = 'cmd-item-icon';
        iconBox.setAttribute('aria-hidden', 'true');
        const iconSpan = document.createElement('span');
        iconSpan.className = 'material-symbols-outlined';
        iconSpan.textContent = item.icon || 'chevron_right';
        iconBox.appendChild(iconSpan);

        const body = document.createElement('span');
        body.className = 'cmd-item-body';
        const title = document.createElement('span');
        title.className = 'cmd-item-title';
        title.textContent = String(item.label || item.id || '');
        body.appendChild(title);

        if (item.desc) {
          const desc = document.createElement('span');
          desc.className = 'cmd-item-desc';
          desc.textContent = String(item.desc);
          body.appendChild(desc);
        }

        btn.appendChild(iconBox);
        btn.appendChild(body);

        if (item.badge) {
          const badge = document.createElement('span');
          badge.className = 'cmd-item-badge';
          badge.textContent = String(item.badge);
          btn.appendChild(badge);
        }

        btn.addEventListener('mouseenter', function () {
          activeIndex = idx;
          syncActiveDom();
        });
        btn.addEventListener('click', function (e) {
          if (e && typeof e.preventDefault === 'function') e.preventDefault();
          const chosen = items[idx];
          if (chosen && typeof opts.onSelect === 'function') {
            opts.onSelect(chosen);
          }
        });

        listEl.appendChild(btn);
      });

      syncActiveDom();
    }

    function open(nextItems) {
      if (Array.isArray(nextItems)) renderList(nextItems);
      isOpenState = true;
      containerEl.classList.add('is-open');
      if (inputEl && typeof inputEl.setAttribute === 'function') {
        inputEl.setAttribute('aria-expanded', 'true');
      }
      syncActiveDom();
    }

    function close() {
      isOpenState = false;
      activeIndex = -1;
      containerEl.classList.remove('is-open');
      if (inputEl && typeof inputEl.setAttribute === 'function') {
        inputEl.setAttribute('aria-expanded', 'false');
        inputEl.removeAttribute('aria-activedescendant');
      }
    }

    function move(delta) {
      if (!isOpenState || items.length === 0) return;
      activeIndex = (activeIndex + delta + items.length) % items.length;
      syncActiveDom();
    }

    function selectCurrent() {
      if (!isOpenState || activeIndex < 0 || activeIndex >= items.length) return false;
      const chosen = items[activeIndex];
      if (chosen && typeof opts.onSelect === 'function') {
        opts.onSelect(chosen);
      }
      return true;
    }

    return {
      open: open,
      close: close,
      setItems: renderList,
      move: move,
      selectCurrent: selectCurrent,
      isOpen: function () { return isOpenState; },
      getActiveItem: function () { return (activeIndex >= 0 && activeIndex < items.length) ? items[activeIndex] : null; }
    };
  }

  /**
   * Coordinates `/` slash commands and `@` mentions picker + composer chips for `#user-input`.
   */
  function createComposerPalettes(options) {
    const cfg = options || {};
    const inputEl = cfg.inputEl;
    const slashMenuEl = cfg.slashMenuEl;
    const mentionMenuEl = cfg.mentionMenuEl;
    const mentionsRowEl = cfg.mentionsRowEl;
    if (!inputEl) return null;

    let selectedMentions = [];
    let activeMentionRange = null; // { start, end }

    function renderMentionChips() {
      if (!mentionsRowEl) return;
      mentionsRowEl.innerHTML = '';
      if (selectedMentions.length === 0) {
        mentionsRowEl.style.display = 'none';
        return;
      }
      mentionsRowEl.style.display = 'flex';
      selectedMentions.forEach(function (ref, idx) {
        const chip = document.createElement('span');
        chip.className = 'mention-chip';

        const icon = document.createElement('span');
        icon.className = 'material-symbols-outlined';
        icon.setAttribute('aria-hidden', 'true');
        icon.textContent = ref.type === 'target' ? 'dns' : (ref.type === 'report' ? 'description' : 'radar');

        const lbl = document.createElement('span');
        lbl.textContent = '@' + (ref.display || ref.label);

        const rm = document.createElement('button');
        rm.type = 'button';
        rm.className = 'mention-chip-remove';
        rm.setAttribute('aria-label', 'Remove mention ' + ref.label);
        rm.textContent = '×';
        rm.addEventListener('click', function () {
          selectedMentions.splice(idx, 1);
          renderMentionChips();
          if (typeof cfg.onMentionsChange === 'function') cfg.onMentionsChange(selectedMentions);
        });

        chip.appendChild(icon);
        chip.appendChild(lbl);
        chip.appendChild(rm);
        mentionsRowEl.appendChild(chip);
      });
    }

    function addMention(item) {
      if (!item || !item.id) return;
      const exists = selectedMentions.some(function (m) { return m.type === item.type && m.id === item.id; });
      if (!exists) {
        selectedMentions.push({
          type: item.type,
          id: item.id,
          label: item.label,
          display: item.shortLabel || item.label
        });
        renderMentionChips();
        if (typeof cfg.onMentionsChange === 'function') cfg.onMentionsChange(selectedMentions);
      }
    }

    const slashListbox = slashMenuEl ? createCommandListbox({
      containerEl: slashMenuEl,
      inputEl: inputEl,
      emptyText: 'No matching slash command',
      onSelect: function (cmd) {
        slashListbox.close();
        if (cmd.kind === 'tool' && cmd.toolId) {
          inputEl.value = '';
          if (typeof cfg.onInputChange === 'function') cfg.onInputChange();
          if (typeof cfg.onOpenTool === 'function') cfg.onOpenTool(cmd.toolId);
        } else if (cmd.kind === 'prefill') {
          inputEl.value = cmd.text || '';
          inputEl.focus();
          if (typeof cfg.onInputChange === 'function') cfg.onInputChange();
        }
      }
    }) : null;

    const mentionListbox = mentionMenuEl ? createCommandListbox({
      containerEl: mentionMenuEl,
      inputEl: inputEl,
      emptyText: 'No targets, scans, or reports found',
      onSelect: function (item) {
        mentionListbox.close();
        addMention(item);
        const val = inputEl.value || '';
        if (activeMentionRange) {
          const before = val.slice(0, activeMentionRange.start);
          const after = val.slice(activeMentionRange.end);
          inputEl.value = before + after;
          activeMentionRange = null;
        }
        inputEl.focus();
        if (typeof cfg.onInputChange === 'function') cfg.onInputChange();
      }
    }) : null;

    function buildMentionItems(query) {
      const src = (typeof cfg.getMentionSources === 'function') ? (cfg.getMentionSources() || {}) : {};
      const q = String(query || '').toLowerCase();
      const out = [];

      (src.targets || []).forEach(function (t) {
        const lbl = t.label || t.id;
        if (!q || lbl.toLowerCase().includes(q)) {
          out.push({ type: 'target', id: t.id, label: lbl, shortLabel: lbl, desc: 'Saved target', icon: 'dns', badge: 'Target', group: 'Targets' });
        }
      });
      (src.scans || []).forEach(function (s) {
        const lbl = s.label || s.id;
        if (!q || lbl.toLowerCase().includes(q)) {
          out.push({ type: 'scan', id: s.id, label: lbl, shortLabel: 'scan-' + s.id, desc: (s.finding_count || 0) + ' findings · ' + (s.status || 'Done'), icon: 'radar', badge: 'Scan', group: 'Recent Scans' });
        }
      });
      (src.reports || []).forEach(function (r) {
        const lbl = r.label || r.id;
        if (!q || lbl.toLowerCase().includes(q)) {
          out.push({ type: 'report', id: r.id, label: lbl, shortLabel: lbl, desc: r.scanner ? (r.scanner + ' report') : 'Saved PDF report', icon: 'description', badge: 'Report', group: 'Reports' });
        }
      });
      return out.slice(0, 12);
    }

    function evaluateInput() {
      const val = inputEl.value || '';
      const slashMatch = val.match(/^\/([a-z0-9_-]*)$/i);
      if (slashMatch && slashListbox) {
        if (mentionListbox) mentionListbox.close();
        const q = slashMatch[1].toLowerCase();
        const filtered = SLASH_COMMANDS.filter(function (c) {
          return !q || c.label.toLowerCase().includes(q) || c.desc.toLowerCase().includes(q);
        });
        slashListbox.open(filtered);
        return;
      } else if (slashListbox && slashListbox.isOpen()) {
        slashListbox.close();
      }

      const caret = (typeof inputEl.selectionStart === 'number') ? inputEl.selectionStart : val.length;
      const beforeCaret = val.slice(0, caret);
      const mentionMatch = beforeCaret.match(/(^|\s)@([a-zA-Z0-9._:/-]*)$/);
      if (mentionMatch && mentionListbox) {
        const prefixLen = mentionMatch[1].length;
        const start = beforeCaret.length - mentionMatch[0].length + prefixLen;
        activeMentionRange = { start: start, end: caret };
        mentionListbox.open(buildMentionItems(mentionMatch[2]));
        return;
      } else if (mentionListbox && mentionListbox.isOpen()) {
        activeMentionRange = null;
        mentionListbox.close();
      }
    }

    inputEl.addEventListener('input', evaluateInput);

    // Capturing keydown on inputEl before normal Enter-send listener runs
    inputEl.addEventListener('keydown', function (e) {
      const activeLb = (slashListbox && slashListbox.isOpen())
        ? slashListbox
        : ((mentionListbox && mentionListbox.isOpen()) ? mentionListbox : null);
      if (!activeLb) return;

      if (e.key === 'ArrowDown') {
        e.preventDefault();
        e.stopImmediatePropagation();
        activeLb.move(1);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        e.stopImmediatePropagation();
        activeLb.move(-1);
      } else if (e.key === 'Enter' || e.key === 'Tab') {
        e.preventDefault();
        e.stopImmediatePropagation();
        activeLb.selectCurrent();
      } else if (e.key === 'Escape') {
        e.preventDefault();
        e.stopImmediatePropagation();
        activeLb.close();
      }
    });

    renderMentionChips();

    return {
      isAnyMenuOpen: function () {
        return !!((slashListbox && slashListbox.isOpen()) || (mentionListbox && mentionListbox.isOpen()));
      },
      closeAll: function () {
        if (slashListbox) slashListbox.close();
        if (mentionListbox) mentionListbox.close();
      },
      triggerSlash: function () {
        inputEl.value = '/';
        inputEl.focus();
        evaluateInput();
        if (typeof cfg.onInputChange === 'function') cfg.onInputChange();
      },
      getContextRefs: function () {
        return selectedMentions.map(function (m) {
          return { type: m.type, id: m.id, label: m.label };
        });
      },
      clearMentions: function () {
        selectedMentions = [];
        renderMentionChips();
        if (typeof cfg.onMentionsChange === 'function') cfg.onMentionsChange(selectedMentions);
      }
    };
  }

  /**
   * Global Ctrl/Cmd+K Command Palette reusing `createCommandListbox`.
   */
  function createGlobalCommandPalette(options) {
    const cfg = options || {};
    const backdropEl = cfg.backdropEl;
    if (!backdropEl) return null;

    backdropEl.innerHTML = '';
    const modal = document.createElement('div');
    modal.className = 'cmd-palette-modal';
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-modal', 'true');
    modal.setAttribute('aria-label', 'Command Palette');

    const searchRow = document.createElement('div');
    searchRow.className = 'cmd-palette-search-row';
    const searchIcon = document.createElement('span');
    searchIcon.className = 'material-symbols-outlined';
    searchIcon.setAttribute('aria-hidden', 'true');
    searchIcon.textContent = 'search';

    const searchInput = document.createElement('input');
    searchInput.type = 'text';
    searchInput.className = 'cmd-palette-input';
    searchInput.setAttribute('role', 'combobox');
    searchInput.setAttribute('autocomplete', 'off');
    searchInput.placeholder = 'Type a command, scanner, model, or search history...';

    searchRow.appendChild(searchIcon);
    searchRow.appendChild(searchInput);

    const listWrap = document.createElement('div');
    const footer = document.createElement('div');
    footer.className = 'cmd-palette-footer';
    const fLeft = document.createElement('span');
    fLeft.textContent = '↑↓ Navigate · Enter Execute · Esc Close';
    const fRight = document.createElement('span');
    fRight.textContent = 'NetShield Palette';
    footer.appendChild(fLeft);
    footer.appendChild(fRight);

    modal.appendChild(searchRow);
    modal.appendChild(listWrap);
    modal.appendChild(footer);
    backdropEl.appendChild(modal);

    let allCommands = [];
    let lastFocusedEl = null;

    const listbox = createCommandListbox({
      containerEl: listWrap,
      inputEl: searchInput,
      emptyText: 'No matching commands or sessions',
      onSelect: function (cmd) {
        close();
        if (typeof cmd.run === 'function') cmd.run();
      }
    });

    function filterCommands() {
      const q = (searchInput.value || '').trim().toLowerCase();
      const matched = allCommands.filter(function (c) {
        if (!q) return true;
        return (c.label || '').toLowerCase().includes(q) ||
               (c.desc || '').toLowerCase().includes(q) ||
               (c.group || '').toLowerCase().includes(q);
      });
      listbox.open(matched.slice(0, 18));
    }

    function open() {
      lastFocusedEl = (typeof document !== 'undefined') ? document.activeElement : null;
      allCommands = (typeof cfg.getCommands === 'function') ? (cfg.getCommands() || []) : [];
      searchInput.value = '';
      backdropEl.classList.add('is-open');
      filterCommands();
      searchInput.focus();
    }

    function close() {
      backdropEl.classList.remove('is-open');
      listbox.close();
      if (typeof cfg.onClose === 'function') {
        cfg.onClose();
      } else if (lastFocusedEl && typeof lastFocusedEl.focus === 'function') {
        lastFocusedEl.focus();
      }
      lastFocusedEl = null;
    }

    searchInput.addEventListener('input', filterCommands);
    searchInput.addEventListener('keydown', function (e) {
      if (e.key === 'Tab') {
        e.preventDefault();
        searchInput.focus();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        listbox.move(1);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        listbox.move(-1);
      } else if (e.key === 'Enter') {
        e.preventDefault();
        listbox.selectCurrent();
      } else if (e.key === 'Escape') {
        e.preventDefault();
        close();
      }
    });

    backdropEl.addEventListener('click', function (e) {
      if (e.target === backdropEl) close();
    });

    return {
      open: open,
      close: close,
      toggle: function () {
        if (backdropEl.classList.contains('is-open')) close();
        else open();
      },
      isOpen: function () { return backdropEl.classList.contains('is-open'); }
    };
  }

  /* ========================================================================
     Phase 5 — Real Pipeline Indicator, Incremental Streaming, Sticky Scroll
     ======================================================================== */

  /**
   * Creates an inline pipeline status pill inside a reserved-height slot
   * with neutral fallback ("Thinking..."), shimmer, and live elapsed timer (0.0s).
   */
  function createPipelinePill(initialLabel) {
    const slot = document.createElement('div');
    slot.className = 'pipeline-stage-slot';

    const pill = document.createElement('div');
    pill.className = 'pipeline-stage-pill is-active';

    const dot = document.createElement('span');
    dot.className = 'pipeline-dot';

    const labelEl = document.createElement('span');
    labelEl.className = 'pipeline-stage-label';
    labelEl.textContent = initialLabel || 'Thinking…';

    const elapsedEl = document.createElement('span');
    elapsedEl.className = 'pipeline-elapsed';
    elapsedEl.textContent = '0.0s';

    pill.appendChild(dot);
    pill.appendChild(labelEl);
    pill.appendChild(elapsedEl);
    slot.appendChild(pill);

    const startedAt = Date.now();
    let timerId = null;
    if (typeof setInterval === 'function') {
      timerId = setInterval(function () {
        const secs = ((Date.now() - startedAt) / 1000).toFixed(1);
        elapsedEl.textContent = secs + 's';
      }, 100);
    }

    function stopTimer() {
      if (timerId !== null && typeof clearInterval === 'function') {
        clearInterval(timerId);
        timerId = null;
      }
    }

    return {
      el: slot,
      pill: pill,
      setStage: function (text) {
        if (text) labelEl.textContent = String(text);
        pill.classList.remove('is-fading');
        pill.classList.add('is-active');
      },
      fadeOut: function () {
        stopTimer();
        pill.classList.remove('is-active');
        pill.classList.add('is-fading');
      },
      destroy: function () {
        stopTimer();
        slot.style.display = 'none';
      }
    };
  }

  /**
   * Splits markdown text into completed top-level blocks and a single open tail block,
   * respecting fenced code blocks (``` or ~~~) so open code blocks are never split mid-fence.
   */
  function splitMarkdownBlocks(markdownText) {
    const src = String(markdownText || '');
    if (!src) return { completedBlocks: [], tailBlock: '' };

    const lines = src.split('\n');
    const blocks = [];
    let current = [];
    let fenceMarker = null;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const fenceMatch = line.match(/^\s*(`{3,}|~{3,})/);
      if (fenceMatch) {
        const markerChar = fenceMatch[1][0];
        if (!fenceMarker) {
          fenceMarker = markerChar;
        } else if (fenceMarker === markerChar && line.trim().length >= 3) {
          fenceMarker = null;
        }
      }

      if (!fenceMarker && line.trim() === '' && current.length > 0) {
        blocks.push(current.join('\n'));
        current = [];
      } else {
        current.push(line);
      }
    }

    if (current.length > 0) {
      blocks.push(current.join('\n'));
    }

    if (blocks.length === 0) {
      return { completedBlocks: [], tailBlock: '' };
    }

    // If text ended with blank line outside fence, last block may still be appended to or is finalized;
    // keep the very last block as tailBlock so active block updates cleanly, freeze all prior blocks!
    const tailBlock = blocks[blocks.length - 1];
    const completedBlocks = blocks.slice(0, -1);
    return { completedBlocks: completedBlocks, tailBlock: tailBlock };
  }

  /**
   * rAF-throttled incremental block markdown renderer:
   *  - Buffers tokens cleanly and flushes at most once per animation frame
   *  - Finalised blocks are parsed & mounted once and left untouched
   *  - Only the trailing block re-renders per frame; finish() runs one full parse on `done`
   */
  function createIncrementalMarkdownRenderer(options) {
    const opts = options || {};
    const contentEl = opts.contentEl;
    const parseBlock = opts.parseBlock || function (b) { return sanitizeHtml(b); };
    const parseFull = opts.parseFull || function (t) { return sanitizeHtml(t); };
    const onFlush = opts.onFlush || null;

    let fullText = '';
    let committedCount = 0;
    let rafHandle = null;
    let tailEl = null;

    const sched = (typeof globalScope.requestAnimationFrame === 'function')
      ? function (fn) { return globalScope.requestAnimationFrame(fn); }
      : function (fn) { return setTimeout(fn, 16); };

    const cancelSched = (typeof globalScope.cancelAnimationFrame === 'function')
      ? function (h) { globalScope.cancelAnimationFrame(h); }
      : function (h) { clearTimeout(h); };

    function ensureTailEl() {
      if (!tailEl && contentEl) {
        tailEl = document.createElement('div');
        tailEl.className = 'md-block-tail';
        contentEl.appendChild(tailEl);
      }
      return tailEl;
    }

    function flush() {
      rafHandle = null;
      if (!contentEl) return;

      const split = splitMarkdownBlocks(fullText);
      const tail = ensureTailEl();

      // Commit newly completed blocks ONCE before tailEl
      while (committedCount < split.completedBlocks.length) {
        const blockDiv = document.createElement('div');
        blockDiv.className = 'md-block';
        blockDiv.innerHTML = parseBlock(split.completedBlocks[committedCount]);
        contentEl.insertBefore(blockDiv, tail);
        committedCount++;
      }

      if (tail) {
        tail.innerHTML = split.tailBlock ? parseBlock(split.tailBlock) : '';
      }

      if (typeof onFlush === 'function') onFlush(fullText);
    }

    return {
      pushToken: function (chunk) {
        if (!chunk) return;
        fullText += String(chunk);
        if (rafHandle === null) {
          rafHandle = sched(flush);
        }
      },
      getText: function () { return fullText; },
      finish: function (overrideText) {
        if (rafHandle !== null) {
          cancelSched(rafHandle);
          rafHandle = null;
        }
        if (typeof overrideText === 'string') {
          fullText = overrideText;
        }
        tailEl = null;
        committedCount = 0;
        if (contentEl) {
          contentEl.innerHTML = parseFull(fullText);
        }
        return fullText;
      },
      cancel: function () {
        if (rafHandle !== null) {
          cancelSched(rafHandle);
          rafHandle = null;
        }
      }
    };
  }

  /**
   * Smart sticky auto-scroller:
   *  - Auto-scrolls during streaming only when within `thresholdPx` (80px) of bottom
   *  - Shows floating "Jump to latest ↓" button with unread dot when scrolled up
   */
  function createSmartScroller(options) {
    const opts = options || {};
    const scrollEl = opts.scrollEl;
    const jumpBtnEl = opts.jumpBtnEl;
    const threshold = (typeof opts.thresholdPx === 'number') ? opts.thresholdPx : 80;

    function isNearBottom() {
      if (!scrollEl) return true;
      const dist = scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight;
      return dist <= threshold;
    }

    function setJumpVisible(visible, unread) {
      if (!jumpBtnEl) return;
      jumpBtnEl.classList.toggle('is-visible', !!visible);
      if (typeof unread === 'boolean') {
        jumpBtnEl.classList.toggle('has-unread', unread);
      }
    }

    function forceScrollToBottom() {
      if (!scrollEl) return;
      const doScroll = function () {
        scrollEl.scrollTop = scrollEl.scrollHeight;
        setJumpVisible(false, false);
      };
      if (typeof globalScope.requestAnimationFrame === 'function') {
        globalScope.requestAnimationFrame(doScroll);
      } else {
        doScroll();
      }
    }

    function scrollIfSticky() {
      if (!scrollEl) return;
      if (isNearBottom()) {
        forceScrollToBottom();
      } else {
        setJumpVisible(true, true);
      }
    }

    if (scrollEl && typeof scrollEl.addEventListener === 'function') {
      scrollEl.addEventListener('scroll', function () {
        if (isNearBottom()) {
          setJumpVisible(false, false);
        } else {
          setJumpVisible(true);
        }
      });
    }

    if (jumpBtnEl && typeof jumpBtnEl.addEventListener === 'function') {
      jumpBtnEl.addEventListener('click', forceScrollToBottom);
    }

    return {
      isNearBottom: isNearBottom,
      scrollIfSticky: scrollIfSticky,
      forceScrollToBottom: forceScrollToBottom,
      resetUnread: function () { setJumpVisible(!isNearBottom(), false); }
    };
  }

  /**
   * Lazy windowed history loader:
   *  - Renders the latest `initialWindow` (default 24) messages immediately
   *  - Loads earlier slices on scroll-up or click, preserving exact scroll offset
   */
  function mountLazyHistory(options) {
    const opts = options || {};
    const scrollEl = opts.scrollEl;
    const historyEl = opts.historyEl;
    const messages = Array.isArray(opts.messages) ? opts.messages : [];
    const initialWindow = (typeof opts.initialWindow === 'number') ? opts.initialWindow : 24;
    const batchSize = (typeof opts.batchSize === 'number') ? opts.batchSize : 24;
    const renderMessage = opts.renderMessage;

    if (!historyEl || typeof renderMessage !== 'function') return { destroy: function () {} };

    let startIndex = Math.max(0, messages.length - initialWindow);
    let bannerEl = null;

    function updateBanner() {
      if (bannerEl && bannerEl.parentNode) {
        bannerEl.parentNode.removeChild(bannerEl);
      }
      bannerEl = null;
      if (startIndex <= 0) return;

      bannerEl = document.createElement('div');
      bannerEl.className = 'history-load-older';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'history-load-older-btn';
      btn.textContent = 'Load earlier messages (' + startIndex + ' remaining)';
      btn.addEventListener('click', loadPreviousBatch);
      bannerEl.appendChild(btn);
      historyEl.insertBefore(bannerEl, historyEl.firstChild);
    }

    function loadPreviousBatch() {
      if (startIndex <= 0) return;
      const nextStart = Math.max(0, startIndex - batchSize);
      const prevHeight = scrollEl ? scrollEl.scrollHeight : 0;

      // Render older slice cleanly using a temporary fragment or inserting in order before existing first message
      const anchorNode = bannerEl ? bannerEl.nextSibling : historyEl.firstChild;
      const renderedSlice = [];
      for (let i = nextStart; i < startIndex; i++) {
        renderedSlice.push(renderMessage(messages[i], i, i === messages.length - 1));
      }
      // Move newly appended rows before anchorNode so chronological order is preserved
      renderedSlice.forEach(function (rowEl) {
        if (rowEl && anchorNode && rowEl.parentNode === historyEl) {
          historyEl.insertBefore(rowEl, anchorNode);
        }
      });

      startIndex = nextStart;
      updateBanner();

      if (scrollEl) {
        const delta = scrollEl.scrollHeight - prevHeight;
        if (delta > 0) scrollEl.scrollTop += delta;
      }
    }

    // Initial render of latest window
    for (let i = startIndex; i < messages.length; i++) {
      renderMessage(messages[i], i, i === messages.length - 1);
    }
    updateBanner();

    function onScroll() {
      if (startIndex > 0 && scrollEl && scrollEl.scrollTop < 100) {
        loadPreviousBatch();
      }
    }

    if (scrollEl && typeof scrollEl.addEventListener === 'function') {
      scrollEl.addEventListener('scroll', onScroll);
    }

    return {
      loadPreviousBatch: loadPreviousBatch,
      getRemainingCount: function () { return startIndex; },
      destroy: function () {
        if (scrollEl && typeof scrollEl.removeEventListener === 'function') {
          scrollEl.removeEventListener('scroll', onScroll);
        }
      }
    };
  }

  /* ========================================================================
     Phase 6 — Finding Cards, Scan Diff, Inspector Panel & Entity Linker
     ======================================================================== */
  const SEVERITY_META = {
    critical: { label: 'Critical', icon: 'error' },
    high: { label: 'High', icon: 'warning' },
    medium: { label: 'Medium', icon: 'info' },
    low: { label: 'Low', icon: 'check_circle' },
    info: { label: 'Info', icon: 'help' }
  };

  function _createSeverityPill(sev) {
    const key = SEVERITY_META[sev] ? sev : 'info';
    const meta = SEVERITY_META[key];
    const pill = document.createElement('span');
    pill.className = 'sev-pill sev-' + key;
    const ico = document.createElement('span');
    ico.className = 'material-symbols-outlined';
    ico.setAttribute('aria-hidden', 'true');
    ico.textContent = meta.icon;
    const txt = document.createElement('span');
    txt.textContent = meta.label;
    pill.appendChild(ico);
    pill.appendChild(txt);
    return pill;
  }

  function _buildSparklineSvg(points) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('class', 'diff-sparkline');
    svg.setAttribute('viewBox', '0 0 48 16');
    svg.setAttribute('aria-hidden', 'true');
    const arr = (Array.isArray(points) && points.length >= 2) ? points : [0, 0];
    const maxV = Math.max(1, Math.max.apply(null, arr));
    const coords = arr.map(function (val, idx) {
      const x = Math.round((idx / Math.max(1, arr.length - 1)) * 44) + 2;
      const y = 14 - Math.round((val / maxV) * 11);
      return x + ',' + y;
    }).join(' ');
    const poly = document.createElementNS(ns, 'polyline');
    poly.setAttribute('fill', 'none');
    poly.setAttribute('stroke', 'currentColor');
    poly.setAttribute('stroke-width', '1.8');
    poly.setAttribute('points', coords);
    svg.appendChild(poly);
    return svg;
  }

  /**
   * Renders structured Finding[] cards grouped by severity with filter toggles,
   * scan diff badges (+ SVG sparkline), collapsible evidence, and action buttons.
   */
  function renderFindingsGroup(rawFindings, scanDiff, handlers) {
    if (!Array.isArray(rawFindings) || rawFindings.length === 0) return null;
    const h = handlers || {};
    const findings = rawFindings.map(normalizeFinding).filter(Boolean).map(function (f, idx) {
      const raw = rawFindings[idx] || {};
      f.raw_ref = raw.raw_ref || '';
      f.fingerprint = raw.fingerprint || '';
      return f;
    });
    if (findings.length === 0) return null;

    const section = document.createElement('div');
    section.className = 'findings-section';

    let activeSevFilter = 'all';
    let activeStatusFilter = 'all';

    // Optional 6.4 Scan Diff bar
    if (scanDiff && scanDiff.counts) {
      const diffBar = document.createElement('div');
      diffBar.className = 'scan-diff-bar';

      const statuses = [
        { key: 'new', label: (scanDiff.counts.new || 0) + ' new' },
        { key: 'fixed', label: (scanDiff.counts.fixed || 0) + ' fixed' },
        { key: 'regressed', label: (scanDiff.counts.regressed || 0) + ' regressed' }
      ];
      statuses.forEach(function (st) {
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'diff-status-chip';
        chip.textContent = st.label;
        chip.addEventListener('click', function () {
          activeStatusFilter = (activeStatusFilter === st.key) ? 'all' : st.key;
          diffBar.querySelectorAll('.diff-status-chip').forEach(function (c) { c.classList.remove('is-active'); });
          if (activeStatusFilter !== 'all') chip.classList.add('is-active');
          renderGroups();
        });
        diffBar.appendChild(chip);
      });

      const sinceLbl = document.createElement('span');
      sinceLbl.className = 'diff-since-label';
      sinceLbl.textContent = 'since ' + (scanDiff.since || 'previous scan');
      diffBar.appendChild(sinceLbl);

      if (typeof document.createElementNS === 'function') {
        diffBar.appendChild(_buildSparklineSvg(scanDiff.sparkline));
      }
      section.appendChild(diffBar);
    }

    // Sticky severity summary bar
    const sevOrder = ['critical', 'high', 'medium', 'low', 'info'];
    const summaryBar = document.createElement('div');
    summaryBar.className = 'findings-summary-bar';
    const filterRow = document.createElement('div');
    filterRow.className = 'findings-sev-filters';

    const allChip = document.createElement('button');
    allChip.type = 'button';
    allChip.className = 'sev-filter-chip is-active';
    allChip.textContent = 'All (' + findings.length + ')';
    allChip.addEventListener('click', function () {
      activeSevFilter = 'all';
      syncSevButtons(allChip);
      renderGroups();
    });
    filterRow.appendChild(allChip);

    sevOrder.forEach(function (sevKey) {
      const count = findings.filter(function (f) { return f.severity === sevKey; }).length;
      if (count === 0) return;
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'sev-filter-chip';
      chip.textContent = count + ' ' + SEVERITY_META[sevKey].label;
      chip.addEventListener('click', function () {
        activeSevFilter = (activeSevFilter === sevKey) ? 'all' : sevKey;
        syncSevButtons(activeSevFilter === 'all' ? allChip : chip);
        renderGroups();
      });
      filterRow.appendChild(chip);
    });

    function syncSevButtons(activeBtn) {
      filterRow.querySelectorAll('.sev-filter-chip').forEach(function (b) {
        b.classList.toggle('is-active', b === activeBtn);
      });
    }

    summaryBar.appendChild(filterRow);
    section.appendChild(summaryBar);

    const groupsHost = document.createElement('div');
    section.appendChild(groupsHost);

    function makeCard(f) {
      const card = document.createElement('div');
      card.className = 'finding-card';
      card.setAttribute('data-finding-id', f.id);

      const top = document.createElement('div');
      top.className = 'finding-card-top';
      top.appendChild(_createSeverityPill(f.severity));

      const title = document.createElement('div');
      title.className = 'finding-title';
      title.textContent = f.title;
      top.appendChild(title);

      if (f.status) {
        const stPill = document.createElement('span');
        stPill.className = 'finding-badge finding-status-pill status-' + f.status;
        stPill.textContent = f.status;
        top.appendChild(stPill);
      }
      card.appendChild(top);

      const metaRow = document.createElement('div');
      metaRow.className = 'finding-meta-row';
      if (f.cvss !== null && f.cvss !== undefined) {
        const b = document.createElement('span');
        b.className = 'finding-badge';
        b.textContent = 'CVSS ' + f.cvss;
        metaRow.appendChild(b);
      }
      if (f.cwe) {
        const b = document.createElement('span');
        b.className = 'finding-badge';
        b.textContent = f.cwe;
        metaRow.appendChild(b);
      }
      (f.cve || []).slice(0, 3).forEach(function (cveId) {
        const b = document.createElement('span');
        b.className = 'finding-badge';
        b.textContent = cveId;
        metaRow.appendChild(b);
      });
      if (f.asset) {
        const assetSpan = document.createElement('span');
        assetSpan.className = 'finding-badge';
        assetSpan.setAttribute('data-sensitive', 'true');
        assetSpan.textContent = f.asset;
        metaRow.appendChild(assetSpan);
      }
      if (metaRow.children.length > 0) card.appendChild(metaRow);

      if (f.evidence) {
        const evDet = document.createElement('details');
        evDet.className = 'finding-evidence-details';
        const evSum = document.createElement('summary');
        evSum.textContent = 'Evidence';
        const evPre = document.createElement('pre');
        evPre.className = 'finding-evidence-pre';
        setPlainText(evPre, f.evidence);
        evDet.appendChild(evSum);
        evDet.appendChild(evPre);
        card.appendChild(evDet);
      }

      const actionsRow = document.createElement('div');
      actionsRow.className = 'finding-actions-row';

      function addActionBtn(label, iconName, cb) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'finding-action-btn';
        const ico = document.createElement('span');
        ico.className = 'material-symbols-outlined';
        ico.setAttribute('aria-hidden', 'true');
        ico.textContent = iconName;
        const txt = document.createElement('span');
        txt.textContent = label;
        b.appendChild(ico);
        b.appendChild(txt);
        b.addEventListener('click', function () { if (typeof cb === 'function') cb(f, card, b); });
        actionsRow.appendChild(b);
      }

      addActionBtn('Fix', 'build', h.onFix);
      addActionBtn('Re-scan', 'refresh', h.onRescan);
      addActionBtn('Ignore', 'visibility_off', function (item, cardEl, btnEl) {
        const ignored = cardEl.classList.toggle('is-ignored');
        const lbl = btnEl.querySelectorAll('span')[1];
        if (lbl) lbl.textContent = ignored ? 'Ignored' : 'Ignore';
        if (typeof h.onIgnore === 'function') h.onIgnore(item, ignored);
      });
      addActionBtn('Open details', 'dock_to_left', function (item, _cardEl, triggerBtn) {
        if (typeof h.onOpenDetails === 'function') h.onOpenDetails(item, triggerBtn, findings, scanDiff);
      });
      if (typeof h.onTicket === 'function') {
        addActionBtn('Ticket', 'confirmation_number', function (item, _cardEl, triggerBtn) {
          h.onTicket(item, triggerBtn);
        });
      }

      card.appendChild(actionsRow);
      return card;
    }

    function renderGroups() {
      groupsHost.innerHTML = '';
      const pool = (activeStatusFilter === 'fixed' && scanDiff && Array.isArray(scanDiff.fixed_findings))
        ? scanDiff.fixed_findings.map(normalizeFinding).filter(Boolean)
        : findings;

      const visible = pool.filter(function (f) {
        const sevOk = activeSevFilter === 'all' || f.severity === activeSevFilter;
        const stOk = activeStatusFilter === 'all' || f.status === activeStatusFilter;
        return sevOk && stOk;
      });

      sevOrder.forEach(function (sevKey) {
        const groupItems = visible.filter(function (f) { return f.severity === sevKey; });
        if (groupItems.length === 0) return;

        const details = document.createElement('details');
        details.className = 'findings-group-details';
        // Critical & High expanded by default; Medium/Low/Info collapsed unless explicitly filtered
        if (sevKey === 'critical' || sevKey === 'high' || activeSevFilter !== 'all' || activeStatusFilter !== 'all') {
          details.open = true;
        }

        const sum = document.createElement('summary');
        sum.className = 'findings-group-summary';
        sum.appendChild(_createSeverityPill(sevKey));
        const cntSpan = document.createElement('span');
        cntSpan.textContent = groupItems.length + (groupItems.length === 1 ? ' finding' : ' findings');
        sum.appendChild(cntSpan);
        details.appendChild(sum);

        const list = document.createElement('div');
        list.className = 'findings-group-list';
        groupItems.forEach(function (f) { list.appendChild(makeCard(f)); });
        details.appendChild(list);
        groupsHost.appendChild(details);
      });

      if (groupsHost.children.length === 0) {
        const empty = document.createElement('div');
        empty.style.padding = '12px';
        empty.style.fontSize = '0.78rem';
        empty.style.color = 'var(--text-muted)';
        empty.textContent = 'No findings match the current filter.';
        groupsHost.appendChild(empty);
      }
    }

    renderGroups();
    return section;
  }

  /**
   * Right-Side Resizable Inspector Slide-Over (or Mobile Bottom Sheet) with tabs:
   * Details, Raw output (lazy-fetched via raw_ref), Remediation, History.
   * Implements focus trapping, Escape-to-close, focus restoration, and #inspector=<id> deep link.
   */
  function createInspectorPanel(config) {
    const cfg = config || {};
    const panelEl = cfg.panelEl;
    if (!panelEl) return null;

    let currentFinding = null;
    let currentHistoryList = [];
    let currentDiff = null;
    let activeTab = 'details';
    let lastTriggerEl = null;
    const rawCache = new Map();

    panelEl.innerHTML = '';
    if (!cfg.isSheet) {
      panelEl.setAttribute('role', 'dialog');
      panelEl.setAttribute('aria-modal', 'true');
      panelEl.setAttribute('aria-label', 'Finding Inspector');

      const resizer = document.createElement('div');
      resizer.className = 'inspector-resizer';
      let dragging = false;
      resizer.addEventListener('mousedown', function (e) {
        dragging = true;
        if (e && typeof e.preventDefault === 'function') e.preventDefault();
      });
      if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
        document.addEventListener('mousemove', function (e) {
          if (!dragging || !globalScope.innerWidth) return;
          const nextW = Math.min(680, Math.max(320, globalScope.innerWidth - e.clientX));
          panelEl.style.width = nextW + 'px';
        });
        document.addEventListener('mouseup', function () { dragging = false; });
      }
      panelEl.appendChild(resizer);
    }

    const header = document.createElement('div');
    header.className = 'inspector-header';
    const titleEl = document.createElement('div');
    titleEl.className = 'inspector-title';
    titleEl.textContent = 'Inspector';
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'inspector-close-btn';
    closeBtn.setAttribute('aria-label', 'Close inspector');
    const closeIco = document.createElement('span');
    closeIco.className = 'material-symbols-outlined';
    closeIco.textContent = 'close';
    closeBtn.appendChild(closeIco);
    closeBtn.addEventListener('click', close);
    header.appendChild(titleEl);
    header.appendChild(closeBtn);
    panelEl.appendChild(header);

    const tabsEl = document.createElement('div');
    tabsEl.className = 'inspector-tabs';
    tabsEl.setAttribute('role', 'tablist');
    const tabs = [
      { id: 'details', label: 'Details' },
      { id: 'raw', label: 'Raw output' },
      { id: 'remediation', label: 'Remediation' },
      { id: 'history', label: 'History' }
    ];
    tabs.forEach(function (t) {
      const tb = document.createElement('button');
      tb.type = 'button';
      tb.className = 'inspector-tab-btn' + (t.id === 'details' ? ' is-active' : '');
      tb.setAttribute('role', 'tab');
      tb.setAttribute('aria-selected', t.id === 'details' ? 'true' : 'false');
      tb.setAttribute('data-tab', t.id);
      tb.textContent = t.label;
      tb.addEventListener('click', function () {
        activeTab = t.id;
        syncTabs();
        renderBody();
      });
      tabsEl.appendChild(tb);
    });
    panelEl.appendChild(tabsEl);

    const bodyEl = document.createElement('div');
    bodyEl.className = 'inspector-body';
    bodyEl.setAttribute('role', 'tabpanel');
    panelEl.appendChild(bodyEl);

    function syncTabs() {
      tabsEl.querySelectorAll('.inspector-tab-btn').forEach(function (tb) {
        const on = tb.getAttribute('data-tab') === activeTab;
        tb.classList.toggle('is-active', on);
        tb.setAttribute('aria-selected', on ? 'true' : 'false');
      });
    }

    async function renderBody() {
      if (!currentFinding) return;
      bodyEl.innerHTML = '';

      if (activeTab === 'details') {
        bodyEl.appendChild(_createSeverityPill(currentFinding.severity));
        const h = document.createElement('h4');
        h.style.margin = '10px 0 6px';
        h.textContent = currentFinding.title;
        bodyEl.appendChild(h);

        const kv = [
          ['Asset', currentFinding.asset || 'N/A'],
          ['CVSS', currentFinding.cvss !== null ? String(currentFinding.cvss) : 'N/A'],
          ['CWE', currentFinding.cwe || 'N/A'],
          ['CVE', (currentFinding.cve && currentFinding.cve.length) ? currentFinding.cve.join(', ') : 'None'],
          ['Status', currentFinding.status || 'new']
        ];
        kv.forEach(function (pair) {
          const row = document.createElement('div');
          row.style.marginBottom = '6px';
          const k = document.createElement('strong');
          k.textContent = pair[0] + ': ';
          const v = document.createElement('span');
          if (pair[0] === 'Asset') v.setAttribute('data-sensitive', 'true');
          v.textContent = pair[1];
          row.appendChild(k);
          row.appendChild(v);
          bodyEl.appendChild(row);
        });
        if (currentFinding.evidence) {
          const pre = document.createElement('pre');
          pre.className = 'finding-evidence-pre';
          setPlainText(pre, currentFinding.evidence);
          bodyEl.appendChild(pre);
        }
      } else if (activeTab === 'raw') {
        const ref = currentFinding.raw_ref || ('finding:' + currentFinding.id);
        const pre = document.createElement('pre');
        pre.className = 'finding-evidence-pre';
        if (rawCache.has(ref)) {
          setPlainText(pre, rawCache.get(ref));
          bodyEl.appendChild(pre);
        } else if (typeof cfg.onFetchRaw === 'function') {
          setPlainText(pre, 'Fetching raw output…');
          bodyEl.appendChild(pre);
          const text = await cfg.onFetchRaw(ref);
          rawCache.set(ref, text || 'No raw output available.');
          setPlainText(pre, rawCache.get(ref));
        } else {
          setPlainText(pre, currentFinding.evidence || 'No raw_ref provided.');
          bodyEl.appendChild(pre);
        }
      } else if (activeTab === 'remediation') {
        const p = document.createElement('p');
        p.textContent = currentFinding.remediation || 'No static remediation text embedded. Generate an AI fix playbook below.';
        bodyEl.appendChild(p);
        if (typeof cfg.onFix === 'function') {
          const fixBtn = document.createElement('button');
          fixBtn.type = 'button';
          fixBtn.className = 'ql-launch-btn';
          fixBtn.style.marginTop = '12px';
          fixBtn.textContent = 'Generate Fix Playbook';
          fixBtn.addEventListener('click', function () {
            cfg.onFix(currentFinding);
            close();
          });
          bodyEl.appendChild(fixBtn);
        }
      } else if (activeTab === 'history') {
        const info = document.createElement('div');
        info.textContent = currentDiff
          ? ('Compared against scan since ' + (currentDiff.since || 'prior run') + ': current status is "' + currentFinding.status + '".')
          : 'First recorded sighting for this finding fingerprint (' + (currentFinding.fingerprint || currentFinding.id) + ').';
        bodyEl.appendChild(info);
      }
    }

    function open(finding, triggerEl, allFindings, scanDiff) {
      currentFinding = finding;
      currentHistoryList = Array.isArray(allFindings) ? allFindings : [];
      currentDiff = scanDiff || null;
      lastTriggerEl = triggerEl || (typeof document !== 'undefined' ? document.activeElement : null);
      activeTab = 'details';
      syncTabs();
      titleEl.textContent = finding.title || 'Finding Details';
      panelEl.classList.add('is-open');
      if (typeof cfg.onOpen === 'function') cfg.onOpen(panelEl);
      renderBody();
      if (globalScope.history && typeof globalScope.history.replaceState === 'function') {
        try {
          globalScope.history.replaceState(null, '', '#inspector=' + encodeURIComponent(finding.id));
        } catch (e) {}
      }
      if (typeof closeBtn.focus === 'function') closeBtn.focus();
    }

    function close() {
      if (!panelEl.classList.contains('is-open')) return;
      panelEl.classList.remove('is-open');
      if (typeof cfg.onClose === 'function') cfg.onClose(panelEl);
      if (globalScope.location && globalScope.location.hash && globalScope.location.hash.startsWith('#inspector=')) {
        try {
          globalScope.history.replaceState(null, '', globalScope.location.pathname + globalScope.location.search);
        } catch (e) {}
      }
      if (lastTriggerEl && typeof lastTriggerEl.focus === 'function') {
        lastTriggerEl.focus();
      }
    }

    panelEl.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        e.preventDefault();
        close();
        return;
      }
      if (e.key === 'Tab') {
        const focusables = panelEl.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    });

    return {
      open: open,
      close: close,
      isOpen: function () { return panelEl.classList.contains('is-open'); },
      getCurrentFindingId: function () { return currentFinding ? currentFinding.id : null; }
    };
  }

  /**
   * 6.3 Auto-linked Entity Chips (walks text nodes only, skipping code/pre/a/button).
   */
  function linkEntities(rootEl, handlers) {
    if (!rootEl || typeof document === 'undefined') return;
    const h = handlers || {};
    const skipTags = new Set(['CODE', 'PRE', 'A', 'BUTTON', 'SCRIPT', 'STYLE', 'TEXTAREA', 'INPUT']);
    const entityRe = /(\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|\bBearer\s+[A-Za-z0-9._-]{12,}\b|\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,})\b|\bCVE-\d{4}-\d{4,7}\b|\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b|\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|edu|gov|local|internal|uk|in|de|ai|app|cloud)\b)/gi;

    const textNodes = [];
    (function collect(node) {
      if (!node || !node.childNodes) return;
      for (let i = 0; i < node.childNodes.length; i++) {
        const ch = node.childNodes[i];
        if (ch.nodeType === 3) {
          if (ch.nodeValue && entityRe.test(ch.nodeValue)) {
            entityRe.lastIndex = 0;
            textNodes.push(ch);
          }
        } else if (ch.nodeType === 1 && !skipTags.has(ch.tagName) && !(ch.classList && ch.classList.contains('entity-chip'))) {
          collect(ch);
        }
      }
    })(rootEl);

    textNodes.forEach(function (tNode) {
      const val = tNode.nodeValue;
      entityRe.lastIndex = 0;
      let lastIdx = 0;
      let match;
      const frag = document.createDocumentFragment();
      while ((match = entityRe.exec(val)) !== null) {
        if (match.index > lastIdx) {
          frag.appendChild(document.createTextNode(val.slice(lastIdx, match.index)));
        }
        const token = match[0];
        let kind = 'domain';
        if (/^CVE-/i.test(token)) kind = 'cve';
        else if (/^Bearer\s+|^sk-|^ghp_/i.test(token)) kind = 'token';
        else if (token.includes('@')) kind = 'email';
        else if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(token)) kind = 'ip';
        else if (/^[a-f0-9]{32,64}$/i.test(token)) kind = 'hash';

        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'entity-chip entity-' + kind;
        chip.setAttribute('data-entity-kind', kind);
        chip.setAttribute('data-entity-value', token);
        chip.setAttribute('data-sensitive', 'true');
        chip.textContent = token;
        if (typeof h.onBindChip === 'function') {
          h.onBindChip(chip, kind, token);
        }
        frag.appendChild(chip);
        lastIdx = match.index + token.length;
      }
      if (lastIdx < val.length) {
        frag.appendChild(document.createTextNode(val.slice(lastIdx)));
      }
      if (tNode.parentNode) {
        tNode.parentNode.replaceChild(frag, tNode);
      }
    });
  }

  /**
   * Shared floating entity popover (hover/focus summary + click Scan/Copy/Whois/View details).
   */
  function createEntityPopoverController(config) {
    const cfg = config || {};
    const popEl = cfg.popoverEl;
    if (!popEl) return null;
    const lookupCache = new Map();
    let hideTimer = null;

    function positionNear(anchorEl) {
      if (!anchorEl || typeof anchorEl.getBoundingClientRect !== 'function') return;
      const rect = anchorEl.getBoundingClientRect();
      const top = Math.min((globalScope.innerHeight || 700) - 180, rect.bottom + 6);
      const left = Math.min((globalScope.innerWidth || 1000) - 295, Math.max(12, rect.left));
      popEl.style.top = top + 'px';
      popEl.style.left = left + 'px';
    }

    function hide() {
      popEl.classList.remove('is-open');
    }

    async function show(anchorEl, kind, value, includeActions) {
      if (hideTimer) { clearTimeout(hideTimer); hideTimer = null; }
      popEl.innerHTML = '';
      positionNear(anchorEl);

      const title = document.createElement('div');
      title.className = 'entity-popover-title';
      title.textContent = value;
      popEl.appendChild(title);

      const summary = document.createElement('div');
      summary.className = 'entity-popover-summary';
      popEl.appendChild(summary);

      const key = kind + ':' + value;
      if (lookupCache.has(key)) {
        summary.textContent = lookupCache.get(key);
      } else if (typeof cfg.onLookup === 'function') {
        summary.textContent = kind === 'cve' ? 'Checking CVE knowledge base…' : 'Checking scan history…';
        try {
          const text = await cfg.onLookup(value, kind);
          lookupCache.set(key, text || 'No local record found.');
          summary.textContent = lookupCache.get(key);
        } catch (e) {
          summary.textContent = 'Lookup unavailable.';
        }
      } else {
        summary.textContent = kind.toUpperCase() + ' entity';
      }

      if (includeActions) {
        const row = document.createElement('div');
        row.className = 'entity-popover-actions';

        function mkBtn(lbl, fn) {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'finding-action-btn';
          b.textContent = lbl;
          b.addEventListener('click', function () {
            hide();
            fn();
          });
          row.appendChild(b);
        }

        if (kind === 'ip' || kind === 'domain') {
          mkBtn('Scan', function () { if (cfg.onScanEntity) cfg.onScanEntity(value, kind); });
          mkBtn('Whois', function () { if (cfg.onAskPrompt) cfg.onAskPrompt('Run WHOIS / reconnaissance summary for ' + value); });
        }
        mkBtn('Copy', function () {
          if (globalScope.navigator && globalScope.navigator.clipboard) {
            globalScope.navigator.clipboard.writeText(value).catch(function () {});
          }
        });
        mkBtn('View details', function () {
          if (cfg.onViewEntity) cfg.onViewEntity(value, kind, summary.textContent);
        });
        popEl.appendChild(row);
      }

      popEl.classList.add('is-open');
    }

    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      document.addEventListener('click', function (e) {
        if (!popEl.contains(e.target) && !(e.target.closest && e.target.closest('.entity-chip'))) {
          hide();
        }
      });
    }

    return {
      bindRoot: function (rootEl) {
        linkEntities(rootEl, {
          onBindChip: function (chip, kind, token) {
            chip.addEventListener('mouseenter', function () { show(chip, kind, token, false); });
            chip.addEventListener('focus', function () { show(chip, kind, token, false); });
            chip.addEventListener('mouseleave', function () {
              hideTimer = setTimeout(hide, 220);
            });
            chip.addEventListener('click', function (e) {
              if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
              show(chip, kind, token, true);
            });
          }
        });
      },
      hide: hide
    };
  }

  /* ========================================================================
     Phase 7 — Message Branching, Redaction Mode & Ticket Modal
     ======================================================================== */
  const REDACTION_STORAGE_KEY = 'ns_redaction_mode';

  function isRedactionEnabled() {
    return !!_readStorage(REDACTION_STORAGE_KEY, false);
  }

  function setRedactionEnabled(enabled) {
    const on = !!enabled;
    _writeStorage(REDACTION_STORAGE_KEY, on);
    if (typeof document !== 'undefined' && document.body && document.body.classList) {
      document.body.classList.toggle('redaction-mode', on);
    }
    return on;
  }

  function toggleRedaction() {
    return setRedactionEnabled(!isRedactionEnabled());
  }

  function redactSensitiveText(text) {
    return String(text || '')
      .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '[REDACTED_EMAIL]')
      .replace(/\bBearer\s+[A-Za-z0-9._-]{12,}\b/gi, 'Bearer [REDACTED_TOKEN]')
      .replace(/\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,})\b/g, '[REDACTED_TOKEN]')
      .replace(/\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g, '[REDACTED_IP]')
      .replace(/\b[a-f0-9]{32,64}\b/gi, '[REDACTED_HASH]');
  }

  /**
   * Renders a ‹ 1/3 › branch switcher control for messages with multiple versions/branches.
   */
  function renderBranchSwitcher(opts) {
    const o = opts || {};
    const siblings = Array.isArray(o.siblings) ? o.siblings : [];
    const count = o.branchCount || siblings.length;
    const index = o.branchIndex || 1;
    if (count <= 1) return null;

    const wrap = document.createElement('div');
    wrap.className = 'branch-switcher';
    wrap.setAttribute('role', 'group');
    wrap.setAttribute('aria-label', 'Message branches');

    const prevBtn = document.createElement('button');
    prevBtn.type = 'button';
    prevBtn.className = 'branch-nav-btn';
    prevBtn.setAttribute('aria-label', 'Previous branch');
    prevBtn.disabled = index <= 1;
    prevBtn.textContent = '‹';
    prevBtn.addEventListener('click', function () {
      if (index > 1 && typeof o.onSwitch === 'function') {
        o.onSwitch(siblings[index - 2]);
      }
    });

    const lbl = document.createElement('span');
    lbl.textContent = index + '/' + count;

    const nextBtn = document.createElement('button');
    nextBtn.type = 'button';
    nextBtn.className = 'branch-nav-btn';
    nextBtn.setAttribute('aria-label', 'Next branch');
    nextBtn.disabled = index >= count;
    nextBtn.textContent = '›';
    nextBtn.addEventListener('click', function () {
      if (index < count && typeof o.onSwitch === 'function') {
        o.onSwitch(siblings[index]);
      }
    });

    wrap.appendChild(prevBtn);
    wrap.appendChild(lbl);
    wrap.appendChild(nextBtn);
    return wrap;
  }

  /**
   * Reusable focus trap helper for modals and slide-overs (Phase 8.1).
   */
  function trapModalFocus(containerEl) {
    if (!containerEl) return function () {};
    const FOCUSABLE = 'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    return function onKeydown(e) {
      if (e.key !== 'Tab') return;
      const items = Array.prototype.slice.call(containerEl.querySelectorAll(FOCUSABLE)).filter(function (el) {
        return !el.disabled && el.offsetParent !== null;
      });
      if (items.length === 0) {
        e.preventDefault();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      const active = (typeof document !== 'undefined') ? document.activeElement : null;
      if (e.shiftKey) {
        if (active === first || !containerEl.contains(active)) {
          e.preventDefault();
          last.focus();
        }
      } else {
        if (active === last || !containerEl.contains(active)) {
          e.preventDefault();
          first.focus();
        }
      }
    };
  }

  /**
   * Sentence-buffered, throttled aria-live="polite" announcer for streaming responses (Phase 8.1).
   * Never announces raw per-token updates; extracts completed sentences and strips markdown tokens.
   */
  function createSentenceLiveAnnouncer(regionEl, opts) {
    const cfg = opts || {};
    const minIntervalMs = typeof cfg.minIntervalMs === 'number' ? cfg.minIntervalMs : 800;
    let buffer = '';
    let queue = [];
    let lastEmitAt = 0;
    let timerId = null;

    function cleanForSpeech(str) {
      return String(str || '')
        .replace(/```[\s\S]*?```/g, ' code block ')
        .replace(/`([^`]+)`/g, '$1')
        .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
        .replace(/[*_~#>]/g, '')
        .replace(/\s+/g, ' ')
        .trim();
    }

    function emitNow(text) {
      if (!regionEl || !text) return;
      lastEmitAt = Date.now();
      regionEl.textContent = text;
    }

    function drainQueue() {
      timerId = null;
      if (!queue.length) return;
      const now = Date.now();
      const wait = minIntervalMs - (now - lastEmitAt);
      if (wait > 0) {
        timerId = setTimeout(drainQueue, wait);
        return;
      }
      const next = queue.splice(0, queue.length).join(' ');
      emitNow(next);
    }

    function pushToken(chunk) {
      if (!chunk) return;
      buffer += String(chunk);
      const sentenceRe = /^([\s\S]*?(?:[.!?](?:\s|$)|\n))/;
      let match;
      while ((match = sentenceRe.exec(buffer)) !== null) {
        const rawSentence = match[1];
        buffer = buffer.slice(rawSentence.length);
        const cleaned = cleanForSpeech(rawSentence);
        if (cleaned) queue.push(cleaned);
      }
      if (queue.length && !timerId) {
        drainQueue();
      }
    }

    function announce(message) {
      const cleaned = cleanForSpeech(message);
      if (!cleaned) return;
      if (timerId) {
        clearTimeout(timerId);
        timerId = null;
      }
      queue = [];
      emitNow(cleaned);
    }

    function flush(finalNotice) {
      const rem = cleanForSpeech(buffer);
      buffer = '';
      if (rem) queue.push(rem);
      if (finalNotice) queue.push(cleanForSpeech(finalNotice));
      if (timerId) {
        clearTimeout(timerId);
        timerId = null;
      }
      if (queue.length) {
        const combined = queue.splice(0, queue.length).join(' ');
        emitNow(combined);
      }
    }

    function reset() {
      buffer = '';
      queue = [];
      if (timerId) {
        clearTimeout(timerId);
        timerId = null;
      }
      if (regionEl) regionEl.textContent = '';
    }

    return {
      pushToken: pushToken,
      announce: announce,
      flush: flush,
      reset: reset
    };
  }

  /**
   * Lightweight GitHub / Jira Ticket creation modal prefilled from a Finding card.
   */
  function createTicketModal(config) {
    const cfg = config || {};
    const rootEl = cfg.rootEl;
    if (!rootEl) return null;
    let lastFocusedEl = null;
    let activeKeyHandler = null;

    function close() {
      rootEl.classList.remove('is-open');
      rootEl.innerHTML = '';
      if (activeKeyHandler) {
        rootEl.removeEventListener('keydown', activeKeyHandler);
        activeKeyHandler = null;
      }
      if (lastFocusedEl && typeof lastFocusedEl.focus === 'function') {
        lastFocusedEl.focus();
      }
      lastFocusedEl = null;
    }

    function open(finding) {
      lastFocusedEl = (typeof document !== 'undefined') ? document.activeElement : null;
      if (activeKeyHandler) {
        rootEl.removeEventListener('keydown', activeKeyHandler);
        activeKeyHandler = null;
      }
      const f = finding || {};
      rootEl.innerHTML = '';
      rootEl.className = 'ticket-modal-backdrop is-open';

      const modal = document.createElement('div');
      modal.className = 'ticket-modal';
      modal.setAttribute('role', 'dialog');
      modal.setAttribute('aria-modal', 'true');
      modal.setAttribute('aria-label', 'Create Security Ticket');

      const hdr = document.createElement('div');
      hdr.style.display = 'flex';
      hdr.style.justifyContent = 'space-between';
      hdr.style.alignItems = 'center';
      const titleH = document.createElement('div');
      titleH.style.fontWeight = '700';
      titleH.textContent = 'Create Ticket from Finding';
      const xBtn = document.createElement('button');
      xBtn.type = 'button';
      xBtn.className = 'ql-close-btn';
      xBtn.setAttribute('aria-label', 'Close');
      xBtn.textContent = '×';
      xBtn.addEventListener('click', close);
      hdr.appendChild(titleH);
      hdr.appendChild(xBtn);
      modal.appendChild(hdr);

      function mkField(labelTxt, childEl) {
        const d = document.createElement('div');
        d.className = 'ticket-field';
        const l = document.createElement('label');
        l.textContent = labelTxt;
        d.appendChild(l);
        d.appendChild(childEl);
        return d;
      }

      const provSel = document.createElement('select');
      provSel.className = 'ql-select';
      ['github', 'jira'].forEach(function (p) {
        const o = document.createElement('option');
        o.value = p;
        o.textContent = p === 'github' ? 'GitHub Issues' : 'Jira Security Ticket';
        provSel.appendChild(o);
      });
      modal.appendChild(mkField('Tracker', provSel));

      const titleInp = document.createElement('input');
      titleInp.type = 'text';
      titleInp.className = 'ql-input';
      titleInp.value = '[' + String(f.severity || 'medium').toUpperCase() + '] ' + (f.title || 'Security Finding');
      modal.appendChild(mkField('Summary / Title', titleInp));

      const assetInp = document.createElement('input');
      assetInp.type = 'text';
      assetInp.className = 'ql-input';
      assetInp.value = f.asset || '';
      modal.appendChild(mkField('Affected Asset', assetInp));

      const evArea = document.createElement('textarea');
      evArea.className = 'ticket-textarea';
      evArea.value = f.evidence || '';
      modal.appendChild(mkField('Evidence', evArea));

      const remArea = document.createElement('textarea');
      remArea.className = 'ticket-textarea';
      remArea.value = f.remediation || '';
      modal.appendChild(mkField('Remediation', remArea));

      const statusLine = document.createElement('div');
      statusLine.style.fontSize = '0.76rem';
      statusLine.style.color = 'var(--success)';
      modal.appendChild(statusLine);

      const foot = document.createElement('div');
      foot.className = 'msg-edit-actions';
      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'ql-save-allowlist-btn';
      cancelBtn.textContent = 'Cancel';
      cancelBtn.addEventListener('click', close);

      const submitBtn = document.createElement('button');
      submitBtn.type = 'button';
      submitBtn.className = 'ql-launch-btn';
      submitBtn.textContent = 'Create Ticket';
      submitBtn.addEventListener('click', async function () {
        submitBtn.disabled = true;
        try {
          const res = cfg.onSubmit ? await cfg.onSubmit({
            provider: provSel.value,
            finding_id: f.id || '',
            severity: f.severity || 'medium',
            title: titleInp.value.trim(),
            asset: assetInp.value.trim(),
            evidence: evArea.value.trim(),
            remediation: remArea.value.trim()
          }) : null;
          if (res && res.ticket_id) {
            statusLine.textContent = 'Created ' + res.provider.toUpperCase() + ' ticket ' + res.ticket_id + ' (payload copied).';
            if (res.body_markdown && globalScope.navigator && globalScope.navigator.clipboard) {
              globalScope.navigator.clipboard.writeText(res.body_markdown).catch(function () {});
            }
            setTimeout(close, 1100);
          } else {
            close();
          }
        } catch (e) {
          submitBtn.disabled = false;
          statusLine.style.color = 'var(--danger)';
          statusLine.textContent = 'Ticket creation failed.';
        }
      });

      foot.appendChild(cancelBtn);
      foot.appendChild(submitBtn);
      modal.appendChild(foot);
      rootEl.appendChild(modal);

      const trapHandler = trapModalFocus(modal);
      activeKeyHandler = function onModalKey(e) {
        if (e.key === 'Escape') {
          e.preventDefault();
          close();
          return;
        }
        trapHandler(e);
      };
      rootEl.addEventListener('keydown', activeKeyHandler);
      titleInp.focus();
    }

    rootEl.addEventListener('click', function (e) {
      if (e.target === rootEl) close();
    });

    return { open: open, close: close };
  }

  globalScope.NetShieldChatCore = {
    sanitizeHtml,
    escapeHtml,
    setPlainText,
    getPreloadedState,
    extractLegacyTags,
    normalizeFinding,
    parseStream,
    renderFollowupPills,
    formatModelLabel,
    createAiIdentity,
    enhanceCodeBlocks,
    enhanceTables,
    bindCodeBlockControls,
    TOOL_CATALOG,
    detectToolId,
    buildSchedulingGrid,
    buildSecurityToolsGrid,
    normalizeTargetHost,
    isPrivateIpOrHost,
    validateTargetInput,
    getAllowlist,
    addToAllowlist,
    removeFromAllowlist,
    isTargetAllowlisted,
    getLastTarget,
    saveLastTarget,
    isToolLaunchIntrusive,
    evaluateAuthorizationRisk,
    buildLaunchPrompt,
    createQuickLaunchController,
    SLASH_COMMANDS,
    FALLBACK_STARTERS,
    createCommandListbox,
    createComposerPalettes,
    createGlobalCommandPalette,
    createPipelinePill,
    splitMarkdownBlocks,
    createIncrementalMarkdownRenderer,
    createSmartScroller,
    mountLazyHistory,
    renderFindingsGroup,
    createInspectorPanel,
    linkEntities,
    createEntityPopoverController,
    isRedactionEnabled,
    setRedactionEnabled,
    toggleRedaction,
    redactSensitiveText,
    renderBranchSwitcher,
    createTicketModal,
    trapModalFocus,
    createSentenceLiveAnnouncer
  };
})(window);
