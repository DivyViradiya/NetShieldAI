document.addEventListener('DOMContentLoaded', () => {
    // --- Phase 8.3: visualViewport keyboard & safe-area sync ---
    if (window.visualViewport) {
        let lastKeyboardOpen = false;
        const offsetFix = () => {
            const vv = window.visualViewport;
            const vh = Math.round(vv.height);
            const offsetTop = Math.round(vv.offsetTop || 0);
            const keyboardInset = Math.max(0, Math.round(window.innerHeight - (vv.height + offsetTop)));
            document.documentElement.style.setProperty('--vh', `${vh}px`);
            document.documentElement.style.setProperty('--vv-offset-top', `${offsetTop}px`);
            document.documentElement.style.setProperty('--keyboard-inset', `${keyboardInset}px`);
            document.body.style.height = `${vh}px`;
            const layout = document.querySelector('.mobile-layout');
            if (layout) {
                layout.style.height = `${vh}px`;
                layout.style.transform = offsetTop > 0 ? `translateY(${offsetTop}px)` : '';
            }
            const isKbOpen = keyboardInset > 100;
            document.body.classList.toggle('keyboard-open', isKbOpen);
            if (isKbOpen && !lastKeyboardOpen) {
                const msgBox = document.getElementById('messages-container');
                if (msgBox) msgBox.scrollTop = msgBox.scrollHeight;
            }
            lastKeyboardOpen = isKbOpen;
        };
        window.visualViewport.addEventListener('resize', offsetFix);
        window.visualViewport.addEventListener('scroll', offsetFix);
        offsetFix();
    }

    // --- 0. SECURITY: CSRF Token Setup & Preloaded State ---
    const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content');
    const ChatCore = window.NetShieldChatCore;
    const preloadedState = ChatCore && typeof ChatCore.getPreloadedState === 'function'
        ? ChatCore.getPreloadedState()
        : { sessions: window.PRELOADED_SESSIONS || [], activeSessionId: window.ACTIVE_SESSION_ID || null };

    let currentSessionId = (preloadedState.activeSessionId && preloadedState.activeSessionId !== "None" && preloadedState.activeSessionId !== "")
        ? preloadedState.activeSessionId
        : null;
    let allSessions = preloadedState.sessions || [];
    let isSwitching = false;

    // Helper to send authorized requests
    async function fetchWithAuth(url, options = {}) {
        const headers = {
            'X-CSRFToken': csrfToken,
            ...options.headers
        };
        if (currentSessionId) {
            headers['X-Session-ID'] = currentSessionId;
        }
        if (options.body && !(options.body instanceof FormData)) {
            headers['Content-Type'] = 'application/json';
        }
        return fetch(url, { ...options, headers });
    }

    // --- 1. Initialize Markdown ---
    marked.setOptions({
        highlight: function(code, lang) {
            const language = hljs.getLanguage(lang) ? lang : 'plaintext';
            return hljs.highlight(code, { language }).value;
        },
        langPrefix: 'hljs language-',
        breaks: true,
        gfm: true
    });

    // --- 2. UI Elements Map ---
    const ui = {
        // Panels
        menuBtn: document.getElementById('mobile-menu-btn'),
        leftPanel: document.getElementById('panel-left'),
        closeLeft: document.getElementById('close-left'),
        settingsBtn: document.getElementById('mobile-settings-btn'),
        settingsSheet: document.getElementById('settings-sheet'),
        overlay: document.getElementById('panel-overlay'),

        // Sessions
        newChatBtn: document.getElementById('new-chat-btn'),
        sessionList: document.getElementById('session-list'),
        sessionSearch: document.getElementById('session-search'),

        // Ingestion/Uploads (Migrated to global attachments, but keeping input for multimodal if needed)
        multimodalInput: document.getElementById('multimodal-file-input'),

        // Settings / Command Center
        settingVerbosity: document.getElementById('setting-verbosity'),
        settingSpeed: document.getElementById('setting-speed'),
        settingIncognito: document.getElementById('setting-incognito'),
        settingRedaction: document.getElementById('setting-redaction'),
        btnClearContext: document.getElementById('cc-clear-context'),
        btnDeleteSession: document.getElementById('cc-delete-session'),
        btnDownloadTranscript: document.getElementById('btn-download-transcript'),
        btnExportPdf: document.getElementById('cc-export-pdf'),
        btnShareSession: document.getElementById('cc-share-session'),
        ticketModalRoot: document.getElementById('ticket-modal-root'),
        btnWipeAll: document.getElementById('btn-wipe-all'),
        btnViewTopology: document.getElementById('cc-view-topology'),

        // Sheets / Modals
        modalOverlay: document.getElementById('overlay'),
        modelSheet: document.getElementById('model-sheet'),
        attachmentSheet: document.getElementById('attachment-sheet'),
        contextSheet: document.getElementById('context-sheet'),
        topologySheet: document.getElementById('topology-sheet'),
        topologyContainer: document.getElementById('vis-network-container'),
        closeTopologyBtn: document.getElementById('close-topology-btn'),

        // Chat Interface
        chatArea: document.getElementById('chat-area'),
        welcomeState: document.getElementById('welcome-state'),
        chatHistory: document.getElementById('chat-history'),
        typingIndicator: document.getElementById('typing-indicator'),
        userInput: document.getElementById('user-input'),
        sendBtn: document.getElementById('send-btn'),
        
        // Input bottom bar
        attachPlusBtn: document.getElementById('attachment-plus-btn'),
        modelTrigger: document.getElementById('model-trigger-compact'),
        currentModelDisplay: document.getElementById('current-model-display'),
        hiddenModelInput: document.getElementById('selected-model-value'),
        previewArea: document.getElementById('attachment-preview-area'),
        messagesContainer: document.getElementById('messages-container'),

        // Sheets
        inspectorSheet: document.getElementById('inspector-sheet'),
        quickLaunchSheet: document.getElementById('quick-launch-sheet'),
        modelSheet: document.getElementById('model-sheet'),
        attachSheet: document.getElementById('attachment-sheet'),
        contextSheet: document.getElementById('context-sheet'),
        topologySheet: document.getElementById('topology-sheet'),
        closeTopologyBtn: document.getElementById('close-topology-btn'),
        visContainer: document.getElementById('vis-network-container'),
        attachImage: document.getElementById('attach-image'),
        attachDoc: document.getElementById('attach-doc'),
        multimodalInput: document.getElementById('multimodal-file-input')
    };

    // --- Sync Chatbot Hamburger with Base.html Drawer ---
    const baseToggle = document.getElementById('mobile-menu-toggle');
    const chatbotToggle = document.getElementById('mobile-menu-toggle-chatbot');
    if (chatbotToggle && baseToggle) {
        chatbotToggle.addEventListener('click', (e) => {
             e.preventDefault();
             e.stopPropagation();
             
             const drawer = document.getElementById('mobile-nav-drawer');
             const backdrop = document.getElementById('nav-backdrop');
             const isOpen = drawer && drawer.classList.contains('show-mobile');
             
             if(!isOpen) {
                 // Use the openDrawer logic from base.html (simulated here)
                 if(drawer) drawer.classList.add('show-mobile');
                 if(backdrop) backdrop.classList.add('visible');
                 baseToggle.classList.add('is-open');
                 chatbotToggle.classList.add('is-open');
                 baseToggle.setAttribute('aria-expanded', 'true');
                 document.body.classList.add('nav-open');
             } else {
                 // Use baseToggle.click() to trigger the closeDrawer logic in base.html
                 baseToggle.click();
             }
        });
        // Sync the is-open animation state
        const observer = new MutationObserver(() => {
             if (baseToggle.classList.contains('is-open')) {
                 chatbotToggle.classList.add('is-open');
             } else {
                 chatbotToggle.classList.remove('is-open');
             }
        });
        observer.observe(baseToggle, { attributes: true, attributeFilter: ['class'] });
    }

    let isProcessing = false;
    let activeAbortController = null;
    let isStreamStoppedByUser = false;
    let mentionsCache = { targets: [], scans: [], reports: [] };
    let lazyHistoryHandle = null;
    let attachedFiles = [];
    let sessionContextActions = null; // To hold session ID for context menu actions
    let lastUserMessage = "";
    let lastUserMsgId = null;
    let lastUserRow = null;
    let networkInstance = null;
    let historyCache = {}; // Cache for preloaded chat histories { sessionId: { history, activeScans } }

    // --- Panel Togglers ---
    function openLeftPanel() {
        ui.leftPanel.classList.add('open');
        ui.overlay.classList.add('show');
    }
    function closePanels() {
        ui.leftPanel.classList.remove('open');
        ui.overlay.classList.remove('show');
        closeAllSheets();
    }
    function openSettingsSheet() {
        openSheet(ui.settingsSheet);
    }
    
    if (ui.menuBtn) ui.menuBtn.onclick = openLeftPanel;
    if (ui.closeLeft) ui.closeLeft.onclick = closePanels;
    if (ui.settingsBtn) ui.settingsBtn.onclick = openSettingsSheet;
    if (ui.overlay) ui.overlay.onclick = closePanels;

    // Search Logic
    if (ui.sessionSearch) {
        ui.sessionSearch.addEventListener('input', (e) => {
            const term = e.target.value.toLowerCase();
            const filtered = allSessions.filter(s => 
                s.title.toLowerCase().includes(term) || 
                (s.subtitle && s.subtitle.toLowerCase().includes(term))
            );
            renderSessionList(filtered);
        });
    }

    // Keyboard Shortcuts
    window.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'enter' && document.activeElement === ui.userInput) {
            sendMessage();
        }
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            if (typeof globalCommandPalette !== 'undefined' && globalCommandPalette) {
                globalCommandPalette.toggle();
            } else {
                openLeftPanel();
                ui.sessionSearch?.focus();
            }
        }
    });

    function closeAllSheets() {
        document.querySelectorAll('.bottom-sheet').forEach(sheet => sheet.classList.remove('open'));
        ui.overlay.classList.remove('show'); // Overlay used for sheets too
    }

    function openSheet(sheetElement) {
        closePanels();
        sheetElement.classList.add('open');
        ui.overlay.classList.add('show');
    }

    // --- Event bindings for Sheets ---
    ui.modelTrigger.onclick = () => openSheet(ui.modelSheet);
    
    // Model Selection via Sheet
    document.querySelectorAll('#model-sheet .model-opt').forEach(opt => {
        opt.onclick = () => {
             ui.hiddenModelInput.value = opt.getAttribute('data-value');
             ui.currentModelDisplay.textContent = opt.textContent;
             closeAllSheets();
        };
    });

    ui.attachPlusBtn.onclick = () => openSheet(ui.attachSheet);

    ui.attachImage.onclick = () => {
         ui.multimodalInput.setAttribute('accept', 'image/*');
         ui.multimodalInput.click();
         closeAllSheets();
    };
    ui.attachDoc.onclick = () => {
         ui.multimodalInput.setAttribute('accept', '.pdf,.txt,.log,.pcap');
         ui.multimodalInput.click();
         closeAllSheets();
    };

    // Auto-adjust textarea
    ui.userInput.addEventListener('input', function() {
        this.style.height = 'auto';
        this.style.height = (this.scrollHeight) + 'px';
        if (this.value === '') { this.style.height = 'auto'; }
        scrollToBottom();
    });

    // --- Attachments Logic ---
    ui.multimodalInput.addEventListener('change', (e) => {
        if(e.target.files.length > 0) {
            Array.from(e.target.files).forEach(f => processMultimodalFile(f));
        }
    });

    function processMultimodalFile(file) {
        const fileId = 'attach_' + Math.random().toString(36).substr(2, 9);
        let fileType = 'doc';
        if (file.type.startsWith('image/')) fileType = 'image';
        else if (file.name.endsWith('.pcap') || file.name.endsWith('.pcapng')) fileType = 'pcap';

        let previewUrl = null;
        if (fileType === 'image') previewUrl = URL.createObjectURL(file);

        attachedFiles.push({ id: fileId, file: file, type: fileType, previewUrl, name: file.name });
        renderAttachmentPreviews();
    }

    function renderAttachmentPreviews() {
        ui.previewArea.innerHTML = '';
        attachedFiles.forEach(att => {
            const el = document.createElement('div');
            el.className = 'attachment-item';
            if (att.type === 'image') {
                el.innerHTML = `<img src="${att.previewUrl}" alt="Attachment"/><button type="button" class="remove-btn" aria-label="Remove attachment">&times;</button>`;
            } else {
                const safeName = ChatCore ? ChatCore.escapeHtml(att.name.substring(0, 8)) : att.name.substring(0, 8);
                el.innerHTML = `<div class="material-symbols-outlined attachment-doc-icon">${att.type === 'pcap' ? 'settings_input_component' : 'description'}</div><div class="attachment-doc-name">${safeName}</div><button type="button" class="remove-btn" aria-label="Remove attachment">&times;</button>`;
            }
            el.querySelector('.remove-btn').onclick = () => {
                attachedFiles = attachedFiles.filter(a => a.id !== att.id);
                renderAttachmentPreviews();
            };
            ui.previewArea.appendChild(el);
        });
    }

    // --- Suggestion Tiles ---
    window.setInput = function(text) {
        ui.userInput.value = text;
        ui.userInput.focus();
    };

    // --- Message Sending & Stop Toggle (Phase 4.1) ---
    function setMobileGenerating(generating) {
        if (!ui.sendBtn) return;
        const iconSpan = ui.sendBtn.querySelector('.material-symbols-outlined');
        if (generating) {
            ui.sendBtn.classList.add('is-stop-mode');
            ui.sendBtn.disabled = false;
            ui.sendBtn.setAttribute('aria-label', 'Stop generating');
            if (iconSpan) iconSpan.textContent = 'stop';
        } else {
            ui.sendBtn.classList.remove('is-stop-mode');
            ui.sendBtn.disabled = false;
            ui.sendBtn.setAttribute('aria-label', 'Send message');
            if (iconSpan) iconSpan.textContent = 'arrow_upward';
        }
    }

    const srAnnouncer = (ChatCore && typeof ChatCore.createSentenceLiveAnnouncer === 'function')
        ? ChatCore.createSentenceLiveAnnouncer(document.getElementById('chat-sr-announcer'))
        : null;

    function stopGeneration() {
        if (!isProcessing) return;
        isStreamStoppedByUser = true;
        if (srAnnouncer) srAnnouncer.announce('Generation stopped.');
        if (activeAbortController) {
            try { activeAbortController.abort(); } catch (e) {}
        }
    }

    async function refreshMentionsContext() {
        try {
            const resp = await fetchWithAuth('/chatbot/get_mentions_context');
            if (resp && resp.ok) {
                const data = await resp.json();
                mentionsCache = {
                    targets: Array.isArray(data.targets) ? data.targets : [],
                    scans: Array.isArray(data.scans) ? data.scans : [],
                    reports: Array.isArray(data.reports) ? data.reports : []
                };
            }
        } catch (e) {}
    }
    refreshMentionsContext();

    const composerPalettes = (ChatCore && typeof ChatCore.createComposerPalettes === 'function' && ui.userInput)
        ? ChatCore.createComposerPalettes({
            inputEl: ui.userInput,
            slashMenuEl: document.getElementById('slash-command-menu'),
            mentionMenuEl: document.getElementById('mention-command-menu'),
            mentionsRowEl: document.getElementById('composer-mentions-row'),
            getMentionSources: () => {
                const allowTargets = (ChatCore.getAllowlist ? ChatCore.getAllowlist() : []).map(h => ({ type: 'target', id: h, label: h }));
                const seen = new Set();
                const mergedTargets = [...allowTargets, ...(mentionsCache.targets || [])].filter(t => {
                    if (!t || !t.id || seen.has(t.id)) return false;
                    seen.add(t.id);
                    return true;
                });
                return {
                    targets: mergedTargets,
                    scans: mentionsCache.scans || [],
                    reports: mentionsCache.reports || []
                };
            },
            onOpenTool: (toolId) => {
                if (typeof quickLaunchController !== 'undefined' && quickLaunchController && ui.quickLaunchSheet) {
                    openSheet(ui.quickLaunchSheet);
                    quickLaunchController.open(toolId);
                }
            },
            onInputChange: () => {
                ui.userInput.style.height = 'auto';
                ui.userInput.style.height = (ui.userInput.scrollHeight) + 'px';
            }
        })
        : null;

    // Phase 7: Redaction, Ticket Modal, Export PDF, Share Link, Branching
    function applyRedactionToggle(enabled) {
        const next = (ChatCore && typeof ChatCore.setRedactionEnabled === 'function')
            ? ChatCore.setRedactionEnabled(!!enabled)
            : !!enabled;
        if (!ChatCore || typeof ChatCore.setRedactionEnabled !== 'function') {
            document.body.classList.toggle('redaction-mode', next);
        }
        if (ui.settingRedaction) ui.settingRedaction.checked = next;
        return next;
    }
    if (ChatCore && typeof ChatCore.isRedactionEnabled === 'function') {
        applyRedactionToggle(ChatCore.isRedactionEnabled());
    }
    if (ui.settingRedaction) {
        ui.settingRedaction.addEventListener('change', () => applyRedactionToggle(ui.settingRedaction.checked));
    }

    const ticketModal = (ChatCore && typeof ChatCore.createTicketModal === 'function' && ui.ticketModalRoot)
        ? ChatCore.createTicketModal({
            rootEl: ui.ticketModalRoot,
            onSubmit: async (payload) => {
                const resp = await fetchWithAuth('/chatbot/create_ticket', {
                    method: 'POST',
                    body: JSON.stringify(payload)
                });
                const res = await resp.json();
                if (!resp.ok) throw new Error(res.error || 'Failed to create ticket.');
                return res;
            }
        })
        : null;

    async function exportSessionPdf() {
        try {
            const redactExport = !!(ChatCore && ChatCore.isRedactionEnabled && ChatCore.isRedactionEnabled()
                && confirm('Redaction mode is active. Redact sensitive IPs, emails & tokens in the exported report?'));
            const rows = ui.chatHistory.querySelectorAll('.msg-row');
            const messages = [];
            rows.forEach(r => {
                const role = r.classList.contains('user') ? 'user' : (r.classList.contains('system') ? 'system' : 'assistant');
                const contentEl = r.querySelector('.markdown-content');
                let text = r.dataset.rawMarkdown || (contentEl ? contentEl.innerText : '');
                if (redactExport && ChatCore && typeof ChatCore.redactSensitiveText === 'function') {
                    text = ChatCore.redactSensitiveText(text);
                }
                if (text.trim()) messages.push({ role, content: text });
            });
            const resp = await fetchWithAuth('/chatbot/export_pdf', {
                method: 'POST',
                body: JSON.stringify({ session_id: currentSessionId, title: 'NetShield AI Mobile Report', messages })
            });
            if (!resp.ok) throw new Error('Report export failed');
            const blob = await resp.blob();
            const contentType = resp.headers.get('Content-Type') || '';
            const ext = contentType.includes('pdf') ? 'pdf' : 'html';
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `NetShield_Report_${Date.now()}.${ext}`;
            a.click();
            URL.revokeObjectURL(url);
        } catch (err) {
            console.error('[Mobile Export PDF Error]', err);
            alert('Report export failed: ' + err.message);
        }
    }

    async function shareCurrentSession() {
        if (!currentSessionId) {
            alert('Start or select a session first.');
            return;
        }
        try {
            const resp = await fetchWithAuth('/chatbot/create_share_link', {
                method: 'POST',
                body: JSON.stringify({ session_id: currentSessionId, ttl_hours: 24 })
            });
            const data = await resp.json();
            if (!resp.ok || !data.share_url) throw new Error(data.error || 'Could not create share link.');
            const fullUrl = window.location.origin + data.share_url;
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(fullUrl).catch(() => {});
            }
            alert(`Read-only 24h share link copied:\n${fullUrl}`);
        } catch (err) {
            console.error('[Mobile Share Error]', err);
            alert('Share link failed: ' + err.message);
        }
    }

    async function reloadActiveHistory() {
        if (!currentSessionId) return;
        try {
            const resp = await fetchWithAuth(`/chatbot/get_history?session_id=${currentSessionId}`);
            const data = await resp.json();
            if (data && Array.isArray(data.chat_history)) {
                renderHistory(data.chat_history);
            }
        } catch (err) {
            console.error('[Mobile Reload History Error]', err);
        }
    }

    async function switchConversationBranch(targetMessageId) {
        if (!targetMessageId || isProcessing) return;
        try {
            const resp = await fetchWithAuth('/chatbot/switch_branch', {
                method: 'POST',
                body: JSON.stringify({ session_id: currentSessionId, message_id: targetMessageId })
            });
            if (!resp.ok) throw new Error('Branch switch failed');
            await reloadActiveHistory();
        } catch (err) {
            console.error('[Mobile Branch Switch Error]', err);
        }
    }

    function wireMobileAiActions(actionsEl, { getMarkdown, getPromptText, getParentMessageId, branchMeta }) {
        actionsEl.innerHTML = `
            <button class="action-btn copy-btn" title="Copy" aria-label="Copy response"><span class="material-symbols-outlined" style="font-size:14px">content_copy</span></button>
            <button class="action-btn copy-md-btn" title="Copy Markdown" aria-label="Copy as Markdown"><span class="material-symbols-outlined" style="font-size:14px">markdown</span></button>
            <button class="action-btn pdf-btn" title="Export PDF" aria-label="Export PDF report"><span class="material-symbols-outlined" style="font-size:14px">picture_as_pdf</span></button>
            <button class="action-btn regen-btn" title="Regenerate" aria-label="Regenerate response"><span class="material-symbols-outlined" style="font-size:14px">refresh</span></button>
            <button class="action-btn feedback-btn up" title="Helpful" aria-label="Mark helpful"><span class="material-symbols-outlined" style="font-size:14px">thumb_up</span></button>
            <button class="action-btn feedback-btn down" title="Not helpful" aria-label="Mark not helpful"><span class="material-symbols-outlined" style="font-size:14px">thumb_down</span></button>
        `;
        const copyIcon = actionsEl.querySelector('.copy-btn span');
        actionsEl.querySelector('.copy-btn').onclick = () => {
            navigator.clipboard.writeText(getMarkdown());
            copyIcon.textContent = 'check';
            setTimeout(() => { copyIcon.textContent = 'content_copy'; }, 2000);
        };
        const mdIcon = actionsEl.querySelector('.copy-md-btn span');
        actionsEl.querySelector('.copy-md-btn').onclick = () => {
            navigator.clipboard.writeText(getMarkdown());
            mdIcon.textContent = 'check';
            setTimeout(() => { mdIcon.textContent = 'markdown'; }, 2000);
        };
        actionsEl.querySelector('.pdf-btn').onclick = () => exportSessionPdf();
        actionsEl.querySelector('.regen-btn').onclick = () => {
            const promptText = getPromptText();
            const parentId = getParentMessageId();
            if (!promptText) return;
            if (parentId) {
                sendMessage(promptText, { parentMessageId: parentId, branchMode: 'regen' });
            } else {
                ui.userInput.value = promptText;
                sendMessage();
            }
        };
        if (branchMeta && ChatCore && typeof ChatCore.renderBranchSwitcher === 'function') {
            const switcher = ChatCore.renderBranchSwitcher({
                branchIndex: branchMeta.branch_index || 1,
                branchCount: branchMeta.branch_count || 1,
                siblings: branchMeta.siblings || [],
                onSwitch: (targetId) => switchConversationBranch(targetId)
            });
            if (switcher) actionsEl.appendChild(switcher);
        }
    }

    if (ui.btnExportPdf) ui.btnExportPdf.onclick = () => { closePanels(); exportSessionPdf(); };
    if (ui.btnShareSession) ui.btnShareSession.onclick = () => { closePanels(); shareCurrentSession(); };

    const globalCommandPalette = (ChatCore && typeof ChatCore.createGlobalCommandPalette === 'function')
        ? ChatCore.createGlobalCommandPalette({
            backdropEl: document.getElementById('global-command-palette'),
            onClose: () => ui.userInput?.focus(),
            getCommands: () => {
                const cmds = [
                    { group: 'Actions', id: 'new-chat', label: 'New Chat', desc: 'Start a fresh session', icon: 'add_comment', run: () => ui.newChatBtn?.click() },
                    { group: 'Actions', id: 'toggle-theme', label: 'Toggle Theme (Dark / Light)', desc: 'Switch theme', icon: 'contrast', run: () => typeof window.toggleTheme === 'function' && window.toggleTheme() },
                    {
                        group: 'Actions',
                        id: 'toggle-redaction',
                        label: (ChatCore && ChatCore.isRedactionEnabled && ChatCore.isRedactionEnabled()) ? 'Disable Redaction / Demo Mode' : 'Enable Redaction / Demo Mode',
                        desc: 'Blur sensitive IPs, domains, emails & tokens',
                        icon: 'blur_on',
                        run: () => applyRedactionToggle(!(ChatCore && ChatCore.isRedactionEnabled && ChatCore.isRedactionEnabled()))
                    },
                    { group: 'Actions', id: 'export-pdf', label: 'Export PDF Report', desc: 'Download formatted session report', icon: 'picture_as_pdf', run: () => exportSessionPdf() },
                    { group: 'Actions', id: 'share-session', label: 'Create Shareable Link', desc: '24h read-only session URL', icon: 'share', run: () => shareCurrentSession() }
                ];
                document.querySelectorAll('#model-sheet .model-opt').forEach(opt => {
                    cmds.push({
                        group: 'Switch Model',
                        id: 'model-' + opt.getAttribute('data-value'),
                        label: 'Use ' + (opt.textContent || '').trim(),
                        desc: 'Switch active model',
                        icon: 'memory',
                        run: () => opt.click()
                    });
                });
                if (ChatCore.SLASH_COMMANDS) {
                    ChatCore.SLASH_COMMANDS.filter(c => c.kind === 'tool').forEach(c => {
                        cmds.push({
                            group: 'Run Scanner',
                            id: 'scan-' + c.toolId,
                            label: 'Run ' + c.label.slice(1).toUpperCase() + ' Scan',
                            desc: c.desc,
                            icon: c.icon,
                            badge: c.badge,
                            run: () => {
                                if (typeof quickLaunchController !== 'undefined' && quickLaunchController && ui.quickLaunchSheet) {
                                    openSheet(ui.quickLaunchSheet);
                                    quickLaunchController.open(c.toolId);
                                }
                            }
                        });
                    });
                }
                (allSessions || []).slice(0, 8).forEach(s => {
                    cmds.push({
                        group: 'Recent Chats',
                        id: 'sess-' + s.session_id,
                        label: s.title || 'Untitled Analysis',
                        desc: (s.report_type || 'General') + ' session',
                        icon: 'forum',
                        run: () => switchSession(s.session_id)
                    });
                });
                return cmds;
            }
        })
        : null;

    ui.sendBtn.onclick = () => {
        if (isProcessing) stopGeneration();
        else sendMessage();
    };
    ui.userInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            sendMessage();
        } else if (e.key === 'Escape' && isProcessing) {
            e.preventDefault();
            stopGeneration();
        }
    });

    async function sendMessage(overrideText = null, branchOpts = null) {
        const text = (typeof overrideText === 'string' ? overrideText : ui.userInput.value).trim();
        const isBranchedRegen = !!(branchOpts && branchOpts.branchMode === 'regen');
        const isBranchedEdit = !!(branchOpts && branchOpts.branchMode === 'edit');
        const branchParentId = (branchOpts && branchOpts.parentMessageId !== undefined) ? branchOpts.parentMessageId : null;
        const branchMode = (branchOpts && branchOpts.branchMode) ? branchOpts.branchMode : null;
        if((!text && (isBranchedRegen || attachedFiles.length === 0)) || isProcessing) return;

        isProcessing = true;
        isStreamStoppedByUser = false;
        if (srAnnouncer) srAnnouncer.reset();
        activeAbortController = (typeof AbortController !== 'undefined') ? new AbortController() : null;
        setMobileGenerating(true);
        const typeSpeed = ui.settingSpeed ? parseInt(ui.settingSpeed.value) || 20 : 20;
        const contextRefs = (composerPalettes && typeof composerPalettes.getContextRefs === 'function')
            ? composerPalettes.getContextRefs()
            : [];
        
        if (typeof overrideText !== 'string') {
            ui.userInput.value = '';
            ui.userInput.style.height = 'auto';
        }
        if (composerPalettes) {
            composerPalettes.closeAll();
            composerPalettes.clearMentions();
        }
        
        if (ui.welcomeState) {
            ui.welcomeState.style.display = 'none';
        }

        const currentAttachments = isBranchedRegen ? [] : [...attachedFiles];
        if (!isBranchedRegen) {
            attachedFiles = [];
            renderAttachmentPreviews();
        }

        if (isBranchedEdit && branchOpts.editedRow && branchOpts.editedRow.parentNode === ui.chatHistory) {
            while (branchOpts.editedRow.nextSibling) {
                branchOpts.editedRow.nextSibling.remove();
            }
            branchOpts.editedRow.remove();
        }
        if (!isBranchedRegen) {
            addMessage('user', text, true, currentAttachments);
        }
        showTypingIndicator();

        let aiRow = null;
        let aiBubble = null;
        let pipelineCtrl = null;
        let contentDiv = null;
        let fullMarkdownText = "";
        let metadataAction = null;
        let streamedFollowups = [];
        let streamedFindings = [];
        let streamedDiff = null;
        let incRenderer = null;

        const formData = new FormData();
        formData.append('message', text);
        formData.append('verbosity', ui.settingVerbosity.value);
        formData.append('is_incognito', ui.settingIncognito.checked);
        formData.append('llm_mode', ui.hiddenModelInput.value);
        if (contextRefs.length > 0) {
            formData.append('context_refs', JSON.stringify(contextRefs));
        }
        if (branchParentId !== null) {
            formData.append('parent_message_id', String(branchParentId));
        }
        if (branchMode) {
            formData.append('branch_mode', branchMode);
        }
        currentAttachments.forEach(att => formData.append('files', att.file));

        const createPendingAiRow = () => {
            if (aiRow) return;
            ui.chatHistory.querySelectorAll('.msg-row.is-latest').forEach(prev => prev.classList.remove('is-latest'));
            aiRow = document.createElement('div');
            aiRow.className = 'msg-row ai is-latest';
            aiBubble = document.createElement('div');
            aiBubble.className = 'msg-bubble has-inline-identity';
            aiBubble.setAttribute('data-label', 'NetShield AI');

            const identity = (ChatCore && typeof ChatCore.createAiIdentity === 'function')
                ? ChatCore.createAiIdentity(selectedLlmMode)
                : (() => {
                    const fallback = document.createElement('div');
                    fallback.className = 'msg-identity ai-identity';
                    fallback.textContent = 'NetShield AI';
                    return fallback;
                })();
            aiBubble.appendChild(identity);

            if (ChatCore && typeof ChatCore.createPipelinePill === 'function') {
                pipelineCtrl = ChatCore.createPipelinePill('Thinking…');
                aiBubble.appendChild(pipelineCtrl.el);
            }

            contentDiv = document.createElement('div');
            contentDiv.className = 'markdown-content';
            aiBubble.appendChild(contentDiv);

            const actions = document.createElement('div');
            actions.className = 'msg-actions';
            aiBubble.appendChild(actions);
            aiRow.appendChild(aiBubble);
            ui.chatHistory.appendChild(aiRow);
            scrollToBottom(true);

            wireMobileAiActions(actions, {
                getMarkdown: () => fullMarkdownText,
                getPromptText: () => text,
                getParentMessageId: () => lastUserMsgId,
                branchMeta: null
            });

            if (ChatCore && typeof ChatCore.createIncrementalMarkdownRenderer === 'function') {
                incRenderer = ChatCore.createIncrementalMarkdownRenderer({
                    contentEl: contentDiv,
                    parseBlock: (blockText) => {
                        const rawHtml = (typeof marked !== 'undefined') ? marked.parse(blockText) : ChatCore.escapeHtml(blockText);
                        return ChatCore.sanitizeHtml(rawHtml);
                    },
                    parseFull: (allText) => parseContentWithActions(allText).html,
                    onFlush: () => scrollToBottom(false)
                });
            }
        };

        createPendingAiRow();

        try {
            const signalOpt = activeAbortController ? { signal: activeAbortController.signal } : {};
            const response = await fetchWithAuth('/chatbot/chat_stream', {
                method: 'POST',
                body: formData,
                ...signalOpt
            });

            if (!response.body) throw new Error('ReadableStream not supported.');

            const newSessionId = response.headers.get('X-Session-ID');
            if (newSessionId && newSessionId !== currentSessionId) {
                currentSessionId = newSessionId;
            }

            let pillFadedOut = false;

            try {
                await ChatCore.parseStream(response, {
                    onStage: (evt) => {
                        if (pipelineCtrl) pipelineCtrl.setStage(evt.label || evt.stage || 'Processing…');
                    },
                    onToolStart: (evt) => {
                        if (pipelineCtrl && evt && evt.tool) {
                            pipelineCtrl.setStage('Executing `' + evt.tool + '`…');
                        }
                        metadataAction = {
                            tool: evt.tool,
                            parameters: evt.args || evt.parameters || {},
                            monitor_mode: evt.monitor_mode || 'terminal',
                            action_id: evt.action_id || evt.call_id
                        };
                    },
                    onToken: (tokenText) => {
                        fullMarkdownText += tokenText;
                        if (srAnnouncer) srAnnouncer.pushToken(tokenText);
                        if (!pillFadedOut && pipelineCtrl && fullMarkdownText.trim().length > 0) {
                            pillFadedOut = true;
                            pipelineCtrl.fadeOut();
                        }
                        if (incRenderer) {
                            incRenderer.pushToken(tokenText);
                        } else if (contentDiv) {
                            contentDiv.innerHTML = parseContent(fullMarkdownText);
                            scrollToBottom(false);
                        }
                    },
                    onFollowups: (items) => {
                        if (Array.isArray(items)) {
                            streamedFollowups = items;
                        }
                    },
                    onToolResult: (evt) => {
                        if (evt && Array.isArray(evt.findings)) streamedFindings = evt.findings;
                        if (evt && evt.scan_diff) streamedDiff = evt.scan_diff;
                    },
                    onError: (evt) => {
                        console.error("Mobile SSE stream error event:", evt);
                    },
                    onDone: (evt) => {
                        if (pipelineCtrl) pipelineCtrl.fadeOut();
                        if (srAnnouncer) srAnnouncer.flush('Response complete.');
                        if (evt && evt.user_message_id) {
                            lastUserMsgId = evt.user_message_id;
                            if (lastUserRow) lastUserRow.dataset.msgId = String(evt.user_message_id);
                        }
                        if (aiBubble && evt && evt.used_mode && ChatCore && typeof ChatCore.formatModelLabel === 'function') {
                            const chip = aiBubble.querySelector('.ai-model-chip');
                            if (chip) chip.textContent = ChatCore.formatModelLabel(evt.used_mode);
                        }
                    }
                });
            } catch (streamErr) {
                if (!(streamErr && streamErr.name === 'AbortError') && !isStreamStoppedByUser) {
                    console.error("Mobile SSE network loop error:", streamErr);
                }
            }

            if (pipelineCtrl) pipelineCtrl.destroy();
            activeAbortController = null;
            isProcessing = false;
            setMobileGenerating(false);
            if (contentDiv) {
                if (aiRow) aiRow.dataset.rawMarkdown = fullMarkdownText;
                if (incRenderer) {
                    incRenderer.finish(fullMarkdownText);
                } else {
                    contentDiv.innerHTML = parseContentWithActions(fullMarkdownText).html;
                }
                if (entityPopover) entityPopover.bindRoot(contentDiv);
                const finalMeta = parseContentWithActions(fullMarkdownText);
                if (isStreamStoppedByUser && aiBubble && !aiBubble.querySelector('.msg-stopped-badge')) {
                    const stoppedBadge = document.createElement('div');
                    stoppedBadge.className = 'msg-stopped-badge';
                    stoppedBadge.textContent = 'Stopped';
                    contentDiv.after(stoppedBadge);
                }
                if (streamedFindings.length > 0) {
                    const actionsEl = aiBubble.querySelector('.msg-actions');
                    mountBubbleFindings(aiBubble, streamedFindings, streamedDiff, metadataAction ? metadataAction.parameters : null, actionsEl);
                }
                const pillItems = (streamedFollowups && streamedFollowups.length > 0)
                    ? streamedFollowups
                    : finalMeta.actions;
                mountFollowupPills(aiBubble, pillItems, true);
            }
            if (metadataAction && !isStreamStoppedByUser) handleAction(metadataAction);

            if (!ui.settingIncognito.checked) loadSessionList();
            if (branchMode && !ui.settingIncognito.checked && !isStreamStoppedByUser && !metadataAction) {
                await reloadActiveHistory();
            }
            scrollToBottom(false);

        } catch(e) {
            if (pipelineCtrl) pipelineCtrl.destroy();
            if (incRenderer) incRenderer.cancel();
            activeAbortController = null;
            isProcessing = false;
            setMobileGenerating(false);
            if ((e && e.name === 'AbortError') || isStreamStoppedByUser) {
                if (aiBubble && !aiBubble.querySelector('.msg-stopped-badge')) {
                    const stoppedBadge = document.createElement('div');
                    stoppedBadge.className = 'msg-stopped-badge';
                    stoppedBadge.textContent = 'Stopped';
                    aiBubble.appendChild(stoppedBadge);
                }
                return;
            }
            console.error(e);
            if (contentDiv && !fullMarkdownText) contentDiv.innerHTML = parseContent('Error connecting to AI Grid.');
            else if (!aiRow) addMessage('ai', 'Error connecting to AI Grid.');
        }
    }

    // --- Message Rendering & Parsing ---
    function highlightThreats(text) {
        return text.replace(/(<[^>]*>)|(\b(critical|high|medium|low|info)\b)/gi, (match, tag, word) => {
            if (tag) return tag;
            return `<span class="threat-${word.toLowerCase()}">${word}</span>`;
        });
    }

    // Custom Markdown parsing with strict DOMPurify sanitization, threat highlighting and report sectioning
    function parseContentWithActions(text) {
        if (!text) return { html: "", actions: [], suggestions: [] };
        try {
            const extracted = ChatCore
                ? ChatCore.extractLegacyTags(text)
                : { cleanText: text, suggestions: [], actions: [] };
            let processedText = extracted.cleanText;
            const actions = extracted.actions;
            const suggestions = extracted.suggestions;

            // Isolate grid/preset markers onto their own markdown paragraphs so marked.js never merges them with categories
            processedText = processedText
                .replace(/\[GRID_INTRO\]/g, '\n\n[GRID_INTRO]\n\n')
                .replace(/\[SCAN_PRESETS\]/g, '\n\n[SCAN_PRESETS]\n\n');

            // ================================================================
            // PRE-PROCESSOR: Decision Guide (PATH N — STATUS [...] blocks)
            // ================================================================
            if (/PATH\s*\d+\s*[—–\-]/m.test(processedText)) {
                const _pathSevClass = (s) => {
                    const l = (s || '').toLowerCase();
                    if (l.includes('critical'))                  return 'path-critical';
                    if (l.includes('at risk') || l.includes('risk')) return 'path-risk';
                    if (l.includes('moderate'))                  return 'path-moderate';
                    if (l.includes('secure') || l.includes('safe')) return 'path-secure';
                    return '';
                };

                const firstIdx = processedText.search(/PATH\s*\d+\s*[—–\-]/m);
                if (firstIdx !== -1) {
                    const before = processedText.substring(0, firstIdx).replace(/[━─]+[\s\n]*$/, '').trimEnd();
                    const pathsBlock = processedText.substring(firstIdx);

                    const sections = pathsBlock.split(/(?=\bPATH\s*\d+\s*[—–\-])/m).filter(s => s.trim());
                    let hubHtml = '<div class="decision-grid">';

                    sections.forEach(section => {
                        const nlIdx = section.indexOf('\n');
                        if (nlIdx === -1) return;
                        const headerLine = section.substring(0, nlIdx).replace(/[━─]/g, '').trim();
                        const bodyText   = section.substring(nlIdx + 1);

                        const hm = headerLine.match(/PATH\s*(\d+)\s*[—–\-]\s*(.+?)(?:\s*\[([^\]]*)\])?\s*$/i);
                        if (!hm) return;

                        const [, num, rawStatus, metadata] = hm;
                        const cleanStatus = rawStatus.trim();
                        const isActive    = (metadata || '').toUpperCase().includes('YOU ARE HERE');
                        const sevClass    = _pathSevClass(cleanStatus);

                        const descParts = [], steps = [];
                        let timeline = '';

                        bodyText.split('\n').forEach(line => {
                            const l = line.trim();
                            if (!l || /^[━─]+/.test(l)) return;
                            if (/^Recommended Timeline/i.test(l)) {
                                timeline = l.replace(/^Recommended Timeline\s*:\s*/i, '').trim();
                            } else if (l.includes('→') || l.includes('\u2192')) {
                                l.split(/→|\u2192/).forEach(p => { const t = p.trim(); if (t) steps.push(t); });
                            } else {
                                descParts.push(l);
                            }
                        });

                        const stepsHtml = steps.map((s, i) =>
                            `<div class="path-step"><span class="path-step-num">${i + 1}</span><span class="path-step-text">${s}</span></div>`
                        ).join('');

                        const footerHtml = timeline
                            ? `<div class="path-card-footer"><div class="path-timeline"><span class="material-symbols-outlined path-timeline-icon">schedule</span>${timeline}</div></div>`
                            : '';

                        const rightBadges = isActive
                            ? `<span class="path-status-badge">${cleanStatus}</span><span class="path-here-badge">YOU ARE HERE</span>`
                            : `<span class="path-status-badge">${cleanStatus}</span>`;

                        hubHtml +=
                            `<div class="path-card ${sevClass}${isActive ? ' active' : ''}">` +
                                `<div class="path-card-header">` +
                                    `<span class="path-num-pill">PATH ${num}</span>` +
                                    `<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">${rightBadges}</div>` +
                                `</div>` +
                                `<div class="path-card-body">` +
                                    (descParts.length ? `<div class="path-description">${descParts.join(' ')}</div>` : '') +
                                    `<div class="path-steps">${stepsHtml}</div>` +
                                `</div>` +
                                footerHtml +
                            `</div>`;
                    });

                    hubHtml += '</div>';
                    processedText = before + '\n\n' + hubHtml + '\n\n';
                }
            }

            let rawHtml = marked.parse(processedText);
            let html = ChatCore
                ? ChatCore.sanitizeHtml(rawHtml)
                : (typeof DOMPurify !== 'undefined' ? DOMPurify.sanitize(rawHtml) : rawHtml);
            const tempDiv = document.createElement('div');
            tempDiv.innerHTML = html;

            // ===================================================================
            // IMMERSIVE REPORT RENDERER Enrichment Passes
            // ===================================================================

            // --- PASS 1: Section Dividers (numbered H2 headers) ---
            tempDiv.querySelectorAll('h2').forEach(h2 => {
                const text = h2.innerText.trim();
                const match = text.match(/^(\d+)\.\s+(.+)$/);
                if (!match) return;
                const div = document.createElement('div');
                div.className = 'llm-section-divider';
                div.innerHTML = `
                    <div class="llm-divider-line"></div>
                    <span class="llm-section-pill">§${match[1]}</span>
                    <span class="llm-section-title">${match[2]}</span>
                    <div class="llm-divider-line llm-divider-line-rev"></div>
                `;
                h2.replaceWith(div);
            });

            // --- PASS 2: Finding Cards (H3/H4 or bold-para matching Finding pattern) ---
            const _buildFindingCard = (num, name, sev, siblings) => {
                const sevLower = sev.toLowerCase();
                const card = document.createElement('div');
                card.className = `llm-finding-card sev-${sevLower}`;
                card.innerHTML = `
                    <div class="llm-finding-header">
                        <div class="llm-finding-meta">
                            <span class="llm-finding-number">FINDING #${num}</span>
                            <span class="llm-finding-name">${name.trim()}</span>
                        </div>
                        <span class="llm-severity-badge">${sev}</span>
                    </div>
                    <div class="llm-finding-body"></div>
                `;
                const body = card.querySelector('.llm-finding-body');
                siblings.forEach(s => body.appendChild(s));
                return card;
            };

            const _collectSiblings = (startEl) => {
                const siblings = [];
                let next = startEl.nextElementSibling;
                while (next &&
                    !['H2','H3','H4'].includes(next.tagName) &&
                    !next.classList.contains('llm-section-divider') &&
                    !next.classList.contains('llm-finding-card')) {
                    const toAdd = next;
                    next = next.nextElementSibling;
                    siblings.push(toAdd);
                }
                return siblings;
            };

            tempDiv.querySelectorAll('h3, h4').forEach(hx => {
                const rawText = hx.innerText.trim();
                const m = rawText.match(/Finding\s+#?(\d+)\s*[\u2014\u2013-]\s*(.+?)\s*\|\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO)/i);
                if (!m) return;
                const card = _buildFindingCard(m[1], m[2], m[3], _collectSiblings(hx));
                hx.replaceWith(card);
            });

            tempDiv.querySelectorAll('p').forEach(p => {
                const strong = p.querySelector('strong');
                if (!strong) return;
                const rawText = strong.innerText.trim();
                const m = rawText.match(/Finding\s+#?(\d+)\s*[\u2014\u2013-]\s*(.+?)\s*\|\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO)/i);
                if (!m) return;
                const card = _buildFindingCard(m[1], m[2], m[3], _collectSiblings(p));
                p.replaceWith(card);
            });

            // --- PASS 2.5: Lettered Context Items (a., b., c.) ---
            tempDiv.querySelectorAll('p').forEach(p => {
                const text = p.innerText.trim();
                if (/^[a-z][\.\)]\s+/i.test(text) || /^<strong>[a-z][\.\)]\s*<\/strong>/i.test(p.innerHTML)) {
                    p.classList.add('llm-context-item');
                }
            });

            // --- PASS 2.6: Remediation Action Cards (Issue, Action, Benefit, Owner) ---
            tempDiv.querySelectorAll('p').forEach(p => {
                const text = p.innerText.trim();
                if (text.startsWith('Issue:')) {
                    const card = document.createElement('div');
                    card.className = 'llm-remediation-card';
                    
                    const siblings = [p];
                    let next = p.nextElementSibling;
                    const stopKeywords = ['Issue:', 'Finding #', '1. ', '2. '];
                    const fields = ['Action:', 'Benefit:', 'Owner:'];
                    
                    while (next && next.tagName === 'P') {
                        const nextText = next.innerText.trim();
                        if (fields.some(f => nextText.startsWith(f))) {
                            siblings.push(next);
                            next = next.nextElementSibling;
                        } else if (stopKeywords.some(k => nextText.startsWith(k))) {
                            break; 
                        } else {
                            break;
                        }
                    }
                    
                    if (siblings.length > 1) {
                        p.parentNode.insertBefore(card, p);
                        siblings.forEach(s => {
                            s.innerHTML = s.innerHTML.replace(/^(Issue|Action|Benefit|Owner):/i, '<span class="remediation-label">$1:</span>');
                            card.appendChild(s);
                        });
                    }
                }
            });

            // --- PASS 3: Table Panel Wrapping ---
            const _panelVariants = ['variant-meta', 'variant-stat', 'variant-compare', 'variant-action'];
            let _tableIdx = 0;
            tempDiv.querySelectorAll('table').forEach(table => {
                if (table.closest('.llm-table-panel')) return;
                const variant = _panelVariants[_tableIdx % _panelVariants.length];
                _tableIdx++;

                let prev = table.previousElementSibling;
                let label = 'REPORT DATA';
                while (prev) {
                    const txt = (prev.innerText || prev.textContent || '').trim();
                    if (txt && txt.length > 0 && txt.length < 120) {
                        label = txt.replace(/^[#§\s]+/, '').replace(/^\d+\.\s*/, '')
                                   .toUpperCase().substring(0, 55);
                        break;
                    }
                    prev = prev.previousElementSibling;
                }

                const wrapper = document.createElement('div');
                wrapper.className = `llm-table-panel ${variant}`;
                wrapper.innerHTML = `<div class="llm-table-panel-header">${label}</div>`;
                table.parentNode.insertBefore(wrapper, table);
                wrapper.appendChild(table);
            });

            // --- PASS 4: Risk Label Badges (whole-cell keyword match only) ---
            const _riskClassMap = {
                'critical': 'critical', 'high': 'high', 'at risk': 'high',
                'moderate': 'moderate', 'medium': 'moderate',
                'low': 'low', 'safe': 'safe', 'info': 'safe'
            };
            tempDiv.querySelectorAll('td').forEach(td => {
                if (td.querySelector('.llm-risk-label')) return;
                const txt = td.innerText.trim().toLowerCase();
                for (const [key, cls] of Object.entries(_riskClassMap)) {
                    if (txt === key) {
                        const badge = document.createElement('span');
                        badge.className = `llm-risk-label ${cls}`;
                        badge.textContent = td.innerText.trim().toUpperCase();
                        td.innerHTML = '';
                        td.appendChild(badge);
                        break;
                    }
                }
            });

            // --- PASS 5: Remediation Priority Row Accents ---
            tempDiv.querySelectorAll('tr').forEach(tr => {
                const firstTd = tr.querySelector('td:first-child');
                if (!firstTd || firstTd.querySelector('.llm-priority-badge')) return;
                const txt = firstTd.innerText.trim();
                if (['1','2','3'].includes(txt)) {
                    tr.classList.add(`llm-priority-${txt}`);
                    firstTd.innerHTML = `<span class="llm-priority-badge p${txt}">${txt}</span>`;
                }
            });

            // --- PASS 6: Risk Score Animated Fill Bars ---
            tempDiv.querySelectorAll('td').forEach(td => {
                if (td.querySelector('.llm-risk-label,.llm-score-bar')) return;
                const txt = td.innerText.trim();
                const score = parseFloat(txt);
                if (isNaN(score) || score < 0 || score > 10) return;
                if (txt !== String(score) && txt !== score.toFixed(1)) return;

                td.classList.add('llm-score-cell');
                const barColor = score >= 7.5 ? 'rgba(251,113,133,0.18)' :
                                  score >= 4.5 ? 'rgba(251,191,36,0.14)' :
                                                 'rgba(96,165,250,0.14)';
                const bar = document.createElement('div');
                bar.className = 'llm-score-bar';
                bar.style.cssText = `--bar-color: ${barColor}; width: 0%;`;
                td.prepend(bar);
                requestAnimationFrame(() => {
                    setTimeout(() => { bar.style.width = (score * 10) + '%'; }, 80);
                });
            });

            // --- PASS 7: Code Container & Table Scroll Standardization ---
            if (ChatCore && typeof ChatCore.enhanceCodeBlocks === 'function') {
                ChatCore.enhanceCodeBlocks(tempDiv, { collapseLines: 25 });
            } else {
                tempDiv.querySelectorAll('pre').forEach(pre => {
                    if (pre.closest('.code-container')) return;
                    const container = document.createElement('div');
                    container.className = 'code-container';
                    pre.parentNode.insertBefore(container, pre);
                    container.appendChild(pre);
                });
            }
            if (ChatCore && typeof ChatCore.enhanceTables === 'function') {
                ChatCore.enhanceTables(tempDiv);
            }

            // --- PASS 8 & 8.5: Bento Scheduling & Security Scanner Cards (Phase 3.1) ---
            if (ChatCore && typeof ChatCore.buildSchedulingGrid === 'function') {
                ChatCore.buildSchedulingGrid(tempDiv);
            }
            if (ChatCore && typeof ChatCore.buildSecurityToolsGrid === 'function') {
                ChatCore.buildSecurityToolsGrid(tempDiv);
            }

            // --- PASS 10: Special System Markers ---
            tempDiv.innerHTML = tempDiv.innerHTML
                .replace(/<p>\s*\[GRID_INTRO\]\s*<\/p>|\[GRID_INTRO\]/g, 
                    `<div class="grid-intro-banner">
                        <span class="material-symbols-outlined grid-icon">hub</span>
                        <div class="grid-text">
                            <div class="grid-title">Security Grid Orchestration</div>
                            <div class="grid-sub">Select a module below to initiate a strategic security assessment.</div>
                        </div>
                    </div>`)
                .replace(/<p>\s*\[MEMORY_UPDATED\]\s*<\/p>|\[MEMORY_UPDATED\]/g,
                    `<div class="memory-updated-chip" title="A persistent fact or rule has been saved to your personal context.">
                        <span class="material-symbols-outlined">memory</span>
                        <span>Memory Banks Updated</span>
                    </div>`)
                .replace(/\[SCAN_PRESETS\]/g, '');

            // --- Cleanup: Remove empty paragraphs ---
            tempDiv.querySelectorAll('p').forEach(p => {
                if (!p.innerText.trim() && !p.querySelector('img, video, iframe, .ai-suggestion-chip, .memory-updated-chip')) {
                    p.remove();
                }
            });

            // --- Font Sanitization ---
            const FONT_UI   = "var(--font-primary)";
            const FONT_MONO = "var(--font-code)";
            const _uiEls = 'p, li, td, th, blockquote, strong, em, a, .llm-context-item, .llm-finding-body';
            tempDiv.querySelectorAll(_uiEls).forEach(el => {
                el.style.setProperty('font-family', FONT_UI, 'important');
            });
            tempDiv.querySelectorAll('h1, h2, h3, h4, h5, h6, code, pre, pre *, .remediation-label, .llm-finding-number, .llm-finding-name, .llm-table-panel-header').forEach(el => {
                el.style.setProperty('font-family', FONT_MONO, 'important');
            });

            return { html: highlightThreats(tempDiv.innerHTML), actions, suggestions };
        } catch (e) {
            console.error("Markdown parsing error:", e);
            return { html: ChatCore ? ChatCore.escapeHtml(text) : text, actions: [], suggestions: [] };
        }
    }

    function parseContent(text) {
        return parseContentWithActions(text).html;
    }

    function mountFollowupPills(bubble, items, isLatest = true) {
        if (!bubble || !ChatCore || typeof ChatCore.renderFollowupPills !== 'function') return;
        bubble.querySelectorAll('.followup-pills').forEach(el => el.remove());
        if (!Array.isArray(items) || items.length === 0) return;

        const pillsEl = ChatCore.renderFollowupPills(items, (promptText) => {
            if (!ui.userInput || isProcessing) return;
            ui.userInput.value = promptText;
            ui.userInput.focus();
            ui.userInput.style.height = 'auto';
            ui.userInput.style.height = ui.userInput.scrollHeight + 'px';
            sendMessage();
        }, { historyRoot: ui.chatHistory, isLatest });

        if (pillsEl) {
            bubble.appendChild(pillsEl);
        }
    }

    // Phase 6.2 & 6.3: Mobile Inspector Bottom Sheet + Entity Popover
    const inspectorPanel = (ChatCore && typeof ChatCore.createInspectorPanel === 'function')
        ? ChatCore.createInspectorPanel({
            panelEl: document.getElementById('inspector-sheet-slot'),
            isSheet: true,
            onOpen: () => { if (ui.inspectorSheet) openSheet(ui.inspectorSheet); },
            onClose: () => { if (typeof closeAllSheets === 'function') closeAllSheets(); },
            onFetchRaw: async (rawRef) => {
                try {
                    const r = await fetchWithAuth('/chatbot/get_raw_output?raw_ref=' + encodeURIComponent(rawRef));
                    if (r && r.ok) {
                        const d = await r.json();
                        return d.content || '';
                    }
                } catch (e) {}
                return 'Unable to fetch raw output.';
            },
            onFix: (finding) => {
                if (!ui.userInput || isProcessing) return;
                const refId = [finding.cwe, ...(finding.cve || [])].filter(Boolean).join(', ');
                setInput(`Provide concrete remediation steps and patch commands for "${finding.title}"${refId ? ' (' + refId + ')' : ''} on ${finding.asset || 'target'}.`);
                sendMessage();
            }
        })
        : null;

    const entityPopover = (ChatCore && typeof ChatCore.createEntityPopoverController === 'function')
        ? ChatCore.createEntityPopoverController({
            popoverEl: document.getElementById('entity-popover'),
            onLookup: async (val) => {
                const r = await fetchWithAuth('/chatbot/entity_lookup?entity=' + encodeURIComponent(val));
                if (r && r.ok) {
                    const d = await r.json();
                    return d.summary || '';
                }
                return '';
            },
            onScanEntity: (val) => {
                if (typeof quickLaunchController !== 'undefined' && quickLaunchController && ui.quickLaunchSheet) {
                    ChatCore.saveLastTarget('nmap', val);
                    openSheet(ui.quickLaunchSheet);
                    quickLaunchController.open('nmap');
                }
            },
            onAskPrompt: (promptText) => {
                if (!ui.userInput || isProcessing) return;
                setInput(promptText);
                sendMessage();
            },
            onViewEntity: (val, kind, summaryText) => {
                if (!inspectorPanel) return;
                inspectorPanel.open({
                    id: 'entity-' + val.replace(/[^a-z0-9_-]/gi, '-'),
                    title: val,
                    severity: 'info',
                    cvss: null,
                    cwe: null,
                    cve: kind === 'cve' ? [val] : [],
                    asset: kind === 'cve' ? '' : val,
                    evidence: summaryText,
                    remediation: 'Inspect recent scans or trigger an Nmap/ZAP check on this entity.',
                    status: 'existing'
                });
            }
        })
        : null;

    function mountBubbleFindings(bubble, findings, scanDiff, toolArgs, beforeEl) {
        if (!bubble || !ChatCore || typeof ChatCore.renderFindingsGroup !== 'function') return;
        bubble.querySelectorAll('.findings-section').forEach(el => el.remove());
        if (!Array.isArray(findings) || findings.length === 0) return;

        const groupEl = ChatCore.renderFindingsGroup(findings, scanDiff, {
            onFix: (finding) => {
                if (!ui.userInput || isProcessing) return;
                const refId = [finding.cwe, ...(finding.cve || [])].filter(Boolean).join(', ');
                setInput(`Provide concrete remediation steps and patch commands for "${finding.title}"${refId ? ' (' + refId + ')' : ''} on ${finding.asset || 'target'}.`);
                sendMessage();
            },
            onRescan: (finding) => {
                const targetVal = (toolArgs && (toolArgs.target_ip || toolArgs.target_url || toolArgs.target))
                    || (finding.asset ? String(finding.asset).split(':')[0] : '');
                if (typeof quickLaunchController !== 'undefined' && quickLaunchController && ui.quickLaunchSheet) {
                    const guessedTool = String(finding.asset || '').startsWith('http') ? 'zap' : 'nmap';
                    if (targetVal) ChatCore.saveLastTarget(guessedTool, targetVal);
                    openSheet(ui.quickLaunchSheet);
                    quickLaunchController.open(guessedTool);
                }
            },
            onIgnore: async (finding, ignored) => {
                try {
                    await fetchWithAuth('/chatbot/finding_action', {
                        method: 'POST',
                        body: JSON.stringify({
                            finding_id: finding.id,
                            action: ignored ? 'ignore' : 'unignore',
                            title: finding.title
                        })
                    });
                } catch (e) {}
            },
            onOpenDetails: (finding, triggerBtn, allList, diffObj) => {
                if (inspectorPanel) inspectorPanel.open(finding, triggerBtn, allList, diffObj);
            },
            onTicket: (finding) => {
                if (ticketModal) ticketModal.open(finding);
            }
        });

        if (groupEl) {
            if (entityPopover) entityPopover.bindRoot(groupEl);
            if (beforeEl && beforeEl.parentNode === bubble) bubble.insertBefore(groupEl, beforeEl);
            else bubble.appendChild(groupEl);
        }

        if (inspectorPanel && !inspectorPanel.isOpen() && window.location.hash && window.location.hash.startsWith('#inspector=')) {
            const targetId = decodeURIComponent(window.location.hash.slice('#inspector='.length));
            const match = findings.find(f => f && f.id === targetId);
            if (match) inspectorPanel.open(match, null, findings, scanDiff);
        }
    }

    function addMessage(role, text, animate = true, attachments = [], structuredParts = null, isLatestMessage = true, msgMeta = null) {
        ui.welcomeState.style.display = 'none';
        if (text === "[ANALYSIS_TRIGGER]" || role === 'system_hidden') return;

        let cleanText = text || "";
        let metadataAction = null;
        if (cleanText.includes("__METADATA_ACTION__:")) {
            const parts = cleanText.split("__METADATA_ACTION__:");
            cleanText = parts[0].trim();
            try { metadataAction = JSON.parse(parts[1]); } catch(e) { }
        }
        if (!metadataAction && structuredParts && Array.isArray(structuredParts.tool_calls) && structuredParts.tool_calls.length > 0) {
            metadataAction = structuredParts.tool_calls[0];
        }

        if (cleanText === "" && metadataAction && !animate) {
             handleAction(metadataAction, true);
             return;
        }

        // [NEW] System Notification Translation (Matches Desktop)
        let displayContext = cleanText;
        if (role === 'system' && displayContext.includes("SYSTEM_NOTIFICATION:")) {
            displayContext = displayContext.replace("SYSTEM_NOTIFICATION:", "**STATUS:**")
                                          .replace("successfully synchronized.", "Analysis Online.")
                                          .replace("Summary: ", "\n\n---\n\n");
        }

        const row = document.createElement('div');
        row.className = `msg-row ${role}`;
        row.dataset.rawMarkdown = cleanText;
        if (msgMeta && msgMeta.id != null) row.dataset.msgId = String(msgMeta.id);
        if (msgMeta && msgMeta.parent_id !== undefined) {
            row.dataset.parentId = msgMeta.parent_id == null ? '' : String(msgMeta.parent_id);
        }
        
        const bubble = document.createElement('div');
        bubble.className = 'msg-bubble';
        if (isLatestMessage) {
            ui.chatHistory.querySelectorAll('.msg-row.is-latest').forEach(prev => prev.classList.remove('is-latest'));
            row.classList.add('is-latest');
        }
        let label = 'NetShield AI';
        if (role === 'user') label = 'Human Analyst';
        else if (role === 'system') label = 'System Core';
        bubble.setAttribute('data-label', label);

        if (role === 'ai' || role === 'assistant') {
            bubble.classList.add('has-inline-identity');
            const modelUsed = (structuredParts && structuredParts.used_mode) || '';
            const identity = (ChatCore && typeof ChatCore.createAiIdentity === 'function')
                ? ChatCore.createAiIdentity(modelUsed)
                : (() => {
                    const fallback = document.createElement('div');
                    fallback.className = 'msg-identity ai-identity';
                    fallback.textContent = 'NetShield AI';
                    return fallback;
                })();
            bubble.appendChild(identity);
        }
        
        if (attachments && attachments.length > 0) {
            const attachContainer = document.createElement('div');
            attachContainer.className = 'msg-attachments';
            attachments.forEach(a => {
                const card = document.createElement('div');
                card.className = 'msg-attachment-card';
                const url = a.url || a.previewUrl || '';
                if (a.type === 'image') {
                    const img = document.createElement('img');
                    img.src = url;
                    img.alt = a.name || 'Attachment';
                    card.appendChild(img);
                } else {
                    card.classList.add('doc-type');
                    const iconSpan = document.createElement('span');
                    iconSpan.className = 'material-symbols-outlined';
                    iconSpan.textContent = a.type === 'pcap' ? 'settings_input_component' : 'description';
                    const nameDiv = document.createElement('div');
                    nameDiv.className = 'file-name';
                    nameDiv.textContent = a.name || 'Document';
                    card.appendChild(iconSpan);
                    card.appendChild(nameDiv);
                }
                attachContainer.appendChild(card);
            });
            row.appendChild(attachContainer);
        }

        const contentDiv = document.createElement('div');
        contentDiv.className = 'markdown-content';
        const parsed = parseContentWithActions(displayContext);
        contentDiv.innerHTML = parsed.html;
        if (entityPopover && (role === 'ai' || role === 'assistant' || role === 'system')) {
            entityPopover.bindRoot(contentDiv);
        }
        bubble.appendChild(contentDiv);
        
        if (role === 'ai' || role === 'assistant' || role === 'system') {
           if (structuredParts && Array.isArray(structuredParts.findings) && structuredParts.findings.length > 0) {
               const toolArgs = (structuredParts.tool_calls && structuredParts.tool_calls[0]) ? structuredParts.tool_calls[0].parameters : null;
               mountBubbleFindings(bubble, structuredParts.findings, structuredParts.scan_diff || null, toolArgs, null);
           }
           if (role !== 'system') {
                const actions = document.createElement('div');
                actions.className = 'msg-actions';
                const capturedUserPrompt = lastUserMessage;
                const capturedParentId = (msgMeta && msgMeta.parent_id != null) ? msgMeta.parent_id : lastUserMsgId;
                wireMobileAiActions(actions, {
                    getMarkdown: () => cleanText,
                    getPromptText: () => capturedUserPrompt || lastUserMessage,
                    getParentMessageId: () => capturedParentId,
                    branchMeta: msgMeta
                });
                bubble.appendChild(actions);

                const followupItems = (structuredParts && Array.isArray(structuredParts.followups) && structuredParts.followups.length > 0)
                    ? structuredParts.followups
                    : parsed.actions;
                mountFollowupPills(bubble, followupItems, isLatestMessage);
           }
        } else {
           lastUserMessage = cleanText;
           lastUserRow = row;
           if (msgMeta && msgMeta.id != null) lastUserMsgId = msgMeta.id;
           const userControls = document.createElement('div');
           userControls.className = 'user-msg-edit-row';
           const editBtn = document.createElement('button');
           editBtn.type = 'button';
           editBtn.className = 'action-btn edit-msg-btn';
           editBtn.title = 'Edit message to branch';
           editBtn.setAttribute('aria-label', 'Edit message');
           editBtn.innerHTML = '<span class="material-symbols-outlined" style="font-size:14px">edit</span>';
           editBtn.onclick = () => {
               if (isProcessing || bubble.querySelector('.msg-edit-box')) return;
               const editBox = document.createElement('div');
               editBox.className = 'msg-edit-box';
               const ta = document.createElement('textarea');
               ta.className = 'msg-edit-textarea';
               ta.value = cleanText;
               const btnRow = document.createElement('div');
               btnRow.className = 'msg-edit-actions';
               const cancelBtn = document.createElement('button');
               cancelBtn.type = 'button';
               cancelBtn.className = 'btn-secondary';
               cancelBtn.textContent = 'Cancel';
               const saveBtn = document.createElement('button');
               saveBtn.type = 'button';
               saveBtn.className = 'btn-primary';
               saveBtn.textContent = 'Save & Branch';
               cancelBtn.onclick = () => {
                   editBox.remove();
                   contentDiv.style.display = '';
               };
               saveBtn.onclick = () => {
                   const nextVal = ta.value.trim();
                   if (!nextVal) return;
                   editBox.remove();
                   contentDiv.style.display = '';
                   const pIdRaw = row.dataset.parentId;
                   const pId = (pIdRaw !== undefined && pIdRaw !== '') ? Number(pIdRaw) : null;
                   sendMessage(nextVal, { parentMessageId: pId, branchMode: 'edit', editedRow: row });
               };
               btnRow.appendChild(cancelBtn);
               btnRow.appendChild(saveBtn);
               editBox.appendChild(ta);
               editBox.appendChild(btnRow);
               contentDiv.style.display = 'none';
               bubble.insertBefore(editBox, userControls);
               ta.focus();
           };
           userControls.appendChild(editBtn);
           if (msgMeta && ChatCore && typeof ChatCore.renderBranchSwitcher === 'function') {
               const switcher = ChatCore.renderBranchSwitcher({
                   branchIndex: msgMeta.branch_index || 1,
                   branchCount: msgMeta.branch_count || 1,
                   siblings: msgMeta.siblings || [],
                   onSwitch: (targetId) => switchConversationBranch(targetId)
               });
               if (switcher) userControls.appendChild(switcher);
           }
           bubble.appendChild(userControls);
        }

        row.appendChild(bubble);
        ui.chatHistory.appendChild(row);

        if (metadataAction && !animate && cleanText !== "") {
            handleAction(metadataAction, true);
        }
        if (animate) scrollToBottom();
    }

    // Tool icon map for the action card header
    const _toolIconMap = {
        'nmap_scan': 'radar', 'zap_scan': 'bolt', 'ssl_scan': 'lock',
        'sql_injection_scan': 'database', 'packet_sniffer': 'wifi_tethering',
        'api_security_scan': 'api', 'killchain_audit': 'account_tree',
        'semgrep_sast_scan': 'code', 'schedule_scan': 'calendar_month'
    };

    async function handleAction(action, isRestore = false, reattachStreamUrl = null, isCompleted = false) {
        if (!action || !action.tool) return;
        
        // Resolve actual status via DB if restoring
        if (isRestore && action.action_id) {
            try {
                const statusRes = await fetchWithAuth(`/chatbot/get_action_status?action_id=${action.action_id}`);
                const statusData = await statusRes.json();
                if (statusData.status === 'success') {
                    if (statusData.scan_status === 'Running') {
                        isRestore = false; // Act as if we just triggered it
                        reattachStreamUrl = statusData.stream_url;
                    } else if (statusData.scan_status === 'Completed') {
                        isRestore = true;
                        isCompleted = true;
                    } else {
                        isRestore = false; // Render deployable state
                    }
                }
            } catch (e) { console.error("Status fetch failed", e); }
        }

        const displayTool = action.tool.split('_').map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ');
        const toolIcon    = _toolIconMap[action.tool] || 'security';

        let stateClass, stateLabel, stateIcon, stateIconSpin;
        if (action.tool === 'schedule_scan') {
            stateClass = 'state-scheduled'; stateLabel = 'MISSION SCHEDULED'; stateIcon = 'event_available'; stateIconSpin = false;
        } else if (isCompleted || (isRestore && !reattachStreamUrl)) {
            stateClass = 'state-complete'; stateLabel = 'DATA ACQUIRED'; stateIcon = 'check_circle'; stateIconSpin = false;
        } else if (reattachStreamUrl) {
            stateClass = 'state-active';   stateLabel = 'SYNCHRONIZING'; stateIcon = 'sync';          stateIconSpin = true;
        } else {
            stateClass = 'state-deploy';   stateLabel = 'DEPLOYING';     stateIcon = 'sync';          stateIconSpin = true;
        }

        // Build parameter rows
        let paramRowsHtml = '';
        if (action.parameters) {
            for (const [key, value] of Object.entries(action.parameters)) {
                paramRowsHtml += `
                    <div class="ac-param-row">
                        <span class="ac-param-key">${key.replace(/_/g, ' ')}</span>
                        <span class="ac-param-val">${value}</span>
                    </div>`;
            }
        }

        const terminalHidden = (isCompleted || (isRestore && !reattachStreamUrl)) ? 'display:none' : (reattachStreamUrl ? '' : 'display:none');
        const footerHidden   = (isCompleted || (isRestore && !reattachStreamUrl)) ? '' : 'display:none';
        const dlHidden       = (isCompleted || (isRestore && !reattachStreamUrl)) ? '' : 'display:none';
        const footerLabel    = (isCompleted || (isRestore && !reattachStreamUrl)) ? 'DATASET LOADED FROM CACHE.' : 'SYNCHRONIZING ANALYTICS...';

        const row = document.createElement('div');
        row.className = 'msg-row system-action';
        row.setAttribute('data-tool', action.tool);
        row.innerHTML = `
            <div class="action-card ${stateClass}">
                <div class="ac-header">
                    <div class="ac-title-group">
                        <div class="ac-tool-info">
                            <span class="ac-tool-name">${displayTool}</span>
                            <span class="ac-tool-sub">Security Module</span>
                        </div>
                    </div>
                    <div class="ac-state-badge">
                        <span class="material-symbols-outlined ac-state-icon${stateIconSpin ? ' spin' : ''}">${stateIcon}</span>
                        <span>${stateLabel}</span>
                    </div>
                </div>

                ${paramRowsHtml ? `<div class="ac-params">${paramRowsHtml}</div>` : ''}

                <div class="ac-actions">
                    <button class="ac-btn btn-redirect">
                        <span class="material-symbols-outlined" style="font-size:0.9rem">open_in_new</span>
                        VIEW MODULE
                    </button>
                    <button class="ac-btn btn-download" style="${dlHidden}">
                        <span class="material-symbols-outlined" style="font-size:0.9rem">download</span>
                        PDF REPORT
                    </button>
                </div>

                <div class="ac-terminal" style="${terminalHidden}">
                    <div class="ac-terminal-header">
                        <div class="ac-terminal-title">
                            <span class="material-symbols-outlined" style="font-size:0.85rem">terminal</span>
                            LIVE TELEMETRY
                        </div>
                        <div class="progress-container" style="display:none; flex:1; align-items:center; gap:0.75rem; max-width:240px;">
                            <div class="ac-progress-track">
                                <div class="progress-fill"></div>
                            </div>
                            <span class="progress-percent">0%</span>
                        </div>
                    </div>
                    <div class="terminal-body"></div>
                </div>

                <div class="ac-footer" style="${footerHidden}">
                    <span class="material-symbols-outlined" style="font-size:0.9rem">insights</span>
                    <span class="status-badge">${footerLabel}</span>
                </div>
            </div>
        `;
        ui.chatHistory.appendChild(row);
        if (!isRestore) scrollToBottom();

        // Common Tool URL Maps
        const toolUrlMap = {
            'nmap_scan': '/network_scanner/',
            'zap_scan': '/zap_scanner/',
            'ssl_scan': '/ssl_scanner/',
            'sql_injection_scan': '/sql_scanner/',
            'packet_sniffer': '/packet_sniffer/',
            'api_security_scan': '/api_scanner/',
            'killchain_audit': '/killchain/',
            'semgrep_sast_scan': '/semgrep_scanner/',
            'schedule_scan': '/scheduler/'
        };

        const toolDownloadMap = {
            'nmap_scan': '/network_scanner/download_pdf',
            'zap_scan': '/zap_scanner/download_pdf',
            'ssl_scan': '/ssl_scanner/download_pdf',
            'sql_injection_scan': '/sql_scanner/download_pdf',
            'packet_sniffer': '/packet_sniffer/download_pdf',
            'api_security_scan': '/api_scanner/download_pdf',
            'killchain_audit': '/killchain/download_report',
            'semgrep_sast_scan': '/semgrep_scanner/download_pdf'
        };

        const btnRedirect = row.querySelector('.btn-redirect');
        const btnDownload = row.querySelector('.btn-download');

        const setupButtons = () => {
            btnRedirect.onclick = (e) => {
                const url = toolUrlMap[action.tool];
                if (url) window.location.href = url;
            };
            btnDownload.onclick = () => {
                const url = toolDownloadMap[action.tool];
                if (url) window.open(url, '_blank');
            };
        };

        setupButtons();

        if (isRestore && !isCompleted) return;

        if (isCompleted) {
            promptForAnalysis(action.tool);
            return;
        }

        if (reattachStreamUrl) {
            setupStreaming(reattachStreamUrl, row, displayTool, action.tool);
            return;
        }

        // Special handling for Scheduling
        if (action.tool === 'schedule_scan') {
            try {
                const response = await fetchWithAuth('/chatbot/execute_schedule', {
                    method: 'POST',
                    body: JSON.stringify(action.parameters)
                });
                if (!response.ok) throw new Error("Scheduling request failed");
                const result = await response.json();
                
                const card = row.querySelector('.action-card');
                const stateBadge = row.querySelector('.ac-state-badge span:last-child');
                const stateIconEl = row.querySelector('.ac-state-icon');
                
                if (card) { card.classList.remove('state-deploy'); card.classList.add('state-scheduled'); }
                if (stateBadge) stateBadge.textContent = 'PERSISTED';
                if (stateIconEl) stateIconEl.textContent = 'event_available';
                
                const successMsg = document.createElement('p');
                successMsg.className = 'ac-prompt-text scan-sync-success';
                successMsg.textContent = `SUCCESS: Mission orchestrated for ${result.next_run || 'future'}.`;
                row.querySelector('.ac-params')?.appendChild(successMsg) || row.querySelector('.action-card')?.appendChild(successMsg);
                
            } catch (e) {
                console.error("Scheduling failed:", e);
                const card = row.querySelector('.action-card');
                if (card) { card.classList.remove('state-deploy'); card.classList.add('state-error'); }
            }
            return;
        }

        try {
            const response = await fetchWithAuth('/chatbot/execute_action', {
                method: 'POST',
                body: JSON.stringify(action)
            });
            const result = await response.json();

            if (result.status === 'success') {
                setupStreaming(result.stream_url, row, displayTool, action.tool);
            } else {
                const card = row.querySelector('.action-card');
                const stateIcon = row.querySelector('.ac-state-icon');
                const stateBadge = row.querySelector('.ac-state-badge');
                if (card) { card.classList.remove('state-deploy'); card.classList.add('state-error'); }
                if (stateIcon) { stateIcon.textContent = 'error'; stateIcon.classList.remove('spin'); }
                if (stateBadge) stateBadge.querySelector('span:last-child').textContent = 'OFFLINE';
            }
        } catch (e) { 
            console.error("Action execution failed:", e);
            const card = row.querySelector('.action-card');
            const stateIcon = row.querySelector('.ac-state-icon');
            const stateBadge = row.querySelector('.ac-state-badge');
            if (card) { card.classList.remove('state-deploy'); card.classList.add('state-error'); }
            if (stateIcon) { stateIcon.textContent = 'error'; stateIcon.classList.remove('spin'); }
            if (stateBadge) stateBadge.querySelector('span:last-child').textContent = 'OFFLINE';
        }
    }

    function setupStreaming(streamUrl, row, displayTool, toolName, btnDownloadParam = null) {
        const card        = row.querySelector('.action-card');
        const stateIcon   = row.querySelector('.ac-state-icon');
        const stateBadge  = row.querySelector('.ac-state-badge span:last-child');
        const terminalEl  = row.querySelector('.ac-terminal');
        const terminalBody = row.querySelector('.terminal-body');
        const progressContainer = row.querySelector('.progress-container');
        const progressFill = row.querySelector('.progress-fill');
        const progressText = row.querySelector('.progress-percent');
        const btnDownload = btnDownloadParam || row.querySelector('.btn-download');

        if (card)      { card.classList.remove('state-deploy'); card.classList.add('state-active'); }
        if (stateIcon) { stateIcon.textContent = 'check_circle'; stateIcon.classList.remove('spin'); }
        if (stateBadge) stateBadge.textContent = 'CORE ACTIVE';

        if (terminalEl) terminalEl.style.display = '';
        const eventSource = new EventSource(streamUrl);
        
        eventSource.onmessage = (e) => {
            if (e.data === ': keep-alive') return;

            let isProgress = false;
            // Handle Progress Updates
            if (e.data.includes('[PROGRESS]')) {
                const match = e.data.match(/(\d+)%/);
                if (match) {
                    const percent = match[1];
                    if (progressContainer) {
                        progressContainer.style.display = 'flex';
                        if (progressFill) progressFill.style.width = `${percent}%`;
                        if (progressText) progressText.textContent = `${percent}%`;
                    }
                    isProgress = true;
                }
            }

            // Check for text-based progress bars
            const cleanedMessage = e.data.replace(/\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]\s*/g, "").trim();
            const isTextProgressBar = cleanedMessage.startsWith('[') && cleanedMessage.includes('%');

            if (isTextProgressBar) {
                const lastLine = terminalBody.lastElementChild;
                if (lastLine && lastLine.getAttribute('data-is-progress') === 'true') {
                    lastLine.querySelector('.term-time').textContent = new Date().toLocaleTimeString([], { hour12: false });
                    lastLine.querySelector('.term-text').textContent = cleanedMessage;
                    return;
                }
            }

            const line = document.createElement('div');
            line.className = 'terminal-line';
            if (isProgress) {
                line.classList.add('progress-line');
                terminalBody.querySelectorAll('.progress-line').forEach(el => el.remove());
            }
            if (isTextProgressBar) {
                line.setAttribute('data-is-progress', 'true');
            }
            
            const timeSpan = document.createElement('span');
            timeSpan.className = 'term-time';
            timeSpan.textContent = new Date().toLocaleTimeString([], { hour12: false });
            
            const textSpan = document.createElement('span');
            textSpan.className = 'term-text';
            
            if (e.data.includes('[!]') || e.data.toLowerCase().includes('error')) textSpan.classList.add('error');
            else if (e.data.includes('[+') || e.data.toLowerCase().includes('success')) textSpan.classList.add('success');
            else if (e.data.includes('[*]')) textSpan.classList.add('info');
            
            textSpan.textContent = e.data.replace('[PROGRESS] ', '');
            
            line.appendChild(timeSpan);
            line.appendChild(textSpan);
            terminalBody.appendChild(line);
            terminalBody.scrollTop = terminalBody.scrollHeight;

            if (e.data.includes('SYSTEM_EVENT: READY_FOR_ANALYSIS')) {
                eventSource.close();
                
                const titleNode = row.querySelector('.ac-tool-name');
                if (titleNode) titleNode.textContent = `[COMPLETE]: ${displayTool.toUpperCase()}`;
                
                const footerBadge = row.querySelector('.status-badge');
                if (footerBadge) {
                    footerBadge.innerHTML = `
                        <span class="material-symbols-outlined" style="font-size: 1rem;">analytics</span>
                        DATASET READY.
                    `;
                }
                
                const footer = row.querySelector('.ac-footer');
                if (footer) footer.style.display = 'flex';
                
                if (btnDownload) btnDownload.style.display = 'block';
                promptForAnalysis(toolName);
            }
        };

        eventSource.onerror = () => eventSource.close();
    }

    // --- Topology Graph Logic ---

    if (ui.btnViewTopology) {
        ui.btnViewTopology.onclick = async () => {
            if (!currentSessionId) {
                alert("Please start an analysis session first.");
                return;
            }

            closePanels();
            ui.topologySheet.classList.add('open');
            ui.overlay.classList.add('show');
            
            ui.topologyContainer.innerHTML = '<div class="topology-status-msg">Fetching topology data...</div>';

            try {
                const response = await fetchWithAuth(`/chatbot/session/${currentSessionId}/graph`);
                const data = await response.json();

                if (data.success && data.graph_data && data.graph_data.nodes && data.graph_data.nodes.length > 0) {
                    renderTopology(data.graph_data);
                } else {
                    ui.topologyContainer.innerHTML = '<div class="topology-status-error">No infrastructure data available for this session yet.</div>';
                }
            } catch (error) {
                console.error("Graph Fetch Error:", error);
                ui.topologyContainer.innerHTML = '<div class="topology-status-error">Failed to retrieve topology data.</div>';
            }
        };
    }

    if (ui.closeTopologyBtn) {
        ui.closeTopologyBtn.onclick = () => {
            ui.topologySheet.classList.remove('open');
            ui.overlay.classList.remove('show');
            if (networkInstance) {
                networkInstance.destroy();
                networkInstance = null;
            }
        };
    }

    function renderTopology(graphData) {
        const visNodes = new vis.DataSet(graphData.nodes.map(node => {
            let color = '#3b82f6';
            let shape = 'dot';
            let displayLabel = node.id.split(':').pop();

            switch(node.type) {
                case 'Host': color = '#10b981'; shape = 'hexagon'; break;
                case 'Port': color = '#f59e0b'; shape = 'diamond'; break;
                case 'VulnerabilityType': color = '#ef4444'; shape = 'triangleDown'; displayLabel = node.name || node.title || displayLabel; break;
                case 'CodeFile': color = '#6366f1'; shape = 'box'; break;
                case 'ScanEvent': color = '#64748b'; shape = 'database'; break;
                case 'WebApplication': color = '#8b5cf6'; shape = 'box'; break;
                case 'Endpoint': color = '#0ea5e9'; break;
            }

            if (displayLabel.length > 20) displayLabel = displayLabel.substring(0, 17) + "...";

            return {
                id: node.id,
                label: `[${node.type}]\n${displayLabel}`,
                color: { background: color, border: '#1e1e24' },
                shape: shape,
                font: { color: '#f8fafc', face: 'monospace', size: 10 },
                borderWidth: 2,
                shadow: true
            };
        }));

        const visEdges = new vis.DataSet(graphData.links.map(link => {
            return {
                from: link.source,
                to: link.target,
                color: { color: '#475569', opacity: 0.6 },
                arrows: 'to',
                smooth: { type: 'continuous' }
            };
        }));

        const container = ui.topologyContainer;
        const data = { nodes: visNodes, edges: visEdges };
        const options = {
            nodes: { scaling: { min: 8, max: 20 } },
            physics: {
                forceAtlas2Based: { gravitationalConstant: -30, springLength: 60 },
                solver: 'forceAtlas2Based',
                stabilization: { iterations: 100 }
            },
            interaction: { zoomView: true, dragView: true }
        };

        ui.topologyContainer.innerHTML = '';
        networkInstance = new vis.Network(container, data, options);
    }

    const smartScroller = (ChatCore && typeof ChatCore.createSmartScroller === 'function')
        ? ChatCore.createSmartScroller({
            scrollEl: ui.chatArea,
            jumpBtnEl: document.getElementById('jump-to-latest-btn'),
            thresholdPx: 80
        })
        : null;

    function scrollToBottom(force = false) {
        if (smartScroller) {
            if (force) smartScroller.forceScrollToBottom();
            else smartScroller.scrollIfSticky();
            return;
        }
        requestAnimationFrame(() => {
            if (ui.chatArea) ui.chatArea.scrollTop = ui.chatArea.scrollHeight;
        });
    }

    function showTypingIndicator() {
        scrollToBottom(true);
    }

    function hideTypingIndicator() {
        // Inline pipeline pill handles status smoothly inside pending AI row
    }

    // --- Session History API ---
    async function loadSessionList() {
        try {
            // [PERF] Use server-injected sessions if available (same fast-path as desktop)
            if (window.PRELOADED_SESSIONS) {
                allSessions = window.PRELOADED_SESSIONS;
                renderSessionList(allSessions);
                window.PRELOADED_SESSIONS = null;
                return;
            }
            const resp = await fetchWithAuth('/chatbot/get_sessions');
            const data = await resp.json();
            allSessions = data.sessions || [];
            renderSessionList(allSessions);
        } catch (e) {
            console.error("Error loading sessions", e);
        }
    }

    async function switchSession(sid, force = false) {
        if (sid === currentSessionId || isSwitching) return;
        isSwitching = true;
        
        // Prepare UI
        ui.chatHistory.innerHTML = '';
        ui.welcomeState.style.display = 'none';
        showTypingIndicator();
        closePanels();
        
        try {
            currentSessionId = sid;

            // [PERF] Fire cookie update + history fetch simultaneously.
            // get_history accepts ?session_id= directly so it doesn't need the cookie first.
            const [, histResp] = await Promise.all([
                fetchWithAuth('/chatbot/switch_session', {
                    method: 'POST',
                    body: JSON.stringify({ session_id: sid })
                }),
                fetchWithAuth(`/chatbot/get_history?session_id=${sid}`)
            ]);

            const data = await histResp.json();
            
            if (data.chat_history) {
                if (data.chat_history.length > 0) {
                    renderHistory(data.chat_history);
                    fetchActiveScans();
                } else {
                    ui.welcomeState.style.display = 'block';
                }
            } else {
                ui.welcomeState.style.display = 'block';
            }
            // [PERF] Update active class locally — no extra network call
            document.querySelectorAll('.session-item').forEach(el => {
                el.classList.toggle('active', el.dataset.id === sid);
            });
        } catch(e) { 
            console.error("Failed to switch session:", e);
            addMessage('ai', 'Error switching simulation context.');
        } finally {
            hideTypingIndicator();
            isSwitching = false;
        }
    }

    async function fetchActiveScans() {
        try {
            const resp = await fetchWithAuth('/chatbot/get_active_scans');
            const data = await resp.json();
            const activeScans = data.active_scans || {};
            
            Object.keys(activeScans).forEach(toolKey => {
                const info = activeScans[toolKey];
                if (info.status === 'running' && info.stream_url) {
                    // Find THE LATEST action bubble for this tool and re-attach
                    const cards = document.querySelectorAll(`.msg-row.system-action[data-tool="${toolKey}"]`);
                    if (cards.length > 0) {
                        const lastCard = cards[cards.length - 1];
                        // If it's not already in sync/running state (not spinning)
                        const icon = lastCard.querySelector('.action-header .material-symbols-outlined');
                        if (icon && !icon.classList.contains('spin')) {
                            const headerText = lastCard.querySelector('.header-text');
                            const displayTool = toolKey.split('_').map(word => word.charAt(0).toUpperCase() + word.slice(1)).join(' ');
                            headerText.textContent = `[ACTIVE]: Synchronizing ${displayTool} Telemetry...`;
                            icon.textContent = 'sync';
                            icon.classList.add('spin');
                            setupStreaming(info.stream_url, lastCard, displayTool, toolKey);
                        }
                    }
                }
            });
        } catch(e) { console.error("Async scan check failed:", e); }
    }


    function renderHistory(history) {
        lastUserMsgId = null;
        lastUserRow = null;
        if (lazyHistoryHandle && typeof lazyHistoryHandle.destroy === 'function') {
            lazyHistoryHandle.destroy();
            lazyHistoryHandle = null;
        }
        ui.chatHistory.innerHTML = '';

        const renderItem = (msg, idx, isLastMessage) => {
            const role = msg.role === 'assistant' ? 'ai' : msg.role;
            let attachments = [];
            if (msg.attachments && typeof msg.attachments === 'string' && msg.attachments.trim() !== "" && msg.attachments !== "null") {
                try {
                    attachments = JSON.parse(msg.attachments);
                } catch(e) { console.error("History attachment parse error:", e); }
            } else if (Array.isArray(msg.attachments)) {
                attachments = msg.attachments;
            }
            addMessage(role, msg.content || "", false, attachments, msg.parts || null, isLastMessage, msg);
            return ui.chatHistory.lastElementChild;
        };

        if (ChatCore && typeof ChatCore.mountLazyHistory === 'function') {
            lazyHistoryHandle = ChatCore.mountLazyHistory({
                scrollEl: ui.chatArea,
                historyEl: ui.chatHistory,
                messages: history,
                initialWindow: 24,
                batchSize: 24,
                renderMessage: renderItem
            });
        } else {
            history.forEach((msg, idx) => renderItem(msg, idx, idx === history.length - 1));
        }
        scrollToBottom(true);
    }

    function groupSessions(sessions) {
        const groups = {
            'Today': [],
            'Yesterday': [],
            'Previous 7 Days': [],
            'Older': []
        };

        const now = new Date();
        sessions.forEach(sess => {
            const sessDate = new Date(sess.subtitle);
            if(isNaN(sessDate)) { groups['Older'].push(sess); return; }
            const diffDays = Math.floor((now - sessDate) / (1000 * 60 * 60 * 24));

            if (diffDays === 0) groups['Today'].push(sess);
            else if (diffDays === 1) groups['Yesterday'].push(sess);
            else if (diffDays < 8) groups['Previous 7 Days'].push(sess);
            else groups['Older'].push(sess);
        });

        return groups;
    }

    function renderSessionList(sessions) {
        ui.sessionList.innerHTML = '';
        if(sessions.length === 0) {
           ui.sessionList.innerHTML = '<div class="empty-sessions-hint">No recent contexts found.</div>';
           return;
        }

        const groups = groupSessions(sessions);

        Object.keys(groups).forEach(groupName => {
            if (groups[groupName].length === 0) return;

            const groupEl = document.createElement('div');
            groupEl.className = 'session-group';
            groupEl.innerHTML = `<div class="group-label">${groupName}</div>`;
            ui.sessionList.appendChild(groupEl);

            groups[groupName].forEach(sess => {
                const el = document.createElement('div');
                el.className = `session-item ${sess.session_id === currentSessionId ? 'active' : ''} ${sess.is_pinned ? 'pinned' : ''}`;
                el.innerHTML = `
                    <div class="session-info">
                       <div class="session-title">${sess.title}</div>
                       <div class="session-date">${sess.subtitle}</div>
                    </div>
                    <button class="session-menu-btn" data-id="${sess.session_id}"><span class="material-symbols-outlined">more_vert</span></button>
                    <div class="context-menu" id="menu-${sess.session_id}">
                        <div class="menu-item action-pin">
                            <span class="material-symbols-outlined" style="font-size:14px">${sess.is_pinned ? 'do_not_disturb_on' : 'push_pin'}</span>
                            ${sess.is_pinned ? 'Unpin' : 'Pin'}
                        </div>
                        <div class="menu-item action-rename">
                            <span class="material-symbols-outlined" style="font-size:14px">edit</span> Rename
                        </div>
                        <div class="menu-item action-delete delete">
                            <span class="material-symbols-outlined" style="font-size:14px">delete</span> Delete
                        </div>
                    </div>
                `;
                
                // click to load
                el.addEventListener('click', (e) => {
                    if(!e.target.closest('.session-menu-btn') && !e.target.closest('.context-menu')) {
                        switchSession(sess.session_id);
                    }
                });

                // Context menu logic
                const menuBtn = el.querySelector('.session-menu-btn');
                const menu = el.querySelector('.context-menu');
                
                menuBtn.addEventListener('click', (e) => {
                    e.stopPropagation();
                    const alreadyOpen = menu.classList.contains('show');
                    // Close all others
                    document.querySelectorAll('.context-menu').forEach(m => m.classList.remove('show'));
                    if (!alreadyOpen) {
                        menu.classList.add('show');
                    }
                });

                menu.addEventListener('click', (e) => e.stopPropagation());

                el.querySelector('.action-pin').addEventListener('click', async (e) => {
                    e.stopPropagation();
                    menu.classList.remove('show');
                    try {
                        await fetchWithAuth('/chatbot/toggle_pin', {
                            method: 'POST',
                            body: JSON.stringify({
                                session_id: sess.session_id,
                                is_pinned: !sess.is_pinned
                            })
                        });
                        loadSessionList();
                    } catch(e) { console.error("Pin error:", e); }
                });
                
                el.querySelector('.action-rename').addEventListener('click', (e) => {
                    e.stopPropagation();
                    menu.classList.remove('show');
                    const newName = prompt("Enter new title:", sess.title);
                    if (newName && newName.trim()) {
                        fetchWithAuth('/chatbot/rename_session', {
                            method: 'POST', 
                            body: JSON.stringify({
                                session_id: sess.session_id,
                                new_title: newName.trim()
                            })
                        }).then(()=> { loadSessionList(); })
                          .catch(e => console.error("Rename error:", e));
                    }
                });
                
                el.querySelector('.action-delete').addEventListener('click', async (e) => {
                    e.stopPropagation();
                    menu.classList.remove('show');
                    if (confirm("Delete this session forever?")) {
                        try {
                            await fetchWithAuth('/chatbot/delete_session', {
                                method: 'POST',
                                body: JSON.stringify({ session_id: sess.session_id })
                            });
                            if (currentSessionId === sess.session_id) {
                                ui.chatHistory.innerHTML = ''; 
                                currentSessionId = null; 
                                ui.welcomeState.style.display = 'block';
                            }
                            loadSessionList();
                        } catch(e) { console.error("Delete error:", e); }
                    }
                });

                ui.sessionList.appendChild(el);
            });
        });
    }

    // Phase 3.2 & 3.3: Quick-Launch Mobile Bottom Sheet + authorization audit
    const quickLaunchController = (ChatCore && typeof ChatCore.createQuickLaunchController === 'function')
        ? ChatCore.createQuickLaunchController({
            containerEl: document.getElementById('quick-launch-slot'),
            isSheet: true,
            onClose: () => {
                if (typeof closeAllSheets === 'function') closeAllSheets();
            },
            onLaunch: (promptText) => {
                if (!ui.userInput || isProcessing) return;
                ui.userInput.value = promptText;
                ui.userInput.style.height = 'auto';
                ui.userInput.style.height = (ui.userInput.scrollHeight) + 'px';
                sendMessage();
            },
            onAuthorizeLog: async (payload) => {
                await fetchWithAuth('/chatbot/log_scan_authorization', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
            }
        })
        : null;

    // Interactive Bento Scanner Cards & Scheduling Presets (Mobile)
    document.addEventListener('click', (e) => {
        document.querySelectorAll('.context-menu').forEach(m => m.classList.remove('show'));

        const tile = e.target.closest('.freq-option');
        if (!tile) return;

        const labelEl = tile.querySelector('.freq-label');
        const label = labelEl ? labelEl.innerText.trim() : '';
        const toolId = tile.getAttribute('data-tool-id') || (ChatCore ? ChatCore.detectToolId(label) : null);

        if (toolId && quickLaunchController && ui.quickLaunchSheet) {
            openSheet(ui.quickLaunchSheet);
            quickLaunchController.open(toolId);
            return;
        }

        if (!ui.userInput) return;
        const l = label.toLowerCase();
        let template = "";
        if (l.includes('one-shot') || l.includes('once')) {
            template = "Schedule a one-shot scan for nmap on target ";
        } else if (l.includes('daily')) {
            template = "Schedule a daily recurring scan for nmap on target ";
        } else if (l.includes('weekly')) {
            template = "Schedule a weekly security audit for nmap on target ";
        } else if (l.includes('monthly')) {
            template = "Schedule a monthly periodic scan for nmap on target ";
        } else if (l.includes('periodic') || l.includes('recurring')) {
            template = "Configure a periodic scan mission on target ";
        }

        if (template) {
            ui.userInput.value = template;
            ui.userInput.focus();
            ui.userInput.style.height = 'auto';
            ui.userInput.style.height = (ui.userInput.scrollHeight) + 'px';
        }
    });

    // Bind delegated copy, line-wrap toggle, and >25-line collapse/expand handlers
    if (ChatCore && typeof ChatCore.bindCodeBlockControls === 'function') {
        ChatCore.bindCodeBlockControls();
    }

    // (loadSessionList defined above with PRELOADED_SESSIONS fast-path)

    ui.newChatBtn.onclick = () => {
        currentSessionId = null;
        ui.chatHistory.innerHTML = '';
        ui.welcomeState.style.display = 'flex';
        renderSuggestions();
        renderSessionList(allSessions);
        closePanels();
    };


    // --- Command Center Actions ---
    ui.btnClearContext.onclick = async () => {
        if(confirm("Clear current context?")) {
            try {
                await fetchWithAuth('/chatbot/clear_history', { method: 'POST' });
                ui.chatHistory.innerHTML = '';
                ui.welcomeState.style.display = 'flex';
                closePanels();
            } catch(e) { console.error(e); }
        }
    };

    ui.btnDeleteSession.onclick = async () => {
        if(currentSessionId && confirm("Delete Active Session?")) {
            try {
                await fetchWithAuth('/chatbot/delete_session', {
                    method: 'POST',
                    body: JSON.stringify({ session_id: currentSessionId })
                });
                ui.chatHistory.innerHTML = '';
                ui.welcomeState.style.display = 'flex';
                currentSessionId = null;
                closePanels();
                loadSessionList();
            } catch(e) { console.error("Delete active error:", e); }
        }
    };

    ui.btnDownloadTranscript.onclick = () => {
        const text = Array.from(ui.chatHistory.querySelectorAll('.msg-row')).map(row => {
            const label = row.querySelector('.msg-bubble')?.getAttribute('data-label') || 'System';
            const content = row.querySelector('.markdown-content')?.textContent || '';
            return `[${label}]: ${content}\n`;
        }).join('\n');
        
        const blob = new Blob([text], {type: 'text/plain'});
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `transcript-${currentSessionId || 'new'}.txt`;
        a.click();
    };

    ui.btnWipeAll.onclick = async () => {
        if(confirm("DANGER: This will delete ALL chat history permanently. Continue?")) {
            try {
                await fetchWithAuth('/chatbot/delete_all_sessions', { method: 'POST' });
                location.reload();
            } catch(e) { console.error(e); }
        }
    };

    const suggestionPool = [
        { title: "Vulnerability Analysis", desc: "Analyze the severity and impact of a Time-Based Blind SQL Injection." },
        { title: "Remediation", desc: "Provide a secure coding strategy to patch DOM-based XSS vulnerabilities." },
        { title: "Network Audit", desc: "What are the security implications of exposing RDP (Port 3389) to the public internet?" },
        { title: "Compliance", desc: "Map our current password hashing strategy (bcrypt) against NIST 800-63B guidelines." },
        { title: "Incident Response", desc: "Draft an initial response playbook for a suspected ransomware outbreak." },
        { title: "Architecture Review", desc: "Evaluate the security trade-offs between JWT and stateful session cookies." },
        { title: "Threat Hunting", desc: "Write a Splunk query to detect lateral movement using Pass-the-Hash." },
        { title: "Cloud Security", desc: "Identify common misconfigurations in AWS S3 bucket policies." },
        { title: "Malware Analysis", desc: "Explain the purpose of process hollowing in evasive malware." },
        { title: "Cryptography", desc: "Why is AES-GCM preferred over AES-CBC for securing web traffic?" },
        { title: "Web Application", desc: "Explain how Server-Side Request Forgery (SSRF) can be used to pivot into an internal network." },
        { title: "API Security", desc: "How do I implement rate limiting and thwart BOLA (Broken Object Level Authorization) attacks?" },
        { title: "Zero Trust", desc: "What are the core principles of a Zero Trust Architecture?" },
        { title: "DevSecOps", desc: "How can I integrate Semgrep smoothly into a GitHub Actions CI/CD pipeline?" },
        { title: "Active Directory", desc: "Describe the mechanics of a Kerberoasting attack and how to mitigate it." }
    ];

    function _paintStarterCards(starters) {
        const grid = document.getElementById('suggestion-grid');
        if (!grid) return;
        grid.innerHTML = '';

        starters.forEach(s => {
            const card = document.createElement('button');
            card.type = 'button';
            card.className = 'suggestion-card';
            card.style.textAlign = 'left';

            const hdr = document.createElement('div');
            hdr.className = 'suggestion-header-row';
            const ico = document.createElement('span');
            ico.className = 'material-symbols-outlined suggestion-icon';
            ico.setAttribute('aria-hidden', 'true');
            ico.textContent = s.icon || 'security';
            const h5 = document.createElement('h5');
            h5.textContent = s.title;
            hdr.appendChild(ico);
            hdr.appendChild(h5);

            if (s.badge) {
                const liveBadge = document.createElement('span');
                liveBadge.className = 'suggestion-live-badge';
                liveBadge.textContent = s.badge;
                hdr.appendChild(liveBadge);
            }

            const p = document.createElement('p');
            p.textContent = s.desc;

            card.appendChild(hdr);
            card.appendChild(p);
            card.onclick = () => {
                if (s.action === 'quicklaunch' && s.toolId && typeof quickLaunchController !== 'undefined' && quickLaunchController && ui.quickLaunchSheet) {
                    openSheet(ui.quickLaunchSheet);
                    quickLaunchController.open(s.toolId);
                } else {
                    setInput(s.prompt || s.desc);
                    if (s.prompt) sendMessage();
                }
            };
            grid.appendChild(card);
        });
    }

    async function renderSuggestions() {
        const grid = document.getElementById('suggestion-grid');
        if (!grid) return;

        const fallback = (ChatCore && Array.isArray(ChatCore.FALLBACK_STARTERS))
            ? ChatCore.FALLBACK_STARTERS
            : [
                { title: 'Scan a target', desc: 'Run an Nmap discovery or ZAP audit on an IP, domain, or URL.', icon: 'radar', action: 'quicklaunch', toolId: 'nmap' },
                { title: 'Analyze latest report', desc: 'Summarize my latest vulnerability report and prioritize critical fixes.', icon: 'troubleshoot', action: 'prefill' },
                { title: 'Check CVE / CWE', desc: 'Explain CVE-2024-3094 impact, affected versions, and remediation steps.', icon: 'shield', action: 'prefill' },
                { title: 'Schedule recurring audit', desc: 'Schedule a weekly automated vulnerability scan on a target.', icon: 'schedule', action: 'prefill' }
            ];

        _paintStarterCards(fallback);
        try {
            const resp = await fetchWithAuth('/chatbot/get_welcome_context');
            if (resp && resp.ok) {
                const data = await resp.json();
                if (Array.isArray(data.starters) && data.starters.length > 0) {
                    const combined = data.starters.slice(0, 4);
                    for (let i = 0; combined.length < 4 && i < fallback.length; i++) {
                        combined.push(fallback[i]);
                    }
                    _paintStarterCards(combined);
                }
            }
        } catch (e) {}
    }

    window.setInput = (text) => {
        ui.userInput.value = text;
        ui.userInput.focus();
        // Adjust height for mobile textarea
        ui.userInput.style.height = 'auto';
        ui.userInput.style.height = (ui.userInput.scrollHeight) + 'px';
    };

    // --- Initial setup ---
    const urlParams = new URLSearchParams(window.location.search);
    const urlSummary = urlParams.get('summary');
    const urlMode = urlParams.get('mode');
    const urlSessionId = urlParams.get('session_id');

    if(allSessions.length > 0) {
        renderSessionList(allSessions);
    }
    
    // [MODIFIED] Handle redirection from scanners
    if (urlSessionId) {
        switchSession(urlSessionId).then(() => {
            if (urlSummary) {
                addMessage('system', "SYSTEM_NOTIFICATION: Scan Analysis Synchronized. Summary: " + urlSummary, false);
            }
        });
    } else if (urlSummary) {
        // Just summary (maybe new session created on backend but not yet switched)
        ui.welcomeState.style.display = 'none';
        addMessage('system', "SYSTEM_NOTIFICATION: Scan Analysis Synchronized. Summary: " + urlSummary, false);
    } else {
        // Always start with a new chat on mobile as default fallback
        currentSessionId = null; 
        ui.chatHistory.innerHTML = '';
        ui.welcomeState.style.display = 'flex';
        renderSuggestions();
    }

    // This block is assumed to be part of an eventSource.onmessage handler
    // based on the provided Code Edit context.
    // The original document did not contain the full eventSource.onmessage block.
    // Assuming this block is inserted where it makes sense syntactically.
    // The instruction implies this is an existing event stream handler.
    // For the purpose of this edit, we'll place it after the initial setup.
    // If this is part of a larger function, it would need to be nested.
    // Given the instruction "Change triggerAutoAnalysis() to promptForAnalysis() in the event stream handler",
    // and the provided Code Edit, we're inserting the new logic.
    // The `else` block structure suggests it's part of a conditional chain.
    // We'll place it after the existing `else` block for `urlSummary`.
    // This assumes there's an `eventSource` variable defined elsewhere.
    // The instruction implies this is an existing event stream handler,
    // so we're adding the new conditional branch.
    // The `eventSource.onerror` closing tag suggests this is within a function scope.
    // We'll assume this is part of a function that sets up eventSource.
    // For now, we'll place it as a new top-level conditional.
    // This is a best-effort interpretation given the partial context.

    // Placeholder for where the eventSource.onmessage handler might be.
    // If this was part of an existing `eventSource.onmessage` function,
    // the `if (e.data.includes('SYSTEM_EVENT: READY_FOR_ANALYSIS'))`
    // would be inside that function.
    // Since the original document doesn't contain `eventSource.onmessage`,
    // we're inserting the new function and the call as instructed.

    // Assuming there's a function that sets up eventSource and its onmessage handler
    // For example:
    // function setupEventSource(toolName, icon, headerText, actionFooter) {
    //     const eventSource = new EventSource('/some/event/stream');
    //     eventSource.onmessage = (e) => {
    //         if (e.data.includes('SYSTEM_EVENT: READY_FOR_ANALYSIS')) {
    //             eventSource.close();
    //             if (icon) {
    //                 icon.textContent = 'check_circle';
    //                 icon.classList.remove('spin');
    //             }
    //             headerText.textContent = `[COMPLETE]: ${displayTool.toUpperCase()} DATA ACQUIRED.`;
    //             actionFooter.style.display = 'flex';
    //             promptForAnalysis(toolName);
    //         }
    //     };
    //     eventSource.onerror = () => eventSource.close();
    // }

    // Duplicate scrollToBottom removed (handled by smartScroller above)

    // --- Topology Graph Logic ---

    function promptForAnalysis(tool) {
        scrollToBottom();
        
        const row = document.createElement('div');
        row.className = 'msg-row system-action';
        row.innerHTML = `
            <div class="msg-bubble action-bubble scan-complete-card">
                <div class="action-header scan-complete-header">
                    <span class="material-symbols-outlined" style="font-size: 1.2rem;">help</span>
                    <span class="header-text">Scan Complete. Would you like the AI to analyze the PDF report?</span>
                </div>
                <div style="margin-top: 1.25rem; display: flex; gap: 0.75rem;" class="prompt-actions">
                    <button type="button" class="action-btn btn-yes scan-complete-btn-yes">YES, ANALYZE</button>
                    <button type="button" class="action-btn btn-no scan-complete-btn-no">NO, SKIP</button>
                </div>
            </div>
        `;
        
        ui.chatHistory.appendChild(row);
        scrollToBottom();

        const btnYes = row.querySelector('.btn-yes');
        const btnNo = row.querySelector('.btn-no');

        btnYes.onclick = () => {
            row.remove();
            addMessage('user', "Yes, please analyze the recent scan report.", true);
            triggerAutoAnalysis(tool);
        };

        btnNo.onclick = () => {
            row.remove();
            addMessage('system', "SYSTEM_NOTIFICATION: Scan Analysis Skipped. The report is saved and can be viewed or downloaded from the module page.", false);
        };
    }

    async function triggerAutoAnalysis(tool) {
        // Show typing indicator immediately to signal AI reasoning is starting
        showTypingIndicator();

        // Map AI tool names to scanner types for the analysis proxy
        const toolToScannerMap = {
            'nmap_scan': 'nmap',
            'zap_scan': 'zap',
            'ssl_scan': 'ssl',
            'sql_injection_scan': 'sql',
            'packet_sniffer': 'packet_sniffer',
            'api_security_scan': 'api',
            'killchain_audit': 'killchain',
            'semgrep_sast_scan': 'semgrep'
        };

        const scannerType = toolToScannerMap[tool];
        if (!scannerType) return;

        try {
            const response = await fetchWithAuth('/chatbot/scanner_analysis', {
                method: 'POST',
                body: JSON.stringify({ 
                    scanner_type: scannerType, 
                    llm_mode: ui.hiddenModelInput.value,
                    force_new_session: false // Stay in same chat if auto-triggered
                })
            });
            const result = await response.json();

            if (result.status === 'success') {
                // Sync session ID if returned
                if (result.session_id) currentSessionId = result.session_id;

                hideTypingIndicator();
                
                // Directly render the System Core's generated summary
                addMessage('system', "SYSTEM_NOTIFICATION: Scan Complete. Report successfully synchronized. Summary: " + result.summary, false);
            }
        } catch (e) {
            console.error("Auto-analysis failed:", e);
            hideTypingIndicator();
        }
    }
});
