document.addEventListener('DOMContentLoaded', () => {
    
    // --- 0. SECURITY & ALERTS ---
    const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content');
    const ChatCore = window.NetShieldChatCore;
    if (ChatCore && typeof ChatCore.getPreloadedState === 'function') {
        ChatCore.getPreloadedState();
    }

    window.neoAlert = function(msg, title = 'System Notification', icon = 'notification_important') {
        return new Promise(resolve => {
            const modal = document.getElementById('system-modal');
            if(!modal) { alert(msg); resolve(true); return; }
            document.getElementById('system-modal-msg').innerHTML = msg;
            document.getElementById('system-modal-title-text').innerText = title;
            document.getElementById('system-modal-icon').innerText = icon;
            const cancelBtn = document.getElementById('system-modal-cancel');
            const confirmBtn = document.getElementById('system-modal-confirm');
            cancelBtn.style.display = 'none';
            confirmBtn.innerText = 'OK';
            modal.classList.add('show');
            confirmBtn.onclick = () => { modal.classList.remove('show'); resolve(true); };
        });
    };

    window.neoConfirm = function(msg, title = 'Confirm Action', icon = 'warning') {
        return new Promise(resolve => {
            const modal = document.getElementById('system-modal');
            if(!modal) { resolve(confirm(msg)); return; }
            document.getElementById('system-modal-msg').innerHTML = msg;
            document.getElementById('system-modal-title-text').innerText = title;
            document.getElementById('system-modal-icon').innerText = icon;
            const cancelBtn = document.getElementById('system-modal-cancel');
            const confirmBtn = document.getElementById('system-modal-confirm');
            cancelBtn.style.display = 'block';
            confirmBtn.innerText = 'Confirm';
            modal.classList.add('show');
            confirmBtn.onclick = () => { modal.classList.remove('show'); resolve(true); };
            cancelBtn.onclick = () => { modal.classList.remove('show'); resolve(false); };
        });
    };

    const MAX_FILE_SIZE = 16 * 1024 * 1024; // 16MB

    // Helper for file size validation
    function validateFileSize(file) {
        if (file.size > MAX_FILE_SIZE) {
            neoAlert(`File "${file.name}" is too large (${(file.size / (1024 * 1024)).toFixed(2)}MB). Maximum allowed is 16MB.`, 'Upload Error', 'error');
            return false;
        }
        return true;
    }

    // Helper to send authorized requests
    async function fetchWithAuth(url, options = {}) {
        const headers = {
            'X-CSRFToken': csrfToken,
            ...options.headers
        };
        
        // Add session ID if present
        if (currentSessionId) {
            headers['X-Session-ID'] = currentSessionId;
        }
        
        if (options.body && !(options.body instanceof FormData)) {
            headers['Content-Type'] = 'application/json';
        }
        
        try {
            const response = await fetch(url, { ...options, headers });
            
            // Handle Auth Expiration (401 Unauthorized).
            // Never wipe the chat view on 404 — auxiliary routes (raw output, entity lookup,
            // topology graph, action status) legitimately return 404 for missing sub-resources.
            if (response.status === 401 && currentSessionId) {
                console.warn(`[!] Session auth expired (${response.status}). Resetting UI context.`);
                neoAlert("Your login session has expired. Please sign in again.", "Session Expired", "sync_problem");
                clearView();
                return response;
            }
            
            return response;
        } catch (err) {
            console.error("[FETCH_ERROR]", err);
            throw err;
        }
    }

    // Helper to get error message from RFC 7807 detail or generic error fields
    async function getErrorDetail(response) {
        try {
            const result = await response.json();
            return result.detail || result.error || result.message || `System Error (${response.status})`;
        } catch (e) {
            return `System Communication Error (${response.status})`;
        }
    }

    // --- 1. Initialize Markdown ---
    marked.setOptions({
        highlight: function(code, lang) {
            // [PERF] Skip syntax highlighting for large code blocks to prevent main-thread freeze
            if (code.length > 5000) return code;
            try {
                const language = hljs.getLanguage(lang) ? lang : 'plaintext';
                return hljs.highlight(code, { language }).value;
            } catch (err) {
                return code;
            }
        },
        langPrefix: 'hljs language-',
        breaks: true,
        gfm: true
    });

    // --- 2. UI Elements Map ---
    const ui = {
        // Layout
        layout: document.querySelector('.app-layout'),
        sidebarToggle: document.getElementById('sidebar-toggle'),
        commandCenter: document.getElementById('command-center'),
        ccToggle: document.getElementById('cc-toggle'),
        ccClose: document.getElementById('cc-close'),
        
        // Settings Inputs
        settingVerbosity: document.getElementById('setting-verbosity'),
        settingSpeed: document.getElementById('setting-speed'),
        settingIncognito: document.getElementById('setting-incognito'),
        settingRedaction: document.getElementById('setting-redaction'),
        
        // CC Actions
        btnClearContext: document.getElementById('cc-clear-context'),
        btnDeleteSession: document.getElementById('cc-delete-session'),
        btnWipeAll: document.getElementById('cc-wipe-all'),
        btnClearMemory: document.getElementById('cc-clear-memory'),
        btnDownloadTranscript: document.getElementById('cc-download-transcript'),
        btnExportPdf: document.getElementById('cc-export-pdf'),
        btnShareSession: document.getElementById('cc-share-session'),
        ticketModalRoot: document.getElementById('ticket-modal-root'),

        // Status & Workflow
        statusText: document.getElementById('status-text'),
        statusDot: document.getElementById('status-dot'),
        workflowPanel: document.getElementById('workflow-panel'),
        
        // Upload View
        fileInput: document.getElementById('file-upload-input'),
        uploadZone: document.getElementById('upload-zone'),
        
        // Config View
        selectedFilename: document.getElementById('selected-filename'),
        removeFileBtn: document.getElementById('remove-file-btn'),
        customSelect: document.querySelector('.custom-select'),
        customTrigger: document.getElementById('custom-trigger'),
        hiddenModelInput: document.getElementById('selected-model-value'),
        customOptions: document.querySelectorAll('.custom-option'),
        startBtn: document.getElementById('start-analysis-btn'),
        uploadStatus: document.getElementById('upload-status'),
        
        // Compact Model Select
        compactTrigger: document.getElementById('model-trigger-compact'),
        compactDropdown: document.getElementById('model-dropdown-compact'),
        compactOptions: document.querySelectorAll('.model-opt'),
        
        // Chat Interface
        chatHistory: document.getElementById('chat-history'),
        messagesContainer: document.getElementById('messages-container'),
        welcomeState: document.getElementById('welcome-state'),
        typingIndicator: document.getElementById('typing-indicator'),
        userInput: document.getElementById('user-input'),
        sendBtn: document.getElementById('send-btn'),
        inputWrapper: document.querySelector('.input-wrapper'),
        suggestionGrid: document.getElementById('suggestion-grid'),
        sessionList: document.getElementById('session-list'),
        sessionSearch: document.getElementById('session-search'),
        newChatBtn: document.getElementById('new-chat-btn'),

        // Modal Elements
        renameModal: document.getElementById('rename-modal'),
        renameInput: document.getElementById('rename-input'),
        cancelRenameBtn: document.getElementById('cancel-rename'),
        confirmRenameBtn: document.getElementById('confirm-rename'),

        // Topology Graph Elements
        btnViewTopology: document.getElementById('cc-view-topology'),
        topologyModal: document.getElementById('topology-modal'),
        btnCloseTopology: document.getElementById('close-topology-btn'),
        topologyContainer: document.getElementById('vis-network-container'),

        // Multimodal Elements
        attachmentPlusBtn: document.getElementById('attachment-plus-btn'),
        attachmentMenu: document.getElementById('attachment-menu'),
        attachmentPreview: document.getElementById('attachment-preview-area'),
        multimodalInput: document.getElementById('multimodal-file-input'),
        attachImage: document.getElementById('attach-image'),
        attachDoc: document.getElementById('attach-doc'),
        attachPcap: document.getElementById('attach-pcap')
    };

    // --- 3. State Variables ---
    let selectedFile = null;
    let isProcessing = false;
    let activeAbortController = null;
    let isStreamStoppedByUser = false;
    let mentionsCache = { targets: [], scans: [], reports: [] };
    let lazyHistoryHandle = null;
    let currentSessionId = null; 
    let attachedFiles = []; // Array of {file: File, id: string, type: 'image'|'doc'|'pcap', previewUrl: string}
    let sessionToRename = null;
    let isPinning = false;
    let allSessions = []; 
    let lastUserMessage = ""; 
    let lastUserMsgId = null;
    let lastUserRow = null;
    let inputHistory    = JSON.parse(sessionStorage.getItem('chatInputHistory') || '[]');
    let historyIndex    = -1;
    let tempDraft       = ""; 

    // --- 4. Command Center & Settings Logic ---

    ui.ccToggle.onclick = () => ui.commandCenter.classList.add('open');
    ui.ccClose.onclick = () => ui.commandCenter.classList.remove('open');

    // Clear Context (Keep session, wipe UI and backend history)
    ui.btnClearContext.onclick = async () => {
        if (await neoConfirm("Clear current analysis history? The AI context will be reset.", "Clear Context")) {
            try {
                await fetchWithAuth('/chatbot/clear_history', { method: 'POST' });
                ui.chatHistory.innerHTML = '';
                ui.welcomeState.style.display = 'block';
                ui.commandCenter.classList.remove('open');
            } catch (e) { console.error(e); }
        }
    };

    // Delete Active Session
    ui.btnDeleteSession.onclick = async () => {
        if (currentSessionId && await neoConfirm("Permanently delete this session?", "Delete Session", "delete_forever")) {
            await deleteSession(currentSessionId);
            ui.commandCenter.classList.remove('open');
        }
    };

    // Nuclear Wipe
    ui.btnWipeAll.onclick = async () => {
        if (await neoConfirm("DANGER: This will delete ALL past analysis sessions. This cannot be undone. Proceed?", "Wipe Database", "warning")) {
            try {
                await fetchWithAuth('/chatbot/delete_all_sessions', { method: 'POST' });
                clearView();
                loadSessionList();
                ui.commandCenter.classList.remove('open');
            } catch (e) { console.error(e); }
        }
    };

    // Clear AI Memory
    if (ui.btnClearMemory) {
        ui.btnClearMemory.onclick = async () => {
            if (await neoConfirm("Are you sure you want to wipe AI semantic memory? The Agent will forget your specific preferences and rules.", "Clear Memory", "memory")) {
                try {
                    const response = await fetchWithAuth('/chatbot/clear_memory', { method: 'POST' });
                    const res = await response.json();
                    if (res.success || res.status === 'success') {
                        addMessage('system', "SYSTEM_NOTIFICATION: Memory Banks Purged. All persistent rules and semantic facts have been wiped.", false);
                        ui.commandCenter.classList.remove('open');
                    } else {
                        throw new Error(res.error || res.message || "Memory wipe failed.");
                    }
                } catch (e) { 
                    console.error(e); 
                    neoAlert("Failed to clear memory: " + e.message, "Error", "error"); 
                }
            }
        };
    }

    // Export Transcript
    ui.btnDownloadTranscript.onclick = () => {
        const rows = document.querySelectorAll('.msg-row');
        let transcript = `NetShield AI Analysis Transcript\nDate: ${new Date().toLocaleString()}\n\n`;
        
        rows.forEach(row => {
            const role = row.classList.contains('user') ? 'HUMAN' : 'AI';
            if (row.classList.contains('system')) role = 'SYSTEM';
            if (row.classList.contains('system-action')) role = 'ACTION';
            
            const actionText = row.querySelector('.action-header')?.innerText || '';
            const bubble = row.querySelector('.msg-bubble');
            let text = bubble ? bubble.innerText.replace(/content_copyrefreshthumb_upthumb_down/g, '') : ''; 
            
            if (role === 'ACTION') text = `[Automated Task Triggered] ${actionText}`;
            if (text) transcript += `[${role}]: ${text}\n\n`;
        });

        const blob = new Blob([transcript], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `NetShield_Transcript_${new Date().getTime()}.txt`;
        a.click();
        URL.revokeObjectURL(url);
    };

    // Phase 8.1: Sentence-buffered polite live region for streaming responses
    const srAnnouncer = (ChatCore && typeof ChatCore.createSentenceLiveAnnouncer === 'function')
        ? ChatCore.createSentenceLiveAnnouncer(document.getElementById('chat-sr-announcer'))
        : null;

    // Phase 7.2: Redaction / Demo Mode state + sync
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
        ui.settingRedaction.addEventListener('change', () => {
            applyRedactionToggle(ui.settingRedaction.checked);
        });
    }

    // Phase 7.3: Ticket Creation Modal (GitHub / Jira)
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

    // Phase 7.3: Export PDF / Printable Report
    async function exportSessionPdf() {
        try {
            const redactExport = !!(ChatCore && ChatCore.isRedactionEnabled && ChatCore.isRedactionEnabled()
                && await neoConfirm('Redaction / Demo mode is active. Redact sensitive IPs, emails, and tokens inside this exported report?', 'Redact Export', 'blur_on'));
            const rows = document.querySelectorAll('#chat-history .msg-row');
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
            const title = (ui.selectedFilename && ui.selectedFilename.textContent && ui.selectedFilename.textContent !== 'No file selected')
                ? ui.selectedFilename.textContent
                : 'NetShield AI Security Session';

            const resp = await fetchWithAuth('/chatbot/export_pdf', {
                method: 'POST',
                body: JSON.stringify({ session_id: currentSessionId, title, messages })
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
            console.error('[Export PDF Error]', err);
            neoAlert('Failed to generate report: ' + err.message, 'Export Error', 'error');
        }
    }

    // Phase 7.3: Read-only expiring Share Link
    async function shareCurrentSession() {
        if (!currentSessionId) {
            neoAlert('Start or select a saved chat session before creating a share link.', 'Share Unavailable', 'info');
            return;
        }
        try {
            const resp = await fetchWithAuth('/chatbot/create_share_link', {
                method: 'POST',
                body: JSON.stringify({ session_id: currentSessionId, ttl_hours: 24 })
            });
            const data = await resp.json();
            if (!resp.ok || !data.share_url) {
                throw new Error(data.error || 'Could not create share link.');
            }
            const fullUrl = window.location.origin + data.share_url;
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(fullUrl).catch(() => {});
            }
            neoAlert(`Read-only expiring link (24h) copied to clipboard:\n\n${fullUrl}`, 'Session Share Link Ready', 'share');
        } catch (err) {
            console.error('[Share Error]', err);
            neoAlert('Share link creation failed: ' + err.message, 'Share Error', 'error');
        }
    }

    if (ui.btnExportPdf) ui.btnExportPdf.onclick = exportSessionPdf;
    if (ui.btnShareSession) ui.btnShareSession.onclick = shareCurrentSession;

    // Phase 7.1: Switch conversation branch
    async function switchConversationBranch(targetMessageId) {
        if (!targetMessageId || isProcessing) return;
        try {
            const resp = await fetchWithAuth('/chatbot/switch_branch', {
                method: 'POST',
                body: JSON.stringify({ session_id: currentSessionId, message_id: targetMessageId })
            });
            if (!resp.ok) throw new Error('Failed to switch branch');
            await restoreSession();
        } catch (err) {
            console.error('[Branch Switch Error]', err);
        }
    }

    function wireAiActions(actionsEl, { getMarkdown, getPromptText, getParentMessageId, branchMeta }) {
        actionsEl.innerHTML = `
            <button class="action-btn copy-btn" title="Copy response" aria-label="Copy response"><span class="material-symbols-outlined" style="font-size:14px">content_copy</span></button>
            <button class="action-btn copy-md-btn" title="Copy as Markdown" aria-label="Copy as Markdown"><span class="material-symbols-outlined" style="font-size:14px">markdown</span></button>
            <button class="action-btn pdf-btn" title="Export PDF report" aria-label="Export PDF report"><span class="material-symbols-outlined" style="font-size:14px">picture_as_pdf</span></button>
            <button class="action-btn regen-btn" title="Regenerate branch" aria-label="Regenerate response"><span class="material-symbols-outlined" style="font-size:14px">refresh</span></button>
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
        actionsEl.querySelectorAll('.feedback-btn').forEach(btn => {
            btn.onclick = () => {
                const isUp = btn.classList.contains('up');
                btn.classList.toggle('is-up', isUp);
                btn.classList.toggle('is-down', !isUp);
                btn.parentElement.classList.add('is-rated');
                submitFeedback(currentSessionId, isUp);
            };
        });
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

    // --- Topology Graph Logic ---
    let networkInstance = null;

    if (ui.btnViewTopology) {
        ui.btnViewTopology.onclick = async () => {
            if (!currentSessionId) {
                alert("Please start an analysis session first.");
                return;
            }

            ui.commandCenter.classList.remove('open');
            ui.topologyModal.classList.add('show');
            
            ui.topologyContainer.innerHTML = '<div class="topology-status-msg">Fetching topology data...</div>';

            try {
                const response = await fetchWithAuth(`/chatbot/session/${currentSessionId}/graph`);
                
                if (!response.ok) {
                    const detail = await getErrorDetail(response);
                    throw new Error(detail);
                }

                const data = await response.json();

                if (data.success && data.graph_data && data.graph_data.nodes && data.graph_data.nodes.length > 0) {
                    renderTopology(data.graph_data);
                } else {
                    ui.topologyContainer.innerHTML = '<div class="topology-status-error">No physical or logical topology data available for this session yet.</div>';
                }
            } catch (error) {
                console.error("Graph Fetch Error:", error);
                ui.topologyContainer.innerHTML = '';
                const errWrap = document.createElement('div');
                errWrap.className = 'topology-status-error';
                errWrap.textContent = 'Failed to retrieve topology data.';
                const det = document.createElement('span');
                det.className = 'topology-status-detail';
                det.textContent = error && error.message ? error.message : '';
                errWrap.appendChild(det);
                ui.topologyContainer.appendChild(errWrap);
            }
        };
    }

    if (ui.btnCloseTopology) {
        ui.btnCloseTopology.onclick = () => {
            ui.topologyModal.classList.remove('show');
            // Clean up old instance to prevent memory leaks
            if (networkInstance) {
                networkInstance.destroy();
                networkInstance = null;
            }
        };
    }

    function renderTopology(graphData) {
        // Map NetworkX data to Vis.js format
        const visNodes = new vis.DataSet(graphData.nodes.map(node => {
            // Determine styling based on node type
            let color = '#3b82f6'; // Default blue
            let shape = 'dot';
            let icon = '';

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

            // Truncate long labels
            if (displayLabel.length > 25) displayLabel = displayLabel.substring(0, 22) + "...";

            // Build tooltip text (title) from arbitrary properties
            let propsHtml = '';
            for (const [key, value] of Object.entries(node)) {
                if (key !== 'id' && key !== 'type' && value) {
                   propsHtml += `<b>${key}:</b> ${value}<br>`;
                }
            }

            return {
                id: node.id,
                label: `[${node.type}]\n${displayLabel}`,
                title: `<div style="padding:5px; font-size:12px;"><b>ID:</b> ${node.id}<br>${propsHtml}</div>`,
                color: { background: color, border: '#1e1e24' },
                shape: shape,
                font: { color: '#f8fafc', face: 'monospace', size: 12 },
                borderWidth: 2,
                shadow: true
            };
        }));

        const visEdges = new vis.DataSet(graphData.links.map(link => {
            return {
                from: link.source,
                to: link.target,
                label: link.label || '',
                font: { color: '#94a3b8', size: 10, align: 'horizontal' },
                color: { color: '#475569', opacity: 0.8 },
                arrows: 'to',
                smooth: { type: 'continuous' }
            };
        }));

        const container = ui.topologyContainer;
        const data = { nodes: visNodes, edges: visEdges };
        
        const options = {
            nodes: {
                scaling: { min: 10, max: 30 }
            },
            interaction: {
                hover: true,
                tooltipDelay: 200,
                navigationButtons: true,
                keyboard: true
            },
            physics: {
                forceAtlas2Based: {
                    gravitationalConstant: -50,
                    centralGravity: 0.01,
                    springLength: 100,
                    springConstant: 0.08
                },
                maxVelocity: 50,
                solver: 'forceAtlas2Based',
                timestep: 0.35,
                stabilization: { iterations: 150 }
            }
        };

        // Initialize Network
        ui.topologyContainer.innerHTML = ''; // clear loading text
        networkInstance = new vis.Network(container, data, options);
    }

    // Helper Functions ... (keep existing)

    // Collapsible Section Logic
    const ingestionHeader = document.getElementById('data-ingestion-header');
    const ingestionSection = document.getElementById('sidebar-main-content');
    if (ingestionHeader && ingestionSection) {
        ingestionHeader.addEventListener('click', () => {
            ingestionSection.classList.toggle('collapsed');
        });
    }

    // Toggle Sidebar
    ui.sidebarToggle.addEventListener('click', () => {
        ui.layout.classList.toggle('sidebar-collapsed');
        ui.sidebarToggle.querySelector('span').textContent = 
            ui.layout.classList.contains('sidebar-collapsed') ? 'chevron_right' : 'chevron_left';
    });

    // File Upload Functionality
    if (ui.uploadZone && ui.fileInput) {
        ui.uploadZone.addEventListener('click', () => ui.fileInput.click());
        
        ui.uploadZone.addEventListener('dragover', (e) => {
            e.preventDefault();
            ui.uploadZone.classList.add('is-drag-over');
        });

        ui.uploadZone.addEventListener('dragleave', () => {
            ui.uploadZone.classList.remove('is-drag-over');
        });

        ui.uploadZone.addEventListener('drop', (e) => {
            e.preventDefault();
            ui.uploadZone.classList.remove('is-drag-over');
            if (e.dataTransfer.files.length > 0) {
                ui.fileInput.files = e.dataTransfer.files;
                handleFileSelect(e.dataTransfer.files[0]);
            }
        });

        ui.fileInput.addEventListener('change', (e) => {
            if (e.target.files.length > 0) {
                handleFileSelect(e.target.files[0]);
            }
        });
    }

    function handleFileSelect(file) {
        if (!validateFileSize(file)) {
            if (ui.fileInput) ui.fileInput.value = '';
            return;
        }
        selectedFile = file;
        ui.selectedFilename.textContent = file.name;
        switchView('config');
        ui.removeFileBtn.style.display = 'flex'; 
        if (ui.hiddenModelInput.value) {
            ui.startBtn.disabled = false;
        }
    }

    if (ui.removeFileBtn) {
        ui.removeFileBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            selectedFile = null;
            if (ui.fileInput) ui.fileInput.value = '';
            switchView('upload');
            updateContextStatus(false);
        });
    }

    // [FIXED] Analysis Start Logic
    ui.startBtn.onclick = async () => {
        if (!selectedFile || isProcessing) return;

        const formData = new FormData();
        formData.append('file', selectedFile);
        formData.append('llm_mode', ui.hiddenModelInput.value);

        isProcessing = true;
        ui.startBtn.disabled = true;
        ui.startBtn.querySelector('.spinner').style.display = 'block';
        ui.startBtn.querySelector('.btn-text').textContent = "UPLOADING...";
        ui.uploadStatus.textContent = "Transmitting to Security Core...";

        try {
            const response = await fetch('/chatbot/upload_report', {
                method: 'POST',
                headers: { 'X-CSRFToken': csrfToken },
                body: formData
            });

            if (!response.ok) {
                const detail = await getErrorDetail(response);
                throw new Error(detail);
            }

            const result = await response.json();
            if (result.message || result.summary) {
                // Sync session ID if returned
                if (result.session_id) currentSessionId = result.session_id;

                ui.uploadStatus.textContent = "Success. Analysis loaded.";
                
                // Add AI summary message as a System component
                const summaryContent = result.summary || result.message;
                addMessage('system', `SYSTEM_NOTIFICATION: Upload Complete. Report successfully synchronized. Summary: ${summaryContent}`, false);
                
                // Reset view
                selectedFile = null;
                if (ui.fileInput) ui.fileInput.value = '';
                switchView('upload');
                updateContextStatus(true, "Report Loaded");
                loadSessionList();
            } else {
                throw new Error("Upload failed but no error message returned.");
            }
        } catch (e) {
            console.error(e);
            ui.uploadStatus.textContent = "Error: " + e.message;
            ui.uploadStatus.classList.add('upload-status-error');
        } finally {
            isProcessing = false;
            ui.startBtn.querySelector('.spinner').style.display = 'none';
            ui.startBtn.querySelector('.btn-text').textContent = "INITIALIZE SCAN";
            ui.startBtn.disabled = false;
        }
    };

    // Mini Rail Listeners
    document.getElementById('mini-new-chat').onclick = () => ui.newChatBtn.click();
    document.getElementById('mini-history').onclick = () => {
        ui.layout.classList.remove('sidebar-collapsed');
        ui.sidebarToggle.querySelector('span').textContent = 'chevron_left';
        setTimeout(() => ui.sessionList.scrollIntoView({ behavior: 'smooth' }), 400);
    };
    document.getElementById('mini-settings').onclick = () => {
        ui.layout.classList.remove('sidebar-collapsed');
        ui.sidebarToggle.querySelector('span').textContent = 'chevron_left';
    };

    /**
     * Triggers a file download without opening new tabs or causing page flashes.
     * Useful for PDF reports.
     */
    function triggerDownload(url) {
        if (!url) return;
        const link = document.createElement('a');
        link.href = url;
        // Don't set link.download here to let the server's Content-Disposition header decide the filename
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
    }

    // Phase 5.1 & 5.3: Smart sticky auto-scroller + Jump to latest button
    const smartScroller = (ChatCore && typeof ChatCore.createSmartScroller === 'function')
        ? ChatCore.createSmartScroller({
            scrollEl: ui.messagesContainer,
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
            if (ui.messagesContainer) ui.messagesContainer.scrollTop = ui.messagesContainer.scrollHeight;
        });
    }

    function showTypingIndicator() {
        scrollToBottom(true);
    }

    function hideTypingIndicator() {
        // Legacy no-op: inline pipeline pill inside the pending AI row handles active progress
    }

    function highlightThreats(text) {
        // Split-regex approach: the alternation matches either an HTML tag (returned unchanged)
        // or a risk word in TEXT context (highlighted). This prevents corruption of CSS class names.
        return text.replace(/(<[^>]*>)|(\b(critical|high|medium|low|info)\b)/gi, (match, tag, word) => {
            if (tag) return tag; // HTML tag — return untouched
            const cls = `threat-${word.toLowerCase()}`;
            return `<span class="${cls}">${word}</span>`;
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
            // Runs BEFORE marked.parse(). Marked.js leaves block-level <div>
            // HTML untouched, so we inject card HTML here and it survives.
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
                    // Everything before the first PATH block (strip trailing ━ lines)
                    const before = processedText.substring(0, firstIdx).replace(/[━─]+[\s\n]*$/, '').trimEnd();
                    const pathsBlock = processedText.substring(firstIdx);

                    // Split into individual PATH sections on each PATH N header
                    const sections = pathsBlock.split(/(?=\bPATH\s*\d+\s*[—–\-])/m).filter(s => s.trim());
                    let hubHtml = '<div class="decision-grid">';

                    sections.forEach(section => {
                        const nlIdx = section.indexOf('\n');
                        if (nlIdx === -1) return;
                        // Strip stray ━ chars from header line
                        const headerLine = section.substring(0, nlIdx).replace(/[━─]/g, '').trim();
                        const bodyText   = section.substring(nlIdx + 1);

                        const hm = headerLine.match(/PATH\s*(\d+)\s*[—–\-]\s*(.+?)(?:\s*\[([^\]]*)\])?\s*$/i);
                        if (!hm) return;

                        const [, num, rawStatus, metadata] = hm;
                        const cleanStatus = rawStatus.trim();
                        const isActive    = (metadata || '').toUpperCase().includes('YOU ARE HERE');
                        const sevClass    = _pathSevClass(cleanStatus);

                        // Parse body lines into description / steps / timeline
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
            // IMMERSIVE REPORT RENDERER — 7 Sequential Enrichment Passes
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
            // Detects: "Finding #1 — CSP Header Not Set | MEDIUM" in any heading level
            // or as **strong** inside a paragraph. Wraps block into a severity-coloured card.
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

            // Heading-based findings (H3 / H4)
            tempDiv.querySelectorAll('h3, h4').forEach(hx => {
                const rawText = hx.innerText.trim();
                const m = rawText.match(/Finding\s+#?(\d+)\s*[\u2014\u2013-]\s*(.+?)\s*\|\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO)/i);
                if (!m) return;
                const card = _buildFindingCard(m[1], m[2], m[3], _collectSiblings(hx));
                hx.replaceWith(card);
            });

            // Bold-paragraph-based findings (rendered as **bold** in markdown)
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
                // Match "a. text", "b) text", or "**a.** text"
                if (/^[a-z][\.\)]\s+/i.test(text) || /^<strong>[a-z][\.\)]\s*<\/strong>/i.test(p.innerHTML)) {
                    p.classList.add('llm-context-item');
                }
            });

            // --- PASS 2.6: Remediation Action Cards (Issue, Action, Benefit, Owner) ---
            tempDiv.querySelectorAll('p').forEach(p => {
                const text = p.innerText.trim();
                // Start a card when "Issue:" is found at the beginning of a paragraph
                if (text.startsWith('Issue:')) {
                    const card = document.createElement('div');
                    card.className = 'llm-remediation-card';
                    
                    const siblings = [p];
                    let next = p.nextElementSibling;
                    const stopKeywords = ['Issue:', 'Finding #', '1. ', '2. '];
                    const fields = ['Action:', 'Benefit:', 'Owner:'];
                    
                    while (next && next.tagName === 'P') {
                        const nextText = next.innerText.trim();
                        // If it starts with one of our fields, collect it
                        if (fields.some(f => nextText.startsWith(f))) {
                            siblings.push(next);
                            next = next.nextElementSibling;
                        } else if (stopKeywords.some(k => nextText.startsWith(k))) {
                            // Don't include sibling if it's a new card or different section
                            break; 
                        } else {
                            // Only include if it's very short or looks like list content? 
                            // Strategy: strict collection of marked fields for card integrity.
                            break;
                        }
                    }
                    
                    // Only wrap if we found at least one related field (prevent false positives)
                    if (siblings.length > 1) {
                        p.parentNode.insertBefore(card, p);
                        siblings.forEach(s => {
                            // Transform "Label:" into a styled component
                            s.innerHTML = s.innerHTML.replace(/^(Issue|Action|Benefit|Owner):/i, '<span class="remediation-label">$1:</span>');
                            card.appendChild(s);
                        });
                    }
                }
            });

            // --- PASS 3: Table Panel Wrapping ---
            // Each table gets a glassmorphic container with a context label.
            // Variant classes cycle to ensure adjacent tables look different.
            const _panelVariants = ['variant-meta', 'variant-stat', 'variant-compare', 'variant-action'];
            let _tableIdx = 0;
            tempDiv.querySelectorAll('table').forEach(table => {
                if (table.closest('.llm-table-panel')) return; // Already wrapped
                const variant = _panelVariants[_tableIdx % _panelVariants.length];
                _tableIdx++;

                // Derive a label from the nearest preceding text element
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
            // Replaces plain text risk words in table cells with styled badge spans.
            const _riskClassMap = {
                'critical': 'critical', 'high': 'high', 'at risk': 'high',
                'moderate': 'moderate', 'medium': 'moderate',
                'low': 'low', 'safe': 'safe', 'info': 'safe'
            };
            tempDiv.querySelectorAll('td').forEach(td => {
                if (td.querySelector('.llm-risk-label')) return; // Already processed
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
            // Priority 1 → rose accent, 2 → stone, 3 → steel blue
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
            // Detects numeric 0-10 scores in table cells and adds an animated
            // colour-coded background fill bar.
            tempDiv.querySelectorAll('td').forEach(td => {
                if (td.querySelector('.llm-risk-label,.llm-score-bar')) return;
                const txt = td.innerText.trim();
                const score = parseFloat(txt);
                // Only match pure numeric values between 0–10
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
                // Animate on next frame to trigger CSS transition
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

            // --- PASS 9: Smart Suggestions ---
            tempDiv.querySelectorAll('p, div, blockquote').forEach(el => {
                let inner = el.innerHTML;
                if(/SUGGESTION/i.test(inner)) {
                    // Match SUGGESTION regardless of surrounding bold tags/HTML that marked might have added
                    const regex = /(?:<[^>]+>|__|\*\*)*SUGGESTION(?:<[^>]+>|__|\*\*)*:\s*(.*?)(?=<br>|<\/p>|<\/div>|$)/ig;
                    if (regex.test(inner)) {
             // Pass 9 handled by string pre-processor in parseContent start (Instant rendering)
                    }
                }
            });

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
                .replace(/\[SCAN_PRESETS\]/g, ''); // Ensure the marker is never visible

            // --- Cleanup: Remove empty paragraphs that cause ghost vertical spacing ---
            tempDiv.querySelectorAll('p').forEach(p => {
                if (!p.innerText.trim() && !p.querySelector('img, video, iframe, .ai-suggestion-chip, .memory-updated-chip')) {
                    p.remove();
                }
            });

            // --- Font Sanitization ---
            const FONT_UI   = "'Geist', sans-serif";
            const FONT_MONO = "'JetBrains Mono', monospace";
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
            if (typeof autoResizeInput === 'function') autoResizeInput();
            else ui.userInput.dispatchEvent(new Event('input', { bubbles: true }));
            sendMessage();
        }, { historyRoot: ui.chatHistory, isLatest });

        if (pillsEl) {
            bubble.appendChild(pillsEl);
        }
    }

    // Phase 6.2 & 6.3: Inspector Panel + Auto-Linked Entity Popover
    const inspectorPanel = (ChatCore && typeof ChatCore.createInspectorPanel === 'function')
        ? ChatCore.createInspectorPanel({
            panelEl: document.getElementById('inspector-panel'),
            isSheet: false,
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
                ui.userInput.value = `Provide concrete remediation steps and verification commands for "${finding.title}"${refId ? ' (' + refId + ')' : ''} on ${finding.asset || 'target'}.`;
                if (typeof autoResizeInput === 'function') autoResizeInput();
                sendMessage();
            }
        })
        : null;

    const entityPopover = (ChatCore && typeof ChatCore.createEntityPopoverController === 'function')
        ? ChatCore.createEntityPopoverController({
            popoverEl: document.getElementById('entity-popover'),
            onLookup: async (val, kind) => {
                const r = await fetchWithAuth('/chatbot/entity_lookup?entity=' + encodeURIComponent(val));
                if (r && r.ok) {
                    const d = await r.json();
                    return d.summary || '';
                }
                return '';
            },
            onScanEntity: (val) => {
                if (quickLaunchController) {
                    ChatCore.saveLastTarget('nmap', val);
                    quickLaunchController.open('nmap');
                }
            },
            onAskPrompt: (promptText) => {
                if (!ui.userInput || isProcessing) return;
                ui.userInput.value = promptText;
                if (typeof autoResizeInput === 'function') autoResizeInput();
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
                ui.userInput.value = `Provide concrete remediation steps and patch commands for "${finding.title}"${refId ? ' (' + refId + ')' : ''} on ${finding.asset || 'target'}.`;
                if (typeof autoResizeInput === 'function') autoResizeInput();
                sendMessage();
            },
            onRescan: (finding) => {
                const targetVal = (toolArgs && (toolArgs.target_ip || toolArgs.target_url || toolArgs.target))
                    || (finding.asset ? String(finding.asset).split(':')[0] : '');
                if (quickLaunchController) {
                    const guessedTool = String(finding.asset || '').startsWith('http') ? 'zap' : 'nmap';
                    if (targetVal) ChatCore.saveLastTarget(guessedTool, targetVal);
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
                if (inspectorPanel) {
                    inspectorPanel.open(finding, triggerBtn, allList, diffObj);
                }
            },
            onTicket: (finding) => {
                if (ticketModal) {
                    ticketModal.open(finding);
                }
            }
        });

        if (groupEl) {
            if (entityPopover) entityPopover.bindRoot(groupEl);
            if (beforeEl && beforeEl.parentNode === bubble) {
                bubble.insertBefore(groupEl, beforeEl);
            } else {
                bubble.appendChild(groupEl);
            }
        }

        // Phase 6.2: Deep-link restoration (#inspector=<finding_id>)
        if (inspectorPanel && !inspectorPanel.isOpen() && window.location.hash && window.location.hash.startsWith('#inspector=')) {
            const targetId = decodeURIComponent(window.location.hash.slice('#inspector='.length));
            const match = findings.find(f => f && f.id === targetId);
            if (match) {
                inspectorPanel.open(match, null, findings, scanDiff);
            }
        }
    }


    // Bind delegated copy, line-wrap toggle, and >25-line collapse/expand handlers
    if (ChatCore && typeof ChatCore.bindCodeBlockControls === 'function') {
        ChatCore.bindCodeBlockControls();
    }

    // Phase 3.2 & 3.3: Quick-Launch Bar anchored above composer + authorization audit
    const quickLaunchController = (ChatCore && typeof ChatCore.createQuickLaunchController === 'function')
        ? ChatCore.createQuickLaunchController({
            containerEl: document.getElementById('quick-launch-slot'),
            isSheet: false,
            onLaunch: (promptText) => {
                if (!ui.userInput || isProcessing) return;
                ui.userInput.value = promptText;
                if (typeof autoResizeInput === 'function') autoResizeInput();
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

    // Interactive Bento Scanner Cards & Scheduling Presets
    document.addEventListener('click', (e) => {
        const tile = e.target.closest('.freq-option');
        if (!tile) return;

        const labelEl = tile.querySelector('.freq-label');
        const label = labelEl ? labelEl.innerText.trim() : '';
        const toolId = tile.getAttribute('data-tool-id') || (ChatCore ? ChatCore.detectToolId(label) : null);

        if (toolId && quickLaunchController) {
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
            if (typeof autoResizeInput === 'function') autoResizeInput();
            else ui.userInput.dispatchEvent(new Event('input', { bubbles: true }));
        }
    });

    function addMessage(role, text, animate = true, attachments = [], structuredParts = null, isLatestMessage = true, msgMeta = null) {
        ui.welcomeState.style.display = 'none';

        // Suppress the raw [ANALYSIS_TRIGGER] from being RENDERED
        if (text === "[ANALYSIS_TRIGGER]") {
            return; 
        }
        
        // Suppress system_hidden messages (internal context only)
        if (role === 'system_hidden') {
            return;
        }

        // --- RESTORATION LOGIC: Check for Action Metadata & Structured Parts ---
        let cleanText = text || "";
        let metadataAction = null;
        if (cleanText.includes("__METADATA_ACTION__:")) {
            const parts = cleanText.split("__METADATA_ACTION__:");
            cleanText = parts[0].trim();
            try {
                metadataAction = JSON.parse(parts[1]);
            } catch(e) { console.error("Restore metadata parse error:", e); }
        }
        if (!metadataAction && structuredParts && Array.isArray(structuredParts.tool_calls) && structuredParts.tool_calls.length > 0) {
            metadataAction = structuredParts.tool_calls[0];
        }

        // If the AI message is empty and it's an action, skip empty bubble on restore
        if (cleanText === "" && metadataAction && !animate) {
             return metadataAction;
        }

        const row = document.createElement('div');
        row.className = `msg-row ${role}`;
        row.dataset.rawMarkdown = cleanText;
        if (msgMeta && msgMeta.id != null) {
            row.dataset.msgId = String(msgMeta.id);
        }
        if (msgMeta && msgMeta.parent_id !== undefined) {
            row.dataset.parentId = msgMeta.parent_id == null ? '' : String(msgMeta.parent_id);
        }
        
        const bubble = document.createElement('div');
        bubble.className = 'msg-bubble';
        if (isLatestMessage) {
            ui.chatHistory.querySelectorAll('.msg-row.is-latest').forEach(prev => prev.classList.remove('is-latest'));
            row.classList.add('is-latest');
        }
        
        if (role === 'system') {
            row.classList.add('unbounded');
        } else {
            if (role === 'ai' || role === 'assistant') row.classList.add('unbounded');

            if (role === 'ai' || role === 'assistant') {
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
            } else {
                const identity = document.createElement('div');
                identity.className = 'msg-identity';
                const icon = role === 'user' ? 'person' : 'terminal';
                const label = role === 'user' ? 'ANALYST' : 'SECURITY LOG';
                identity.innerHTML = `<span class="material-symbols-outlined">${icon}</span> ${label}`;
                bubble.appendChild(identity);
            }
        }
        
        // Create content container (typography driven by chat-tokens.css & chat-components.css)
        const contentDiv = document.createElement('div');
        contentDiv.className = 'markdown-content';

        let displayContext = cleanText;
        if (role === 'system' && displayContext.includes("SYSTEM_NOTIFICATION:")) {
            displayContext = displayContext.replace("SYSTEM_NOTIFICATION:", "**STATUS:**")
                                          .replace("successfully synchronized.", "Analysis Online.")
                                          .replace("Summary: ", "\n\n---\n\n");
        }

        const parsed = parseContentWithActions(displayContext);
        contentDiv.innerHTML = parsed.html;
        if (entityPopover && (role === 'ai' || role === 'assistant' || role === 'system')) {
            entityPopover.bindRoot(contentDiv);
        }
        
        // --- Render Attachments if present (DOM APIs, safe filenames) ---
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

        bubble.appendChild(contentDiv);

        if (role === 'ai' || role === 'assistant' || role === 'system') {
            const actions = document.createElement('div');
            actions.className = 'msg-actions';
            const capturedUserPrompt = lastUserMessage;
            const capturedParentId = (msgMeta && msgMeta.parent_id != null) ? msgMeta.parent_id : lastUserMsgId;
            wireAiActions(actions, {
                getMarkdown: () => cleanText,
                getPromptText: () => capturedUserPrompt || lastUserMessage,
                getParentMessageId: () => capturedParentId,
                branchMeta: msgMeta
            });

            if (structuredParts && Array.isArray(structuredParts.findings) && structuredParts.findings.length > 0) {
                const toolArgs = (structuredParts.tool_calls && structuredParts.tool_calls[0]) ? structuredParts.tool_calls[0].parameters : null;
                mountBubbleFindings(bubble, structuredParts.findings, structuredParts.scan_diff || null, toolArgs, null);
            }

            bubble.appendChild(actions);

            // Phase 1.2 DOM Order: Follow-up pill chips placed BELOW .msg-actions
            const followupItems = (structuredParts && Array.isArray(structuredParts.followups) && structuredParts.followups.length > 0)
                ? structuredParts.followups
                : parsed.actions;
            mountFollowupPills(bubble, followupItems, isLatestMessage);
        } else {
            lastUserMessage = cleanText;
            lastUserRow = row;
            if (msgMeta && msgMeta.id != null) {
                lastUserMsgId = msgMeta.id;
            }
            const userControls = document.createElement('div');
            userControls.className = 'user-msg-edit-row';
            const editBtn = document.createElement('button');
            editBtn.type = 'button';
            editBtn.className = 'action-btn edit-msg-btn';
            editBtn.title = 'Edit message to create branch';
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
        
        if (animate) scrollToBottom();
        
        return metadataAction;
    }

    // --- 5. Session List & Context Menu Logic ---

    function groupSessions(sessions) {
        const now = new Date();
        const groups = {
            'Pinned': [],
            'Today': [],
            'Yesterday': [],
            'Previous 7 Days': [],
            'Older': []
        };

        sessions.forEach(sess => {
            if (sess.is_pinned) {
                groups['Pinned'].push(sess);
                return;
            }

            // subtitle is usually "14 Feb 2026, 12:30 PM"
            // We need a proper date for grouping. If backend doesn't provide it, we guess from subtitle or just don't group.
            // Assuming subtitle format: "DD MMM YYYY, ..."
            const sessDate = new Date(sess.subtitle);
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
        if (!sessions || sessions.length === 0) {
            ui.sessionList.innerHTML = '<p class="empty-sessions-hint">No results found.</p>';
            return;
        }

        const groups = groupSessions(sessions);

        Object.keys(groups).forEach(groupName => {
            if (groups[groupName].length === 0) return;

            const groupEl = document.createElement('div');
            groupEl.className = 'session-group';
            groupEl.innerHTML = `<div class="group-label">${groupName}</div>`;

            groups[groupName].forEach(sess => {
                const item = document.createElement('div');
                item.className = `session-item ${sess.is_pinned ? 'pinned' : ''} ${sess.session_id === currentSessionId ? 'active' : ''}`;
                item.dataset.id = sess.session_id;
                
                item.innerHTML = `
                    <div class="session-icon-box">
                        <span class="material-symbols-outlined" style="font-size: 1.1rem;">${sess.is_pinned ? 'push_pin' : 'chat_bubble'}</span>
                    </div>
                    <div class="session-info">
                        <span class="session-title">${sess.title}</span>
                        <span class="session-date">${sess.subtitle}</span>
                    </div>
                    <button class="session-menu-btn" title="Actions"><span class="material-symbols-outlined" style="font-size:16px">more_horiz</span></button>
                    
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

                // Event listeners for session items... (Same as before)
                item.addEventListener('click', (e) => {
                    if (!e.target.closest('.session-menu-btn') && !e.target.closest('.context-menu')) {
                        switchSession(sess.session_id);
                    }
                });

                const menuBtn = item.querySelector('.session-menu-btn');
                const menu = item.querySelector('.context-menu');
                menuBtn.addEventListener('click', (e) => {
                    e.stopPropagation(); 
                    const alreadyOpen = menu.classList.contains('show');
                    
                    // Close all other menus
                    document.querySelectorAll('.context-menu').forEach(m => m.classList.remove('show'));
                    document.querySelectorAll('.session-item').forEach(si => si.classList.remove('menu-open'));
                    
                    if (!alreadyOpen) {
                        menu.classList.add('show');
                        item.classList.add('menu-open');
                    }
                });

                // Prevent click on menu from selecting the chat
                menu.addEventListener('click', (e) => e.stopPropagation());

                item.querySelector('.action-pin').addEventListener('click', (e) => {
                    e.stopPropagation();
                    menu.classList.remove('show');
                    item.classList.remove('menu-open');
                    togglePin(sess.session_id, !sess.is_pinned);
                });
                
                item.querySelector('.action-rename').addEventListener('click', (e) => {
                    e.stopPropagation();
                    menu.classList.remove('show');
                    item.classList.remove('menu-open');
                    openRenameModal(sess.session_id, sess.title);
                });
                
                item.querySelector('.action-delete').addEventListener('click', (e) => {
                    e.stopPropagation();
                    menu.classList.remove('show');
                    item.classList.remove('menu-open');
                    deleteSession(sess.session_id);
                });

                groupEl.appendChild(item);
            });
            ui.sessionList.appendChild(groupEl);
        });
    }

    // Search Logic
    ui.sessionSearch.addEventListener('input', (e) => {
        const term = e.target.value.toLowerCase();
        const filtered = allSessions.filter(s => 
            s.title.toLowerCase().includes(term) || 
            s.subtitle.toLowerCase().includes(term)
        );
        renderSessionList(filtered);
    });

    async function loadSessionList() {
        try {
            if (window.PRELOADED_SESSIONS) {
                allSessions = window.PRELOADED_SESSIONS;
                renderSessionList(allSessions);
                window.PRELOADED_SESSIONS = null;
                return;
            }

            const response = await fetchWithAuth('/chatbot/get_sessions');
            const data = await response.json();
            allSessions = data.sessions || [];
            renderSessionList(allSessions);

        } catch (e) { console.error("Error loading sessions:", e); }
    }

    // --- Keyboard Shortcuts ---
    window.addEventListener('keydown', (e) => {
        // Ctrl/Cmd + K opens Global Command Palette (Phase 4.4)
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            if (typeof globalCommandPalette !== 'undefined' && globalCommandPalette) {
                globalCommandPalette.toggle();
            } else {
                if (ui.layout.classList.contains('sidebar-collapsed')) ui.sidebarToggle.click();
                ui.sessionSearch.focus();
            }
        }
        
        // Ctrl + B to toggle sidebar
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'b') {
            e.preventDefault();
            ui.sidebarToggle.click();
        }

        // Ctrl + M for new chat
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'm') {
            e.preventDefault();
            ui.newChatBtn.click();
        }

        // Cmd/Ctrl + Enter to send (Universal shortcut)
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'enter' && document.activeElement === ui.userInput) {
            e.preventDefault();
            sendMessage();
        }
    });

    // --- Smart Input Logic (Multiline / Auto-resize / History) ---
    function pushToHistory(text) {
        if (!text || (inputHistory.length > 0 && inputHistory[0] === text)) {
            historyIndex = -1;
            return;
        }
        inputHistory.unshift(text);
        if (inputHistory.length > 50) inputHistory.pop(); // Cap history at 50
        sessionStorage.setItem('chatInputHistory', JSON.stringify(inputHistory));
        historyIndex = -1;
    }

    function setComposerGenerating(generating) {
        if (!ui.sendBtn) return;
        const iconSpan = ui.sendBtn.querySelector('.material-symbols-outlined');
        if (generating) {
            ui.sendBtn.classList.add('is-stop-mode');
            ui.sendBtn.disabled = false;
            ui.sendBtn.title = 'Stop generating (Esc)';
            ui.sendBtn.setAttribute('aria-label', 'Stop generating');
            if (iconSpan) iconSpan.textContent = 'stop';
        } else {
            ui.sendBtn.classList.remove('is-stop-mode');
            ui.sendBtn.title = 'Send message';
            ui.sendBtn.setAttribute('aria-label', 'Send message');
            if (iconSpan) iconSpan.textContent = 'arrow_upward';
            ui.sendBtn.disabled = !(ui.userInput && ui.userInput.value.trim()) && attachedFiles.length === 0;
        }
    }

    function stopGeneration() {
        if (!isProcessing) return;
        isStreamStoppedByUser = true;
        if (srAnnouncer) srAnnouncer.announce('Generation stopped.');
        if (activeAbortController) {
            try { activeAbortController.abort(); } catch (e) {}
        }
    }

    function autoResizeInput() {
        const input = ui.userInput;
        input.style.height = 'auto'; // Reset height to shrink if needed
        const newHeight = Math.min(input.scrollHeight, 192); // Max ~8 lines
        input.style.height = (newHeight) + 'px';

        // Keep button active when streaming so Stop stays clickable
        if (isProcessing) {
            ui.sendBtn.disabled = false;
        } else {
            ui.sendBtn.disabled = !input.value.trim() && attachedFiles.length === 0;
        }

        if (newHeight > 60) scrollToBottom();
    }

    if (ui.userInput) {
        // 1. Text Expansion
        ui.userInput.addEventListener('input', autoResizeInput);

        // 2. Multiline & Send Handling & Terminal History
        ui.userInput.addEventListener('keydown', (e) => {
            // Enter sends, Shift+Enter adds new line (unless slash/mention menu captured it)
            if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                sendMessage();
            }

            // History Up
            if (e.key === 'ArrowUp' && ui.userInput.selectionStart === 0) {
                if (inputHistory.length > 0) {
                    if (historyIndex === -1) tempDraft = ui.userInput.value;
                    
                    if (historyIndex < inputHistory.length - 1) {
                        e.preventDefault();
                        historyIndex++;
                        ui.userInput.value = inputHistory[historyIndex];
                        autoResizeInput();
                        // Place cursor at end for terminal feel
                        setTimeout(() => {
                           ui.userInput.selectionStart = ui.userInput.selectionEnd = ui.userInput.value.length;
                        }, 0);
                    }
                }
            }

            // History Down
            if (e.key === 'ArrowDown' && ui.userInput.selectionEnd === ui.userInput.value.length) {
                if (historyIndex > -1) {
                    e.preventDefault();
                    historyIndex--;
                    ui.userInput.value = (historyIndex === -1) ? tempDraft : inputHistory[historyIndex];
                    autoResizeInput();
                }
            }

            // Escape stops active streaming first, otherwise clears input
            if (e.key === 'Escape') {
                if (isProcessing) {
                    e.preventDefault();
                    stopGeneration();
                } else {
                    ui.userInput.value = '';
                    autoResizeInput();
                }
            }
        });
        
        // Ensure starting state is correct
        ui.sendBtn.disabled = true;
    }

    // Phase 4.2 & 4.3: Hydrate @mentions context + initialize `/` & `@` palettes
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
        } catch (e) { /* offline-safe fallback to allowlist targets */ }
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
                if (quickLaunchController) quickLaunchController.open(toolId);
            },
            onInputChange: autoResizeInput
        })
        : null;

    const composerSlashBtn = document.getElementById('composer-slash-btn');
    if (composerSlashBtn && composerPalettes) {
        composerSlashBtn.addEventListener('click', () => composerPalettes.triggerSlash());
    }

    // Phase 4.4: Global Command Palette (Ctrl/Cmd+K)
    const globalCommandPalette = (ChatCore && typeof ChatCore.createGlobalCommandPalette === 'function')
        ? ChatCore.createGlobalCommandPalette({
            backdropEl: document.getElementById('global-command-palette'),
            onClose: () => { if (ui.userInput) ui.userInput.focus(); },
            getCommands: () => {
                const cmds = [
                    { group: 'Actions', id: 'new-chat', label: 'New Chat', desc: 'Start a fresh security analysis session', icon: 'add_comment', badge: 'Ctrl+M', run: () => ui.newChatBtn?.click() },
                    { group: 'Actions', id: 'toggle-theme', label: 'Toggle Theme (Dark / Light)', desc: 'Switch interface appearance', icon: 'contrast', run: () => typeof window.toggleTheme === 'function' && window.toggleTheme() },
                    {
                        group: 'Actions',
                        id: 'toggle-incognito',
                        label: (ui.settingIncognito && ui.settingIncognito.checked) ? 'Disable Incognito Mode' : 'Enable Incognito Mode',
                        desc: 'Do not persist messages or semantic memory',
                        icon: 'visibility_off',
                        run: () => { if (ui.settingIncognito) ui.settingIncognito.checked = !ui.settingIncognito.checked; }
                    },
                    {
                        group: 'Actions',
                        id: 'toggle-redaction',
                        label: (ChatCore && ChatCore.isRedactionEnabled && ChatCore.isRedactionEnabled()) ? 'Disable Redaction / Demo Mode' : 'Enable Redaction / Demo Mode',
                        desc: 'Blur sensitive IPs, domains, emails & tokens in chat',
                        icon: 'blur_on',
                        run: () => applyRedactionToggle(!(ChatCore && ChatCore.isRedactionEnabled && ChatCore.isRedactionEnabled()))
                    },
                    { group: 'Actions', id: 'export-pdf', label: 'Export PDF / Printable Report', desc: 'Download formatted session findings report', icon: 'picture_as_pdf', run: () => exportSessionPdf() },
                    { group: 'Actions', id: 'share-session', label: 'Create Shareable Read-Only Link', desc: 'Generate a 24h read-only session URL', icon: 'share', run: () => shareCurrentSession() },
                    { group: 'Actions', id: 'view-topology', label: 'Open Network Topology Graph', desc: 'Inspect discovered assets & links', icon: 'hub', run: () => ui.btnViewTopology?.click() }
                ];

                document.querySelectorAll('#model-dropdown-compact .model-opt').forEach(opt => {
                    const val = opt.getAttribute('data-value');
                    const lbl = (opt.textContent || '').trim();
                    cmds.push({
                        group: 'Switch Model',
                        id: 'model-' + val,
                        label: 'Use ' + lbl,
                        desc: 'Switch active reasoning model',
                        icon: 'memory',
                        badge: (ui.hiddenModelInput && ui.hiddenModelInput.value === val) ? 'Active' : '',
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
                            run: () => { if (quickLaunchController) quickLaunchController.open(c.toolId); }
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

                (mentionsCache.scans || []).slice(0, 6).forEach(sc => {
                    cmds.push({
                        group: 'Jump to Scan',
                        id: 'mention-scan-' + sc.id,
                        label: sc.label,
                        desc: 'Reference this scan in composer context',
                        icon: 'radar',
                        run: () => {
                            if (ui.userInput) {
                                ui.userInput.value = 'Summarize findings from ' + sc.label;
                                autoResizeInput();
                                ui.userInput.focus();
                            }
                        }
                    });
                });

                return cmds;
            }
        })
        : null;

    async function submitFeedback(sessId, isHelpful) {
        try {
            await fetchWithAuth('/chatbot/submit_feedback', {
                method: 'POST',
                body: JSON.stringify({ 
                    session_id: sessId, 
                    is_helpful: isHelpful 
                })
            });
        } catch (e) { console.error("Feedback error:", e); }
    }

    function updateContextStatus(hasFile, title = null) {
        if (hasFile) {
            ui.statusText.textContent = title ? `Active: ${title}` : `Active: KB + Report`;
            ui.statusText.classList.add('is-context-active');
            ui.statusText.classList.remove('is-context-idle');
            ui.statusDot.classList.add('is-online');
        } else {
            ui.statusText.textContent = "SYSTEM ONLINE";
            ui.statusText.classList.remove('is-context-active');
            ui.statusText.classList.add('is-context-idle');
            ui.statusDot.classList.add('is-online');
        }
    }

    function switchView(mode) {
        if (mode === 'config') {
            ui.workflowPanel.classList.add('mode-config');
        } else {
            ui.workflowPanel.classList.remove('mode-config');
            ui.hiddenModelInput.value = 'gemini-2.5-flash';
            ui.customTrigger.querySelector('span').textContent = 'Gemini 2.5 Flash';
            ui.customOptions.forEach(opt => opt.classList.remove('selected'));
            document.querySelector('.custom-option[data-value="gemini-2.5-flash"]')?.classList.add('selected');
            ui.startBtn.disabled = true;
            ui.uploadStatus.textContent = '';
        }
    }

    async function togglePin(sessionId, newStatus) {
        if (isPinning) return; 
        isPinning = true;
        try {
            await fetchWithAuth('/chatbot/toggle_pin', {
                method: 'POST',
                body: JSON.stringify({ session_id: sessionId, is_pinned: newStatus })
            });
            await loadSessionList();
        } catch (e) { console.error(e); } 
        finally { isPinning = false; }
    }

    async function deleteSession(sessionId) {
        if (sessionId === currentSessionId) clearView();
        try {
            await fetchWithAuth('/chatbot/delete_session', {
                method: 'POST',
                body: JSON.stringify({ session_id: sessionId })
            });
            await loadSessionList();
        } catch (e) { console.error("Delete failed:", e); }
    }

    function openRenameModal(sessionId, currentTitle) {
        sessionToRename = sessionId;
        ui.renameInput.value = currentTitle;
        ui.renameModal.classList.add('show');
        ui.renameInput.focus();
    }

    ui.cancelRenameBtn.addEventListener('click', () => ui.renameModal.classList.remove('show'));
    ui.confirmRenameBtn.addEventListener('click', async () => {
        const newTitle = ui.renameInput.value.trim();
        if (newTitle && sessionToRename) {
            try {
                await fetchWithAuth('/chatbot/rename_session', {
                    method: 'POST',
                    body: JSON.stringify({ session_id: sessionToRename, new_title: newTitle })
                });
                ui.renameModal.classList.remove('show');
                await loadSessionList();
            } catch (e) { console.error(e); }
        }
    });

    async function switchSession(sessionId) {
        if (sessionId === currentSessionId) return;
        ui.chatHistory.innerHTML = '';
        ui.welcomeState.style.display = 'block';
        try {
            await fetchWithAuth('/chatbot/switch_session', {
                method: 'POST',
                body: JSON.stringify({ session_id: sessionId })
            });
            currentSessionId = sessionId;
            await restoreSession();
            await loadSessionList(); 
        } catch (e) { console.error("Failed to switch:", e); }
    }

    async function restoreSession() {
        try {
            lastUserMsgId = null;
            lastUserRow = null;
            if (lazyHistoryHandle && typeof lazyHistoryHandle.destroy === 'function') {
                lazyHistoryHandle.destroy();
                lazyHistoryHandle = null;
            }
            const response = await fetchWithAuth('/chatbot/get_history');
            const data = await response.json();
            if (data.chat_history && data.chat_history.length > 0) {
                ui.welcomeState.style.display = 'none';
                ui.chatHistory.innerHTML = ''; 

                const pendingActions = [];
                const renderItem = (msg, idx, isLastMessage) => {
                    try {
                        const role = msg.role === 'assistant' ? 'ai' : msg.role;
                        let attachments = [];
                        if (msg.attachments && typeof msg.attachments === 'string' && msg.attachments.trim() !== "" && msg.attachments !== "null") {
                            try {
                                attachments = JSON.parse(msg.attachments);
                            } catch(e) { console.error("History attachment parse error:", e, msg.attachments); }
                        }
                        const metadataAction = addMessage(role, msg.content, false, attachments, msg.parts || null, isLastMessage, msg);
                        if (metadataAction && metadataAction.tool) {
                            pendingActions.push({ metadataAction, isLastMessage });
                        }
                        return ui.chatHistory.lastElementChild;
                    } catch (loopErr) {
                        console.error("Error restoring history item:", loopErr, msg);
                        return null;
                    }
                };

                if (ChatCore && typeof ChatCore.mountLazyHistory === 'function') {
                    lazyHistoryHandle = ChatCore.mountLazyHistory({
                        scrollEl: ui.messagesContainer,
                        historyEl: ui.chatHistory,
                        messages: data.chat_history,
                        initialWindow: 24,
                        batchSize: 24,
                        renderMessage: renderItem
                    });
                } else {
                    data.chat_history.forEach((msg, i) => renderItem(msg, i, i === data.chat_history.length - 1));
                }

                for (const item of pendingActions) {
                    await handleAction(item.metadataAction, true, null, false, item.isLastMessage);
                }

                scrollToBottom(true);
                if (data.session_metadata && data.session_metadata.report_type) {
                    switchView('config');
                    ui.selectedFilename.textContent = data.session_metadata.title || "Active Session";
                    ui.removeFileBtn.style.display = 'flex'; 
                    ui.startBtn.disabled = true;
                    ui.startBtn.querySelector('.btn-text').textContent = "ANALYSIS LOADED";
                    updateContextStatus(true, data.session_metadata.title);
                } else {
                    switchView('upload');
                    updateContextStatus(false);
                }
            } else {
                ui.welcomeState.style.display = 'block';
                updateContextStatus(false);
            }
        } catch (err) { console.error("Failed to restore session:", err); }
    }

    function clearView() {
        lastUserMsgId = null;
        lastUserRow = null;
        if (lazyHistoryHandle && typeof lazyHistoryHandle.destroy === 'function') {
            lazyHistoryHandle.destroy();
            lazyHistoryHandle = null;
        }
        currentSessionId = null;
        ui.chatHistory.innerHTML = '';
        ui.welcomeState.style.display = 'block';
        switchView('upload');
        selectedFile = null;
        ui.fileInput.value = '';
        ui.startBtn.disabled = true; 
        updateContextStatus(false);

        // Auto-expand the sidebar when returning to a clean/new state
        ui.layout.classList.remove('sidebar-collapsed');
        ui.sidebarToggle.querySelector('span').textContent = 'chevron_left';
    }

    // --- Select Model Logic ---
    
    // Compact Model Selector Logic
    if (ui.compactTrigger) {
        ui.compactTrigger.onclick = (e) => {
            e.stopPropagation();
            ui.compactDropdown.classList.toggle('show');
        };

        ui.compactOptions.forEach(opt => {
            opt.onclick = function(e) {
                e.stopPropagation();
                const val = this.getAttribute('data-value');
                const text = this.textContent;
                
                // Update Compact UI
                ui.compactOptions.forEach(o => o.classList.remove('selected'));
                this.classList.add('selected');
                
                // [NEW] Update the text inside the trigger
                const textSpan = ui.compactTrigger.querySelector('.current-model-text');
                if (textSpan) textSpan.textContent = text;
                
                ui.compactDropdown.classList.remove('show');
                
                // Sync with Hidden Input & Sidebar
                ui.hiddenModelInput.value = val;
                
                // Update Sidebar UI if it exists
                if (ui.customTrigger) {
                    ui.customTrigger.querySelector('span').textContent = text.includes('Local') ? 'NetShield Local' : text;
                    ui.customOptions.forEach(so => {
                        so.classList.toggle('selected', so.getAttribute('data-value') === val);
                    });
                }
            };
        });
    }

    if(ui.customSelect) {
        // Ensure default state is set correctly
        ui.hiddenModelInput.value = 'gemini-2.5-flash';
        ui.customTrigger.querySelector('span').textContent = 'Gemini 2.5 Flash';

        ui.customTrigger.addEventListener('click', (e) => {
            e.stopPropagation();
            ui.customSelect.classList.toggle('open');
        });

        ui.customOptions.forEach(option => {
            option.addEventListener('click', function(e) {
                e.stopPropagation();
                const val = this.getAttribute('data-value');
                const text = this.querySelector('.option-title').textContent;

                ui.customOptions.forEach(opt => opt.classList.remove('selected'));
                this.classList.add('selected');
                ui.customTrigger.querySelector('span').textContent = text;
                ui.hiddenModelInput.value = val;
                ui.customSelect.classList.remove('open');
                ui.startBtn.disabled = false;

                // Sync with Compact UI
                if (ui.compactTrigger) {
                    const textSpan = ui.compactTrigger.querySelector('.current-model-text');
                    if (textSpan) textSpan.textContent = text;
                    
                    ui.compactOptions.forEach(co => {
                        co.classList.toggle('selected', co.getAttribute('data-value') === val);
                    });
                }
            });
        });

        window.addEventListener('click', (e) => {
            if (ui.customSelect && !ui.customSelect.contains(e.target)) {
                ui.customSelect.classList.remove('open');
            }
            if (ui.compactDropdown && !ui.compactDropdown.contains(e.target)) {
                ui.compactDropdown.classList.remove('show');
            }
            document.querySelectorAll('.context-menu').forEach(m => m.classList.remove('show'));
            document.querySelectorAll('.session-item').forEach(si => si.classList.remove('menu-open'));
        });
    }

    // --- 9. ACTION EXECUTION LOGIC ---
    // Tool icon map for the action card header
    const _toolIconMap = {
        'nmap_scan': 'radar', 'zap_scan': 'bolt', 'ssl_scan': 'lock',
        'sql_injection_scan': 'database', 'packet_sniffer': 'wifi_tethering',
        'api_security_scan': 'api', 'killchain_audit': 'account_tree',
        'semgrep_sast_scan': 'code', 'schedule_scan': 'calendar_month'
    };

    async function handleAction(action, isRestore = false, reattachStreamUrl = null, isCompleted = false, isLastMessage = false) {
        if (!action || !action.tool) return;
        
        // [NEW] Resolve actual status via DB if restoring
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
            'killchain_audit': '/killchain/download_pdf',
            'semgrep_sast_scan': '/semgrep_scanner/download_pdf'
        };

        const btnRedirect = row.querySelector('.btn-redirect');
        const btnDownload = row.querySelector('.btn-download');

        // Helper to attach listeners to specific buttons in this row
        const setupButtons = () => {
            btnRedirect.onclick = (e) => {
                const url = toolUrlMap[action.tool];
                if (url) window.location.href = url;
            };
            btnDownload.onclick = () => {
                const url = toolDownloadMap[action.tool];
                triggerDownload(url);
            };
        };

        setupButtons();

        if (isRestore && !isCompleted) return;

        // [NEW] If completed, we stop here (already rendered success card)
        // If this is the last message in the session, prompt for analysis
        if (isCompleted) {
            if (isLastMessage) promptForAnalysis(action.tool);
            return;
        }

        // If we are re-attaching to a running scan, we go straight to streaming
        if (reattachStreamUrl) {
            setupStreaming(reattachStreamUrl, row, displayTool, action.tool, btnDownload);
            return;
        }

        // Special handling for Scheduling
        if (action.tool === 'schedule_scan') {
            try {
                const response = await fetchWithAuth('/chatbot/execute_schedule', {
                    method: 'POST',
                    body: JSON.stringify(action.parameters)
                });
                if (!response.ok) throw new Error(await getErrorDetail(response));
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
            
            if (!response.ok) {
                const detail = await getErrorDetail(response);
                throw new Error(detail);
            }

            const result = await response.json();

            if (result.status === 'success') {
                setupStreaming(result.stream_url, row, displayTool, action.tool, btnDownload);
            } else {
                throw new Error(result.message || "Unknown scanner initialization error.");
            }
        } catch (e) {
            console.error("Action execution failed:", e);
            const card = row.querySelector('.action-card');
            const stateIcon = row.querySelector('.ac-state-icon');
            const stateBadge = row.querySelector('.ac-state-badge');
            if (card) { card.classList.remove('state-deploy'); card.classList.add('state-error'); }
            if (stateIcon) { stateIcon.textContent = 'error'; stateIcon.classList.remove('spin'); }
            if (stateBadge) stateBadge.querySelector('span:last-child').textContent = 'OFFLINE';
            
            const errorDiv = document.createElement('p');
            errorDiv.className = 'ac-prompt-text scan-sync-error';
            errorDiv.textContent = `CRITICAL_ERROR: ${e.message}`;
            row.querySelector('.ac-params')?.appendChild(errorDiv) || row.querySelector('.action-card')?.appendChild(errorDiv);
        }
    }

    /**
     * Internal helper to manage the SSE stream for terminal output
     */
    function setupStreaming(streamUrl, row, displayTool, toolName, btnDownload) {
        const card        = row.querySelector('.action-card');
        const stateIcon   = row.querySelector('.ac-state-icon');
        const stateBadge  = row.querySelector('.ac-state-badge span:last-child');
        const terminalEl  = row.querySelector('.ac-terminal');
        const terminalBody = row.querySelector('.terminal-body');

        if (card)      { card.classList.remove('state-deploy'); card.classList.add('state-active'); }
        if (stateIcon) { stateIcon.textContent = 'check_circle'; stateIcon.classList.remove('spin'); }
        if (stateBadge) stateBadge.textContent = 'CORE ACTIVE';

        if (terminalEl) terminalEl.style.display = '';
        const eventSource = new EventSource(streamUrl);

        eventSource.onmessage = (e) => {
            if (e.data === ': keep-alive') return;

            let isProgress = false;
            // [NEW] Handle Progress Updates for ZAP and other scanners
            if (e.data.includes('[PROGRESS]')) {
                const match = e.data.match(/(\d+)%/);
                if (match) {
                    const percent = match[1];
                    const progressContainer = row.querySelector('.progress-container');
                    const progressFill = row.querySelector('.progress-fill');
                    const progressText = row.querySelector('.progress-percent');
                    
                    if (progressContainer) {
                        progressContainer.style.display = 'flex';
                        progressFill.style.width = `${percent}%`;
                        progressText.textContent = `${percent}%`;
                        
                        if (percent === "100") {
                            progressText.classList.add('stream-progress-done');
                        }
                    }
                    isProgress = true;
                }
            }

            // [NEW] Check for text-based progress bars (e.g. "[===== ] 75%")
            const cleanedMessage = e.data.replace(/\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]\s*/g, "").trim();
            const isTextProgressBar = cleanedMessage.startsWith('[') && cleanedMessage.includes('%');

            if (isTextProgressBar) {
                const lastLine = terminalBody.lastElementChild;
                if (lastLine && lastLine.getAttribute('data-is-progress') === 'true') {
                    // Update existing progress line
                    lastLine.querySelector('.term-time').textContent = new Date().toLocaleTimeString([], { hour12: false });
                    lastLine.querySelector('.term-text').textContent = cleanedMessage;
                    return;
                }
            }

            const line = document.createElement('div');
            line.className = 'terminal-line';
            if (isProgress) {
                line.classList.add('progress-line');
                // Remove previous progress lines to keep terminal clean
                terminalBody.querySelectorAll('.progress-line').forEach(el => el.remove());
            }
            
            if (isTextProgressBar) {
                line.setAttribute('data-is-progress', 'true');
            }
            
            const timeSpan = document.createElement('span');
            timeSpan.className = 'term-time log-timestamp';
            timeSpan.textContent = new Date().toLocaleTimeString([], { hour12: false });
            
            const textSpan = document.createElement('span');
            textSpan.className = 'term-text';
            
            if (e.data.includes('[!]') || e.data.toLowerCase().includes('error')) textSpan.classList.add('error');
            else if (e.data.includes('[+') || e.data.toLowerCase().includes('success')) textSpan.classList.add('success');
            else if (e.data.includes('[*]')) textSpan.classList.add('info');
            
            // Clean up the progress prefix for terminal display
            textSpan.textContent = e.data.replace('[PROGRESS] ', '');
            
            line.appendChild(timeSpan);
            line.appendChild(textSpan);
            terminalBody.appendChild(line);
            terminalBody.scrollTop = terminalBody.scrollHeight;

            if (e.data.includes('SYSTEM_EVENT: READY_FOR_ANALYSIS')) {
                eventSource.close();
                
                // Fix: Define headerText by finding it in the card
                const titleNode = row.querySelector('.ac-tool-name');
                if (titleNode) titleNode.textContent = `[COMPLETE]: ${displayTool.toUpperCase()}`;
                
                const footerBadge = row.querySelector('.status-badge');
                if (footerBadge) {
                    footerBadge.innerHTML = `
                        <span class="material-symbols-outlined" style="font-size: 1rem;">analytics</span>
                        DATASET READY.
                    `;
                }
                
                const footer = row.querySelector('.action-footer');
                if (footer) footer.style.display = 'flex';
                
                btnDownload.style.display = 'block';
                promptForAnalysis(toolName);
            }
        };

        eventSource.onerror = () => {
            eventSource.close();
        };
    }

    function promptForAnalysis(tool) {
        scrollToBottom();

        const row = document.createElement('div');
        row.className = 'msg-row system-action';
        row.innerHTML = `
            <div class="action-card state-prompt">
                <div class="ac-header">
                    <div class="ac-title-group">
                        <div class="ac-tool-info">
                            <span class="ac-tool-name">AI Analysis Ready</span>
                            <span class="ac-tool-sub">Scan complete — dataset acquired</span>
                        </div>
                    </div>
                    <div class="ac-state-badge" style="--ac-badge-color: var(--neo-blue); --ac-badge-bg: rgba(59,130,246,0.08);">
                        <span class="material-symbols-outlined ac-state-icon">help_outline</span>
                        <span>ACTION REQUIRED</span>
                    </div>
                </div>
                <p class="ac-prompt-text">The scan completed successfully. Would you like the AI Analyst to parse the PDF report and generate a structured security assessment?</p>
                <div class="ac-actions prompt-actions">
                    <button class="ac-btn btn-yes">
                        <span class="material-symbols-outlined" style="font-size:0.9rem">analytics</span>
                        YES, ANALYZE
                    </button>
                    <button class="ac-btn btn-no">
                        <span class="material-symbols-outlined" style="font-size:0.9rem">close</span>
                        SKIP
                    </button>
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

            if (!response.ok) {
                const detail = await getErrorDetail(response);
                throw new Error(detail);
            }

            const result = await response.json();

            if (result.status === 'success') {
                // Sync session ID if returned
                if (result.session_id) currentSessionId = result.session_id;

                hideTypingIndicator();
                
                // Directly render the System Core's generated summary + structured findings/diff if present
                const reportParts = (Array.isArray(result.findings) && result.findings.length > 0)
                    ? { findings: result.findings, scan_diff: result.scan_diff || null }
                    : null;
                addMessage('system', "SYSTEM_NOTIFICATION: Scan Complete. Report successfully synchronized. Summary: " + result.summary, false, [], reportParts, true);
            }
        } catch (e) {
            console.error("Auto-analysis failed:", e);
            hideTypingIndicator();
            addMessage('ai', `⚠️ **AI Intelligence Failure:** ${e.message}`, false);
        }
    }

    // --- 10. STREAMING MESSAGE LOGIC (WITH VISUAL SMOOTHING) ---
    async function sendMessage(overrideText = null, branchOpts = null) {
        const text = (typeof overrideText === 'string' ? overrideText : ui.userInput.value).trim();
        if (!text || isProcessing) return;
        const isBranchedRegen = !!(branchOpts && branchOpts.branchMode === 'regen');
        const isBranchedEdit = !!(branchOpts && branchOpts.branchMode === 'edit');
        const branchParentId = (branchOpts && branchOpts.parentMessageId !== undefined) ? branchOpts.parentMessageId : null;
        const branchMode = (branchOpts && branchOpts.branchMode) ? branchOpts.branchMode : null;
        
        const verbosity = ui.settingVerbosity.value;
        const isIncognito = ui.settingIncognito.checked;
        const typeSpeed = parseInt(ui.settingSpeed.value);
        const llmMode = ui.hiddenModelInput.value || 'local';

        const contextRefs = (composerPalettes && typeof composerPalettes.getContextRefs === 'function')
            ? composerPalettes.getContextRefs()
            : [];
        const messageAttachments = isBranchedRegen ? [] : [...attachedFiles];

        if (typeof overrideText !== 'string') {
            ui.userInput.value = '';
            ui.userInput.style.height = 'auto'; // Reset height
        }
        if (composerPalettes) {
            composerPalettes.closeAll();
            composerPalettes.clearMentions();
        }
        pushToHistory(text); // [NEW] Add to terminal history

        if (isBranchedEdit && branchOpts.editedRow && branchOpts.editedRow.parentNode === ui.chatHistory) {
            while (branchOpts.editedRow.nextSibling) {
                branchOpts.editedRow.nextSibling.remove();
            }
            branchOpts.editedRow.remove();
        }
        if (!isBranchedRegen) {
            addMessage('user', text, true, messageAttachments);
            clearAttachments(); // Instant clear as requested
        }

        isProcessing = true;
        isStreamStoppedByUser = false;
        if (srAnnouncer) srAnnouncer.reset();
        activeAbortController = (typeof AbortController !== 'undefined') ? new AbortController() : null;
        setComposerGenerating(true);

        // Auto-collapse the sidebar to maximize chat area when conversation starts
        if (!ui.layout.classList.contains('sidebar-collapsed')) {
            ui.layout.classList.add('sidebar-collapsed');
            ui.sidebarToggle.querySelector('span').textContent = 'chevron_right';
        }
        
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

        const createPendingAiRow = () => {
            if (aiRow) return;
            ui.chatHistory.querySelectorAll('.msg-row.is-latest').forEach(prev => prev.classList.remove('is-latest'));
            aiRow = document.createElement('div');
            aiRow.className = 'msg-row ai unbounded is-latest';
            aiBubble = document.createElement('div');
            aiBubble.className = 'msg-bubble';

            const activeModelMode = ui.hiddenModelInput ? ui.hiddenModelInput.value : '';
            const identity = (ChatCore && typeof ChatCore.createAiIdentity === 'function')
                ? ChatCore.createAiIdentity(activeModelMode)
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

            wireAiActions(actions, {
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

        // Mount pending AI row immediately with neutral shimmer + 0.0s timer
        createPendingAiRow();

        try {
            let response;
            const signalOpt = activeAbortController ? { signal: activeAbortController.signal } : {};
            if (messageAttachments.length > 0) {
                const formData = new FormData();
                formData.append('message', text);
                formData.append('verbosity', verbosity);
                formData.append('is_incognito', isIncognito);
                formData.append('llm_mode', llmMode);
                if (contextRefs.length > 0) {
                    formData.append('context_refs', JSON.stringify(contextRefs));
                }
                if (branchParentId !== null) {
                    formData.append('parent_message_id', String(branchParentId));
                }
                if (branchMode) {
                    formData.append('branch_mode', branchMode);
                }
                
                messageAttachments.forEach(a => {
                    formData.append('files', a.file);
                });

                response = await fetchWithAuth('/chatbot/chat_stream', {
                    method: 'POST',
                    body: formData,
                    ...signalOpt
                });
            } else {
                const payload = { 
                    message: text,
                    verbosity: verbosity,
                    is_incognito: isIncognito,
                    llm_mode: llmMode,
                    context_refs: contextRefs
                };
                if (branchParentId !== null) payload.parent_message_id = branchParentId;
                if (branchMode) payload.branch_mode = branchMode;
                response = await fetchWithAuth('/chatbot/chat_stream', {
                    method: 'POST',
                    body: JSON.stringify(payload),
                    ...signalOpt
                });
            }

            // Clear attachments after sending
            clearAttachments();

            if (!response.ok) {
                const detail = await getErrorDetail(response);
                throw new Error(detail);
            }

            if (!response.body) throw new Error('ReadableStream not supported.');

            // [NEW] Sync Session ID from Response Headers
            const newSessionId = response.headers.get('X-Session-ID');
            if (newSessionId && newSessionId !== currentSessionId) {
                console.log(`[*] Updating local session ID to: ${newSessionId}`);
                currentSessionId = newSessionId;
            }

            let pillFadedOut = false;

            try {
                await ChatCore.parseStream(response, {
                    onStage: (evt) => {
                        if (pipelineCtrl) {
                            pipelineCtrl.setStage(evt.label || evt.stage || 'Processing…');
                        }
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
                        if (evt && Array.isArray(evt.findings)) {
                            streamedFindings = evt.findings;
                        }
                        if (evt && evt.scan_diff) {
                            streamedDiff = evt.scan_diff;
                        }
                    },
                    onError: (evt) => {
                        console.error("SSE Stream error event:", evt);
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
                    console.error("SSE network loop error:", streamErr);
                }
            }

            // Final single full sanitized render on completion or user stop
            if (pipelineCtrl) pipelineCtrl.destroy();
            activeAbortController = null;
            isProcessing = false;
            setComposerGenerating(false);
            ui.userInput.focus();

            if (contentDiv) {
                if (aiRow) aiRow.dataset.rawMarkdown = fullMarkdownText;
                if (incRenderer) {
                    incRenderer.finish(fullMarkdownText);
                } else {
                    contentDiv.innerHTML = parseContentWithActions(fullMarkdownText).html;
                }
                if (entityPopover) {
                    entityPopover.bindRoot(contentDiv);
                }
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
                if (!isIncognito) loadSessionList();
                scrollToBottom(false);
            }

            if (metadataAction && !isStreamStoppedByUser) {
                handleAction(metadataAction);
            }
            if (branchMode && !isIncognito && !isStreamStoppedByUser && !metadataAction) {
                await restoreSession();
            }

        } catch (err) {
            if (pipelineCtrl) pipelineCtrl.destroy();
            if (incRenderer) incRenderer.cancel();
            activeAbortController = null;
            isProcessing = false;
            setComposerGenerating(false);
            ui.userInput.focus();

            if ((err && err.name === 'AbortError') || isStreamStoppedByUser) {
                if (aiBubble && !aiBubble.querySelector('.msg-stopped-badge')) {
                    const stoppedBadge = document.createElement('div');
                    stoppedBadge.className = 'msg-stopped-badge';
                    stoppedBadge.textContent = 'Stopped';
                    aiBubble.appendChild(stoppedBadge);
                }
                return;
            }

            const errorStr = String(err).toLowerCase();
            if (errorStr.includes("429") || errorStr.includes("quota") || errorStr.includes("limit")) {
                if (contentDiv) contentDiv.innerHTML = parseContent(`⚠️ **API Rate Limit Reached.** Gemini is cooling down. Please wait 30-60 seconds before retrying your request. (Error: 429 Quota Exceeded)`);
                else addMessage('assistant', `⚠️ **API Rate Limit Reached.** Gemini is cooling down. Please wait 30-60 seconds before retrying your request. (Error: 429 Quota Exceeded)`, false);
            } else {
                if (contentDiv && !fullMarkdownText) contentDiv.innerHTML = parseContent(`_Error: ${err.message}_`);
                else if (!aiRow) addMessage('ai', `_Error: ${err.message}_`);
            }
        }
    }

    ui.newChatBtn.addEventListener('click', async () => {
        try {
             await fetchWithAuth('/chatbot/switch_session', { 
                 method: 'POST', 
                 body: JSON.stringify({ session_id: null }) 
             });
        } catch(e) { console.error(e); }
        clearView();
        currentSessionId = null;
        loadSessionList();
        renderSuggestions();
    });

    ui.sendBtn.addEventListener('click', () => {
        if (isProcessing) stopGeneration();
        else sendMessage();
    });
    // ui.userInput.addEventListener('keydown', ...) is handled by Smart Input + Composer Palettes
    
    function _paintStarterCards(starters) {
        if (!ui.suggestionGrid) return;
        ui.suggestionGrid.innerHTML = '';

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
                if (s.action === 'quicklaunch' && s.toolId && quickLaunchController) {
                    quickLaunchController.open(s.toolId);
                } else {
                    ui.userInput.value = s.prompt || s.desc;
                    ui.userInput.focus();
                    if (typeof autoResizeInput === 'function') autoResizeInput();
                    if (s.prompt) sendMessage();
                }
            };
            ui.suggestionGrid.appendChild(card);
        });
    }

    async function renderSuggestions() {
        if (!ui.suggestionGrid) return;
        const fallback = (ChatCore && Array.isArray(ChatCore.FALLBACK_STARTERS))
            ? ChatCore.FALLBACK_STARTERS
            : [
                { title: 'Scan a target', desc: 'Run an Nmap discovery or ZAP audit on an IP, domain, or URL.', icon: 'radar', action: 'quicklaunch', toolId: 'nmap' },
                { title: 'Analyze latest report', desc: 'Summarize my latest vulnerability report and prioritize critical fixes.', icon: 'troubleshoot', action: 'prefill' },
                { title: 'Check CVE / CWE', desc: 'Explain CVE-2024-3094 impact, affected versions, and remediation steps.', icon: 'shield', action: 'prefill' },
                { title: 'Schedule recurring audit', desc: 'Schedule a weekly automated vulnerability scan on a target.', icon: 'schedule', action: 'prefill' }
            ];

        // Paint fast fallback first, then upgrade with live platform telemetry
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
        } catch (e) { /* keep fallback silently */ }
    }

    renderSuggestions();

    // --- [MULTIMODAL] ATTACHMENT HANDLERS ---
    
    // Toggle Attachment Menu
    if (ui.attachmentPlusBtn) {
        ui.attachmentPlusBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            ui.attachmentMenu.classList.toggle('show');
            ui.attachmentPlusBtn.classList.toggle('active');
        });
    }

    // Close menu when clicking outside
    document.addEventListener('click', (e) => {
        if (ui.attachmentMenu && !ui.attachmentMenu.contains(e.target) && e.target !== ui.attachmentPlusBtn) {
            ui.attachmentMenu.classList.remove('show');
            ui.attachmentPlusBtn.classList.remove('active');
        }
    });

    // Handle Attachment Menu Clicks
    if (ui.attachImage) ui.attachImage.onclick = () => { ui.multimodalInput.accept = "image/*"; ui.multimodalInput.click(); };
    if (ui.attachDoc) ui.attachDoc.onclick = () => { ui.multimodalInput.accept = ".log,.txt,.yaml,.json"; ui.multimodalInput.click(); };
    if (ui.attachPcap) ui.attachPcap.onclick = () => { ui.multimodalInput.accept = ".pcap,.pcapng"; ui.multimodalInput.click(); };

    if (ui.multimodalInput) {
        ui.multimodalInput.addEventListener('change', (e) => {
            handleAttachments(e.target.files);
            ui.attachmentMenu.classList.remove('show');
            ui.attachmentPlusBtn.classList.remove('active');
            ui.multimodalInput.value = ''; // Reset for same file re-upload
        });
    }

    // Paste Support
    ui.userInput.addEventListener('paste', (e) => {
        const items = (e.clipboardData || e.originalEvent.clipboardData).items;
        for (let item of items) {
            if (item.type.indexOf('image') !== -1) {
                const blob = item.getAsFile();
                handleAttachments([blob]);
            }
        }
    });

    function handleAttachments(files) {
        if (attachedFiles.length + files.length > 10) {
            alert("Maximum 10 attachments allowed");
            return;
        }

        Array.from(files).forEach(file => {
            if (!validateFileSize(file)) return;
            
            const id = Math.random().toString(36).substr(2, 9);
            const type = file.type.startsWith('image/') ? 'image' : 
                         (file.name.endsWith('.pcap') || file.name.endsWith('.pcapng') ? 'pcap' : 'doc');
            
            const attachment = {
                file: file,
                id: id,
                type: type,
                name: file.name || `Pasted Image ${attachedFiles.length + 1}`,
                previewUrl: type === 'image' ? URL.createObjectURL(file) : null
            };

            attachedFiles.push(attachment);
            renderAttachmentPreview(attachment);
        });
    }

    function renderAttachmentPreview(attachment) {
        if (!ui.attachmentPreview) return;
        const item = document.createElement('div');
        item.className = 'attachment-item';
        item.id = `attach-${attachment.id}`;
        item.setAttribute('data-id', attachment.id);
        
        let content = '';
        if (attachment.type === 'image') {
            content = `<img src="${attachment.previewUrl}" alt="Preview" />`;
        } else {
            const icon = attachment.type === 'pcap' ? 'settings_input_component' : 'description';
            content = `
                <span class="material-symbols-outlined" style="font-size: 1.5rem;">${icon}</span>
                <span class="attachment-doc-name">${ChatCore ? ChatCore.escapeHtml(attachment.file.name) : attachment.file.name}</span>
            `;
        }
        
        item.innerHTML = `
            ${content}
            <button type="button" class="remove-btn" title="Remove attachment" aria-label="Remove attachment">&times;</button>
        `;
        
        item.querySelector('.remove-btn').onclick = (e) => {
            e.preventDefault();
            e.stopPropagation();
            removeAttachment(attachment.id);
        };
        
        ui.attachmentPreview.appendChild(item);
    }

    function removeAttachment(id) {
        const index = attachedFiles.findIndex(a => a.id === id);
        if (index !== -1) {
            if (attachedFiles[index].previewUrl) {
                URL.revokeObjectURL(attachedFiles[index].previewUrl);
            }
            attachedFiles.splice(index, 1);
        }
        const el = document.getElementById(`attach-${id}`)
            || (ui.attachmentPreview && ui.attachmentPreview.querySelector(`.attachment-item[data-id="${id}"]`));
        if (el) el.remove();
    }

    function clearAttachments() {
        if (!ui.attachmentPreview) return;
        attachedFiles.forEach(a => {
            if (a.previewUrl) URL.revokeObjectURL(a.previewUrl);
        });
        attachedFiles = [];
        ui.attachmentPreview.innerHTML = '';
    }

    async function init() {
        console.log("[*] Initializing Chatbot interface...");
        
        // 1. Load the sidebar session list
        await loadSessionList();

        // 2. Check if we arrived from a scanner AI Analysis redirect
        const urlParams = new URLSearchParams(window.location.search);
        const urlSessionId = urlParams.get('session_id');
        
        // 3. Restore history if an active session exists
        if (window.ACTIVE_SESSION_ID && window.ACTIVE_SESSION_ID !== "None" && window.ACTIVE_SESSION_ID !== "") {
            console.log(`[*] Active session detected: ${window.ACTIVE_SESSION_ID}. Restoring...`);
            currentSessionId = window.ACTIVE_SESSION_ID;

            // If we arrived via scanner redirect, poll until the LLM summary is ready
            if (urlSessionId && urlSessionId === currentSessionId) {
                await restoreSessionWithPolling();
            } else {
                await restoreSession();
            }

            // [NEW] Auto-collapse sidebar if history was successfully restored
            if (ui.chatHistory.children.length > 0) {
                ui.layout.classList.add('sidebar-collapsed');
                ui.sidebarToggle.querySelector('span').textContent = 'chevron_right';
            }
        } else {
            console.log("[*] No active session. Waiting for user input.");
            ui.welcomeState.style.display = 'block';
            switchView('upload');
        }
        
        // 4. Set a default model if not set
        if (!ui.hiddenModelInput.value) {
            ui.hiddenModelInput.value = 'gemini-2.5-flash';
        }
    }

    /**
     * Polls get_history up to MAX_POLL_ATTEMPTS times (every POLL_INTERVAL ms) 
     * waiting for the LLM background summary to be stored.
     * Shows a subtle "Generating AI Summary…" indicator while waiting.
     */
    async function restoreSessionWithPolling() {
        const MAX_WAIT_MS = 45000;   // 45 seconds max
        const POLL_INTERVAL_MS = 3000; // check every 3 seconds
        const deadline = Date.now() + MAX_WAIT_MS;

        // Show a placeholder so the user knows something is loading
        ui.welcomeState.style.display = 'none';
        ui.chatHistory.innerHTML = `
            <div id="summary-loading-row" class="msg-row ai" style="justify-content:center; padding:2rem;">
                <div class="msg-bubble summary-loading-bubble">
                    <span class="material-symbols-outlined spin summary-loading-icon">autorenew</span>
                    <span class="summary-loading-text">GENERATING AI SECURITY SUMMARY…</span>
                </div>
            </div>
        `;

        while (Date.now() < deadline) {
            try {
                const response = await fetchWithAuth('/chatbot/get_history');
                const data = await response.json();
                if (data.chat_history && data.chat_history.length > 0) {
                    // History is ready — hand off to normal restoreSession
                    ui.chatHistory.innerHTML = '';
                    await restoreSession();
                    return;
                }
            } catch (e) {
                console.warn("[*] Polling get_history failed:", e);
            }
            // Wait before next poll
            await new Promise(resolve => setTimeout(resolve, POLL_INTERVAL_MS));
        }

        // Timed out — just do normal restore (may still be empty)
        ui.chatHistory.innerHTML = '';
        await restoreSession();
    }

    init();
});
