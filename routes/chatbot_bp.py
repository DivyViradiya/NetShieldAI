from flask import Blueprint, render_template, request, jsonify, session, Response, stream_with_context
from flask_login import login_required, current_user
import requests
import os
import json
import sys
import uuid
import logging
import time
import threading
from logging.handlers import RotatingFileHandler
from datetime import datetime
from pathlib import Path
from core.time_utils import get_now_ist, get_now_ist_str, to_ist
from werkzeug.utils import secure_filename

# [NEW] Import db for stats tracking
from core.extensions import db
from Services import network_scanner, zap_scanner, ssl_scanner, sql_scanner, packet_sniffer, api_scanner, killchain_service, semgrep_scanner, scan_logger, report_manager
from models.models import ScanLog, get_user_result_dir_name
from models.scheduler_models import ScanProfile, ProfileScanConfig, ProfileTarget, ScheduledScanJob
from Services import scheduler_service

# Initialize the Flask Blueprint for chatbot-related routes
chatbot_bp = Blueprint('chatbot_bp', __name__)

# --- TTL Cache for get_all_active_scans ---
# Without this, every get_history call runs 8 sequential DB queries + zombie checks.
# Cache prevents redundant checks within a 10-second window per user.
_active_scans_cache = {}   # { user_identifier: (timestamp, result) }
_active_scans_lock = threading.Lock()
_ACTIVE_SCANS_TTL = 10  # seconds

def get_all_active_scans(user_result_dir):
    """Checks status across all scanner modules for a user using the DATABASE.
    Results are TTL-cached per user to avoid 8x DB queries + zombie checks on every get_history call.
    """
    # [PERF] Return cached result if still fresh (avoids expensive repeated checks within 10s)
    with _active_scans_lock:
        cached = _active_scans_cache.get(user_result_dir)
        if cached and (time.time() - cached[0]) < _ACTIVE_SCANS_TTL:
            return cached[1]

    active = {}
    
    try:
        # We need the user_id (int) for DB lookups
        user_id = int(user_result_dir.split('_')[-1])
        
        # 1. Query DB for LATEST scan for each DB-supported tool
        # This ensures that even if a scan is Completed/Failed, the UI knows about it.
        db_tools = {
            'ZAP': {'key': 'zap_scan', 'stream': '/zap_scanner/log_stream'},
            'API': {'key': 'api_security_scan', 'stream': '/api_scanner/log_stream'},
            'Nmap': {'key': 'nmap_scan', 'stream': '/network_scanner/log_stream'},
            'SSLScan': {'key': 'ssl_scan', 'stream': '/ssl_scanner/log_stream'},
            'SQLMap': {'key': 'sql_injection_scan', 'stream': '/sql_scanner/log_stream'},
            'Sniffer': {'key': 'packet_sniffer', 'stream': '/packet_sniffer/log_stream'},
            'Semgrep SAST': {'key': 'semgrep_sast_scan', 'stream': '/semgrep_scanner/log_stream'},
            'Kill Chain': {'key': 'killchain_audit', 'stream': '/killchain/log_stream'}
        }

        for tool_name, config in db_tools.items():
            latest = ScanLog.query.filter_by(user_id=user_id, tool_name=tool_name).order_by(ScanLog.start_time.desc()).first()
            
            if latest:
                # Zombie Check (Only if DB says Running)
                if latest.status == 'Running':
                    is_actually_running = False
                    if tool_name == 'ZAP':
                        is_actually_running = zap_scanner.is_scan_running(user_result_dir)
                    elif tool_name == 'API':
                        is_actually_running = api_scanner.is_scan_running(user_result_dir)
                    elif tool_name == 'Nmap':
                        is_actually_running = network_scanner.is_scan_running(user_result_dir)
                    elif tool_name == 'SSLScan':
                        is_actually_running = ssl_scanner.is_scan_running(user_result_dir)
                    elif tool_name == 'SQLMap':
                        is_actually_running = sql_scanner.is_scan_running(user_result_dir)
                    elif tool_name == 'Sniffer':
                        is_actually_running = packet_sniffer.is_scan_running(user_result_dir)
                    elif tool_name == 'Semgrep SAST':
                        is_actually_running = semgrep_scanner.is_scan_running(user_result_dir)
                    elif tool_name == 'Kill Chain':
                        is_actually_running = killchain_service.is_user_scanning(user_result_dir)
                    
                    if not is_actually_running:
                        latest.status = 'Interrupted'
                        db.session.commit()

                active[config['key']] = {
                    'stream_url': config['stream'],
                    'status': latest.status.lower(), # running, completed, interrupted
                    'target': latest.target,
                    'timestamp': latest.start_time.strftime("%Y-%m-%d %H:%M:%S")
                }

    except Exception as e:
        logger.error(f"Error checking active scans: {e}")

    # [PERF] Store result in TTL cache (avoids repeated expensive checks)
    with _active_scans_lock:
        _active_scans_cache[user_result_dir] = (time.time(), active)

    return active

# --- Logging Setup ---
BASE_LOG_DIR = Path(__file__).parent.parent / ".logs"
SYSTEM_LOG_DIR = BASE_LOG_DIR / "system"
USERS_LOG_DIR = BASE_LOG_DIR / "users"

SYSTEM_LOG_DIR.mkdir(parents=True, exist_ok=True)
USERS_LOG_DIR.mkdir(parents=True, exist_ok=True)

# System Chatbot Logger
log_file = os.path.join(SYSTEM_LOG_DIR, 'chatbot_system_logs.txt')
logger = logging.getLogger('chatbot_system')
logger.setLevel(logging.INFO)

if not logger.handlers:
    file_handler = RotatingFileHandler(log_file, maxBytes=1024 * 1024 * 5, backupCount=5, encoding='utf-8')
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s', datefmt='%Y-%m-%d %H:%M:%S')
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

def get_user_logger(user_identifier):
    """Returns a logger specifically for a user, saving to .logs/users/{user_id}/chatbot.log"""
    user_dir = os.path.join(USERS_LOG_DIR, user_identifier)
    os.makedirs(user_dir, exist_ok=True)
    
    user_log_file = os.path.join(user_dir, 'chatbot.log')
    user_logger = logging.getLogger(f'chatbot_user_{user_identifier}')
    
    if not user_logger.handlers:
        user_logger.setLevel(logging.INFO)
        handler = RotatingFileHandler(user_log_file, maxBytes=1024 * 1024 * 2, backupCount=3, encoding='utf-8')
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s', datefmt='%Y-%m-%d %H:%M:%S')
        handler.setFormatter(formatter)
        user_logger.addHandler(handler)
        
    return user_logger

logger.info("Chatbot Blueprint initialized")

# =======================================================================
# Proxy Configuration
# =======================================================================
# Use 127.0.0.1 to bypass DNS lookup for "localhost"
SERVER_PROXY_URL = os.environ.get("CHATBOT_API_URL", "http://127.0.0.1:5005")

# Persistent Session for HTTP Keep-Alive
http_session = requests.Session()
http_session.trust_env = False  # Ignore system proxies for internal traffic

MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB

@chatbot_bp.route('/chatbot_uploads/<path:filename>')
@login_required
def proxy_uploads(filename):
    """Proxies static file requests to the FastAPI backend."""
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    target_url = f"{SERVER_PROXY_URL}/chatbot_uploads/{filename}"
    params = {'user_id': user_identifier}
    try:
        resp = http_session.get(target_url, stream=True, params=params)
        resp.raise_for_status()
        return Response(resp.content, content_type=resp.headers.get('content-type'))
    except Exception as e:
        return f"File not found: {e}", 404

def map_llm_mode(mode):
    """Maps frontend mode aliases to backend supported modes with legacy fallbacks."""
    mapping = {
        'gemini': 'gemini-2.5-flash',
        'gemini-2.5-flash': 'gemini-2.5-flash',
        'gemini-2.5-pro': 'gemini-3.5-flash',
        'gemini-2.0-flash': 'gemini-2.5-flash',
        'gemini-2.0-flash-lite': 'gemini-3.1-flash-lite',
        'gemini-3-flash-preview': 'gemini-2.5-flash',
        'gemini-3-pro-preview': 'gemini-3.5-flash',
        'gemini-3.1-flash-lite': 'gemini-3.1-flash-lite',
        'gemini-3.1-flash-lite-preview': 'gemini-3.1-flash-lite',
        'gemini-3.1-pro-preview': 'gemini-3.5-flash',
        'gemini-3.5-flash': 'gemini-2.5-flash',
        'gemini-3.8-flash': 'gemini-2.5-flash',
        'gemini-4-hydrogen': 'gemini-2.5-flash',
        'gemini-4-carbon': 'gemini-3.5-flash',
        'gemini-4-argon': 'gemini-3.5-flash',
        'local': 'local-qwen3-4b',
        'local-qwen3-4b': 'local-qwen3-4b',
        'local-qwen3.5-4b': 'local-qwen3.5-4b',
        'local-qwen2.5-coder-3b': 'local-qwen2.5-coder-3b'
    }
    return mapping.get(mode, mode)

def proxy_json_response(resp, user_logger=None):
    """
    Standardizes how we return JSON from the backend.
    Preserves RFC 7807 problem details and status codes.
    Also handles session sync (clearing local session on 404).
    """
    # 1. Session Sync: If session is missing in backend, purge local cookie
    if resp.status_code == 404:
        if 'chatbot_session_id' in session:
            if user_logger:
                user_logger.info(f"Purging local session ID {session['chatbot_session_id']} due to 404 from backend.")
            session.pop('chatbot_session_id', None)

    # 2. Extract JSON payload
    try:
        data = resp.json()
    except Exception:
        # Fallback if response is not JSON
        return jsonify({"error": resp.text or "Backend returned an empty or invalid response"}), resp.status_code

    return jsonify(data), resp.status_code

# --- Helper to resolve User Paths ---
def get_user_pdf_path(scanner_type, target=None):
    """
    Dynamically resolves the path to a specific report PDF for the current user.
    """
    if not current_user.is_authenticated:
        return None
        
    user_results_root = report_manager.get_user_results_dir(current_user)
    
    # Map scanner aliases to (Subfolder, ScannerPrefix)
    tool_map = {
        'nmap': ('network_scanner', 'network'),
        'zap': ('zap_scanner', 'zap'),
        'ssl': ('ssl_scanner', 'ssl'),
        'packet_sniffer': ('packet_sniffer', 'pcap_analysis_report'),
        'sql': ('sql_scanner', 'sql'),
        'killchain': ('killchain', 'killchain'),
        'api': ('api_scanner', 'api'),
        'semgrep': ('semgrep_scanner', 'semgrep')
    }
    
    if scanner_type not in tool_map:
        return None
        
    folder, scanner_prefix = tool_map[scanner_type]
    scan_dir = os.path.join(user_results_root, folder)
    
    if scanner_type == 'killchain':
        scan_dir = os.path.join(scan_dir, 'reports')

    if not os.path.exists(scan_dir):
        return None
        
    try:
        # report_manager.find_latest_report is now robust enough to handle the beautified prefixes
        return report_manager.find_latest_report(scan_dir, scanner_name=scanner_prefix, target=target, extension="pdf")
    except Exception as e:
        logger.error(f"Error finding latest PDF in {scan_dir}: {e}")
        return None


@chatbot_bp.route('/')
@login_required
def chatbot_page():
    """Renders the chatbot UI page with PRE-LOADED session data to prevent UI lag."""
    logger.info(f"[*] Accessing AI Analyst Page (User: {current_user.username})")
    user_result_dir = get_user_result_dir_name(current_user)
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    
    # [NEW] Handle Session ID from URL (e.g. after redirect from scanner)
    url_session_id = request.args.get('session_id')
    if url_session_id:
        session['chatbot_session_id'] = url_session_id
        user_logger.info(f"Session switched via URL parameter to: {url_session_id}")

    try:
        # If no session ID exists, generate one but don't persist to DB until user chats/uploads
        if 'chatbot_session_id' not in session:
            session['chatbot_session_id'] = str(uuid.uuid4())
            user_logger.info(f"New local chat session started: {session['chatbot_session_id']}")
        
        # [NEW] Pre-fetch Sessions Server-Side
        initial_sessions = []
        try:
            proxy_url = f"{SERVER_PROXY_URL}/get_user_sessions"
            resp = http_session.get(proxy_url, params={'user_id': user_identifier}, timeout=2)
            
            if resp.status_code == 200:
                data = resp.json()
                initial_sessions = data.get('sessions', [])
            else:
                user_logger.warning(f"Backend returned status {resp.status_code} during pre-fetch.")
                
        except Exception as e:
            user_logger.warning(f"Server-side session pre-fetch failed: {e}")

        # [NEW] Active Session Identifier for Frontend
        active_session_id = session.get('chatbot_session_id')

        # [NEW] Device Detection for Separate Frontend
        ua = request.headers.get('User-Agent', '').lower()
        is_mobile = any(keyword in ua for keyword in ['mobile', 'android', 'iphone', 'ipad', 'ipod'])
        template_name = 'chatbot_mobile.html' if is_mobile else 'chatbot.html'

        # Pass the pre-fetched data directly to the template
        return render_template(template_name, 
                               initial_sessions=initial_sessions, 
                               active_session_id=active_session_id)
        
    except Exception as e:
        logger.error(f"Error in chatbot_page for user {user_identifier}: {str(e)}", exc_info=True)
        return jsonify({"error": "An error occurred while loading the chatbot page"}), 500


@chatbot_bp.route('/upload_report', methods=['POST'])
@login_required
def upload_report():
    """Handles manual file uploads by sending them to the central server proxy."""
    user_result_dir = get_user_result_dir_name(current_user)
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file part'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400

        logger.info(f"[*] Manual Report Upload: {file.filename} (User: {current_user.username})")
        llm_mode_param = map_llm_mode(request.form.get('llm_mode', 'gemini-2.5-flash'))

        ALLOWED_EXTENSIONS = {'.pdf', '.png', '.jpg', '.jpeg', '.log', '.txt', '.pcap', '.pcapng', '.yaml', '.json'}
        ext = os.path.splitext(file.filename)[1].lower()
        
        if file and ext in ALLOWED_EXTENSIONS:
            if file.content_length > MAX_FILE_SIZE_BYTES:
                return jsonify({'error': f'File size exceeds the limit of {MAX_FILE_SIZE_BYTES / (1024 * 1024)}MB.'}), 413

            try:
                # Read file into memory to proxy it
                files_to_send = {'file': (file.filename, file.read(), file.content_type)}
                
                # [FIXED] Force a new session for report uploads
                params = {
                    'llm_mode': llm_mode_param,
                    'user_id': user_identifier,
                    'session_id': None 
                }
                
                proxy_upload_url = f"{SERVER_PROXY_URL}/upload_report"
                
                user_logger.info(f"Sending file to server proxy ({llm_mode_param} mode)")
                
                # Send request using persistent session
                response = http_session.post(proxy_upload_url, files=files_to_send, params=params)
                response.raise_for_status()

                analysis_result = response.json()
                
                # Update session ID if backend provides one
                if 'session_id' in analysis_result:
                    session['chatbot_session_id'] = analysis_result['session_id'] 
                    user_logger.info(f"Stored session ID from server: {analysis_result['session_id']}")

                if "error" in analysis_result:
                    return jsonify(analysis_result), response.status_code
                
                return jsonify({'message': analysis_result.get('summary', 'Report uploaded and processed.')})
            
            except requests.exceptions.RequestException as e:
                user_logger.error(f"Error communicating with server proxy during upload: {e}", exc_info=True)
                return jsonify({'error': f'Error communicating with the central server: {str(e)}'}), 500
            except Exception as e:
                user_logger.error(f"An unexpected error occurred during upload: {e}", exc_info=True)
                return jsonify({'error': f'An unexpected error occurred: {str(e)}'}), 500

        return jsonify({'error': f'Invalid file format. Allowed: {", ".join(ALLOWED_EXTENSIONS)}'}), 400
    except Exception as e:
        user_logger.error(f"Error in upload_report: {str(e)}", exc_info=True)
        return jsonify({"error": "An error occurred while uploading the report"}), 500


def _prepare_chat_request():
    """Shared helper to extract and format chat request data for proxying."""
    if request.is_json:
        data = request.json
    else:
        # formData can contain both fields and files
        data = request.form
    
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_message = data.get('message')
    verbosity = data.get('verbosity', 'standard')
    is_incognito = data.get('is_incognito', False)
    # Convert 'true' strings from JS FormData if needed
    if isinstance(is_incognito, str):
        is_incognito = is_incognito.lower() == 'true'
        
    llm_mode = map_llm_mode(data.get('llm_mode', 'gemini-2.5-flash'))
    current_session_id = session.get('chatbot_session_id')

    raw_refs = data.get('context_refs')
    if isinstance(raw_refs, str):
        try:
            raw_refs = json.loads(raw_refs)
        except Exception:
            raw_refs = []
    context_refs = []
    if isinstance(raw_refs, list):
        for ref in raw_refs[:10]:
            if not isinstance(ref, dict):
                continue
            r_type = str(ref.get('type') or '').strip()[:32]
            r_id = str(ref.get('id') or '').strip()[:255]
            r_label = str(ref.get('label') or r_id).strip()[:160]
            if not r_type or not r_id:
                continue
            enriched = {'type': r_type, 'id': r_id, 'label': r_label}
            if r_type == 'scan':
                try:
                    scan_row = ScanLog.query.filter_by(id=int(r_id), user_id=current_user.id).first()
                    if scan_row:
                        enriched['tool_name'] = scan_row.tool_name
                        enriched['target'] = scan_row.target
                        enriched['status'] = scan_row.status
                        enriched['finding_count'] = scan_row.finding_count
                        enriched['scan_type'] = scan_row.scan_type
                        enriched['date'] = scan_row.start_time.strftime('%Y-%m-%d %H:%M') if scan_row.start_time else ''
                except Exception:
                    pass
            context_refs.append(enriched)

    payload = {
        'message': user_message,
        'session_id': current_session_id,
        'user_id': user_identifier,
        'verbosity': verbosity,
        'is_incognito': is_incognito,
        'llm_mode': llm_mode,
        'context_refs': context_refs
    }
    if data.get('parent_message_id') is not None and str(data.get('parent_message_id')).strip() != '':
        try:
            payload['parent_message_id'] = int(data.get('parent_message_id'))
        except Exception:
            pass
    if data.get('branch_mode'):
        payload['branch_mode'] = str(data.get('branch_mode'))

    files_to_send = []
    if request.files:
        # Support both 'files' and 'files[]' naming conventions
        file_list = request.files.getlist('files') or request.files.getlist('files[]')
        for f in file_list:
            files_to_send.append(('files', (f.filename, f.read(), f.content_type)))

    # Requests post multipart expects primitive values in `data=`
    if files_to_send and isinstance(payload.get('context_refs'), list):
        payload['context_refs'] = json.dumps(payload['context_refs'])

    return payload, files_to_send, user_identifier, current_session_id

@chatbot_bp.route('/chat', methods=['POST'])
@login_required
def chat_with_ai():
    """Standard (Blocking) Chat Endpoint Proxy."""
    try:
        payload, files, user_id, _ = _prepare_chat_request()
        user_logger = get_user_logger(user_id)
        
        logger.info(f"[*] AI Chat Request from {current_user.username} (Blocking)")
        
        proxy_chat_url = f"{SERVER_PROXY_URL}/chat"
        params = {'user_id': user_id}

        if files:
            # Multipart POST
            response = http_session.post(proxy_chat_url, data=payload, files=files, params=params)
        else:
            # JSON POST
            response = http_session.post(proxy_chat_url, json=payload, params=params)
            
        return proxy_json_response(response, user_logger)

    except Exception as e:
        logger.error(f"Error in chat_with_ai proxy: {e}", exc_info=True)
        return jsonify({'status': 'error', 'message': str(e)}), 500

@chatbot_bp.route('/chat_stream', methods=['POST'])
@login_required
def chat_with_ai_stream():
    """Proxies the streaming chat request to the backend with options."""
    try:
        payload, files, user_id, current_session_id = _prepare_chat_request()
        user_logger = get_user_logger(user_id)
        
        proxy_chat_url = f"{SERVER_PROXY_URL}/chat_stream"
        params = {'user_id': user_id}
        
        user_logger.info(f"Initiating stream for session {current_session_id}")
        
        if files:
            req = http_session.post(proxy_chat_url, data=payload, files=files, stream=True, params=params)
        else:
            req = http_session.post(proxy_chat_url, json=payload, stream=True, params=params)
        
        # Sync session ID from header if backend changed it (new session)
        new_sess_id = req.headers.get("X-Session-ID")
        if new_sess_id and new_sess_id != current_session_id:
             session['chatbot_session_id'] = new_sess_id

        def generate():
            try:
                for chunk in req.iter_content(chunk_size=None):
                    if chunk:
                        yield chunk
            except Exception as e:
                user_logger.error(f"Stream Proxy Error: {e}")
                yield b" [Connection Error during stream]"

        headers = {
            "X-Session-ID": new_sess_id or "",
            "X-Accel-Buffering": "no",
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive"
        }
        stream_mimetype = req.headers.get("content-type", "text/event-stream")
        return Response(stream_with_context(generate()), mimetype=stream_mimetype, headers=headers)

    except Exception as e:
        logger.error(f"Error in chat_with_ai_stream proxy: {e}", exc_info=True)
        return jsonify({'status': 'error', 'message': str(e)}), 500


@chatbot_bp.route('/scanner_analysis', methods=['POST'])
@login_required
def scanner_analysis_proxy():
    """
    Optimized PDF analysis: Sends the FILE PATH instead of the full BYTES.
    FastAPI will read the file directly from the local disk.
    """
    user_result_dir = get_user_result_dir_name(current_user)
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        data = request.get_json()
        scanner_type = data.get('scanner_type')
        target = data.get('target') # [NEW]
        llm_mode = map_llm_mode(data.get('llm_mode', 'gemini-2.5-flash'))
        # [NEW] Allow caller to decide if a fresh session is needed
        force_new_session = data.get('force_new_session', False)

        if not scanner_type:
            return jsonify({'error': 'Missing scanner type'}), 400

        # Dynamically resolve the absolute PDF path (handling target specificity)
        pdf_path = get_user_pdf_path(scanner_type, target=target)

        if not pdf_path:
             return jsonify({'error': 'Invalid scanner type provided.'}), 400

        if not os.path.exists(pdf_path):
            return jsonify({'error': f'PDF report for {scanner_type} not found. Please run a scan first.'}), 404
        
        # Optimization: We only send the path string, not the file content
        # [FIXED] We only force a new session if force_new_session is True (e.g. from scanner pages)
        current_session_id = None if force_new_session else session.get('chatbot_session_id')

        params = {
            'llm_mode': llm_mode,
            'user_id': user_identifier,
            'file_path': pdf_path, # Send the path to backend
            'session_id': current_session_id,
            'background': 'false' # Ensure synchronous response
        }
        
        proxy_upload_url = f"{SERVER_PROXY_URL}/upload_report"
        
        user_logger.info(f"Sending {scanner_type} path-based analysis request to backend (Target: {target})")
        
        # Use session and send without multipart files
        response = http_session.post(proxy_upload_url, params=params)
        response.raise_for_status()

        analysis_result = response.json()
        
        if 'session_id' in analysis_result:
            session['chatbot_session_id'] = analysis_result['session_id'] 
            user_logger.info(f"Stored session ID from server: {analysis_result['session_id']}")

        return jsonify({
            'status': 'success',
            'summary': analysis_result.get('summary', 'Report processed via shared storage.'),
            'llm_mode': llm_mode,
            'session_id': session.get('chatbot_session_id'),
            'findings': analysis_result.get('findings') or [],
            'scan_diff': analysis_result.get('scan_diff')
        })

    except requests.exceptions.RequestException as e:
        user_logger.error(f"Error communicating with server proxy during scanner analysis: {e}", exc_info=True)
        return jsonify({'error': f'Error communicating with the central server: {str(e)}'}), 500
    except Exception as e:
        user_logger.error(f"An unexpected error occurred during scanner analysis: {e}", exc_info=True)
        return jsonify({'error': f'An unexpected error occurred: {str(e)}'}), 500


@chatbot_bp.route('/clear_history', methods=['POST'])
@login_required
def clear_history_proxy():
    """
    Wipes the chat history for the active session but keeps the report context.
    """
    user_result_dir = get_user_result_dir_name(current_user)
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        session_id = session.get('chatbot_session_id')
        if not session_id:
             return jsonify({'error': 'No active session'}), 400

        proxy_url = f"{SERVER_PROXY_URL}/clear_history"
        params = {'user_id': user_identifier}
        response = http_session.post(proxy_url, json={'session_id': session_id}, params=params)
        return proxy_json_response(response, user_logger)
    except Exception as e:
        user_logger.error(f"Error in clear_history: {e}")
        return jsonify({'error': str(e)}), 500


@chatbot_bp.route('/clear_memory', methods=['POST'])
@login_required
def clear_memory_proxy():
    """
    Wipes the agentic long-term memory (Rules & Facts) for the current user.
    """
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        proxy_url = f"{SERVER_PROXY_URL}/clear_memory"
        # The FastAPI endpoint expects a JSON payload with user_id
        payload = {'user_id': user_identifier}
        response = http_session.post(proxy_url, json=payload, timeout=10)
        return proxy_json_response(response, user_logger)
    except Exception as e:
        user_logger.error(f"Error in clear_memory: {e}")
        return jsonify({'error': str(e)}), 500


@chatbot_bp.route('/delete_all_sessions', methods=['POST'])
@login_required
def delete_all_sessions_proxy():
    """
    Master Reset: Deletes EVERYTHING for the current user.
    """
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        proxy_url = f"{SERVER_PROXY_URL}/delete_all_sessions"
        params = {'user_id': user_identifier}
        response = http_session.post(proxy_url, json={'user_id': user_identifier}, params=params)
        
        # Clear local session
        session.pop('chatbot_session_id', None)
        
        return proxy_json_response(response, user_logger)
    except Exception as e:
        user_logger.error(f"Error in delete_all_sessions: {e}")
        return jsonify({'error': str(e)}), 500


@chatbot_bp.route('/clear_chat', methods=['POST'])
@login_required
def clear_chat():
    """
    Legacy endpoint: clears the ACTIVE session.
    """
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        session_id = session.get('chatbot_session_id')
        if not session_id:
            return jsonify({'status': 'success', 'message': 'No active session to clear.'})

        proxy_clear_url = f"{SERVER_PROXY_URL}/delete_session"
        params = {'user_id': user_identifier}
        
        payload = {
            'session_id': session_id
        }
        
        try:
            response = http_session.post(proxy_clear_url, json=payload, params=params, timeout=10)
            return proxy_json_response(response, user_logger)
            
        except requests.exceptions.RequestException as e:
            user_logger.error(f"Error clearing chat via server proxy for session {session_id}: {e}")
            session.pop('chatbot_session_id', None) 
            return jsonify({'status': 'error', 'message': f'Failed to communicate with the backend service.'}), 500

    except Exception as e:
        user_logger.error(f"An unexpected error occurred in clear_chat: {str(e)}", exc_info=True)
        return jsonify({'status': 'error', 'message': 'An unexpected server error occurred.'}), 500
    
    
@chatbot_bp.route('/execute_action', methods=['POST'])
@login_required
def execute_action():
    """
    Executes a security scan based on an AI-triggered action.
    Maps tool names to the internal Flask scanner endpoints.
    """
    user_result_dir = get_user_result_dir_name(current_user)
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    
    try:
        data = request.json
        tool = data.get('tool')
        params = data.get('parameters', {})
        action_id = data.get('action_id')
        
        if not tool:
            return jsonify({'error': 'No tool specified'}), 400

        user_logger.info(f"AI Action Execution requested: {tool} with params {params}")

        # Mapping of AI tool names to local Flask endpoints
        # We use absolute URLs via request.host_url to call our own blueprints
        base_url = request.host_url.rstrip('/')
        
        action_map = {
            'nmap_scan': {
                'url': f"{base_url}/network_scanner/scan",
                'stream_url': f"{base_url}/network_scanner/log_stream",
                'payload': {
                    'target_ip': params.get('target_ip'),
                    'scan_type': params.get('scan_type', 'default'),
                    'protocol_type': params.get('protocol_type', 'TCP'),
                    'timing': params.get('timing', 4)
                }
            },
            'zap_scan': {
                'url': f"{base_url}/zap_scanner/scan",
                'stream_url': f"{base_url}/zap_scanner/log_stream",
                'payload': {
                    'target_url': params.get('target_url'),
                    'scan_mode': params.get('scan_mode', 'Quick Scan'),
                    'use_ajax': params.get('use_ajax', False),
                    'auth_config': params.get('auth_config')
                }
            },
            'ssl_scan': {
                'url': f"{base_url}/ssl_scanner/scan",
                'stream_url': f"{base_url}/ssl_scanner/log_stream",
                'payload': {
                    'target_host': params.get('target_host')
                }
            },
            'sql_injection_scan': {
                'url': f"{base_url}/sql_scanner/scan",
                'stream_url': f"{base_url}/sql_scanner/log_stream",
                'payload': {
                    'target_url': params.get('target_url'),
                    'scan_mode': params.get('scan_mode', 'quick'),
                    'risk_level': params.get('risk_level', '3'),
                    'scan_level': params.get('scan_level', '3'),
                    'check_waf': params.get('check_waf', False)
                }
            },
            'packet_sniffer': {
                'url': f"{base_url}/packet_sniffer/start_capture",
                'stream_url': f"{base_url}/packet_sniffer/log_stream",
                'payload': {
                    'target_ip': params.get('target_ip'),
                    'duration': params.get('duration', 30),
                    'max_packets': params.get('max_packets', 50)
                }
            },
            'api_security_scan': {
                'url': f"{base_url}/api_scanner/scan",
                'stream_url': f"{base_url}/api_scanner/log_stream",
                'payload': {
                    'target_url': params.get('target_url'),
                    'definition_url': params.get('definition_url'),
                    'auth_token': params.get('auth_token')
                }
            },
            'killchain_audit': {
                'url': f"{base_url}/killchain/dispatch",
                'stream_url': f"{base_url}/killchain/log_stream",
                'payload': {
                    'target': params.get('target'),
                    'profile': params.get('profile', 'Full Scan'),
                    'aggression': params.get('aggression', 'Normal')
                }
            },
            'semgrep_sast_scan': {
                'url': f"{base_url}/semgrep_scanner/scan",
                'stream_url': f"{base_url}/semgrep_scanner/log_stream",
                'payload': {
                    'git_url': params.get('git_url')
                }
            }
        }

        if tool not in action_map:
            return jsonify({'error': f"Unsupported tool: {tool}"}), 400

        config = action_map[tool]
        
        # Security: Forward the session cookie so the sub-request is authenticated as the same user
        cookies = request.cookies
        
        # Avoid routing via external ngrok URLs for server-to-server call.
        # Ensure it hits the Flask app on port 5100.
        flask_local_base = "http://127.0.0.1:5100"
        internal_url = config['url'].replace(base_url, flask_local_base)
        
        user_logger.info(f"Triggering scanner: {internal_url} for user {current_user.username}")
        
        # Trigger the scan as a separate POST request
        # We don't wait for the scan to finish (they are already threaded in their bps)
        try:
            if action_id:
                config['payload']['action_id'] = action_id
                
            # Note: We use verify=False if using self-signed certs in dev, but usually not needed for localhost
            resp = requests.post(
                internal_url, 
                json=config['payload'], 
                cookies=cookies,
                headers={'X-CSRFToken': request.headers.get('X-CSRFToken')}, # Pass CSRF if needed
                timeout=5,
                proxies={"http": None, "https": None}
            )
            
            # If the scanner returned an error immediately (e.g. invalid IP)
            if resp.status_code >= 400:
                error_data = resp.json() if resp.headers.get('Content-Type') == 'application/json' else {'message': resp.text}
                return jsonify({
                    'status': 'error',
                    'message': f"Scanner Error: {error_data.get('message', 'Unknown failure')}"
                }), resp.status_code

            return jsonify({
                'status': 'success',
                'tool': tool,
                'stream_url': config.get('stream_url'),
                'message': f"Successfully initiated {tool.replace('_', ' ').title()}.",
                'scanner_response': resp.json()
            })

        except requests.exceptions.RequestException as e:
            user_logger.error(f"Error calling internal scanner {tool}: {e}")
            return jsonify({'status': 'error', 'message': f"Internal communication error: {str(e)}"}), 500

    except Exception as e:
        user_logger.error(f"Error in execute_action: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500

@chatbot_bp.route('/execute_schedule', methods=['POST'])
@login_required
def execute_schedule():
    """
    Schedules a security mission based on AI-triggered parameters.
    Creates or updates a 'Global AI Orchestration' profile.
    """
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    
    try:
        data = request.json
        tool_name = data.get('tool_name')
        target_val = data.get('target')
        tool_params = data.get('tool_parameters', {})
        schedule_type = data.get('schedule_type')
        
        if not tool_name or not target_val or not schedule_type:
            return jsonify({'status': 'error', 'message': 'Missing required scheduling parameters.'}), 400

        user_logger.info(f"AI Scheduling requested: {tool_name} on {target_val} ({schedule_type})")

        # 1. Map Tool Name
        mapping = {
            'nmap_scan': 'nmap', 'zap_scan': 'zap', 'ssl_scan': 'ssl',
            'sql_injection_scan': 'sql', 'packet_sniffer': 'sniffer',
            'semgrep_sast_scan': 'semgrep', 'api_security_scan': 'api',
            'killchain_audit': 'killchain'
        }
        module_id = mapping.get(tool_name)
        if not module_id:
            return jsonify({'status': 'error', 'message': f'Unsupported tool for scheduling: {tool_name}'}), 400

        # 2. Find or Create AI Profile
        profile_name = "Global AI Orchestration"
        profile = ScanProfile.query.filter_by(user_id=current_user.id, name=profile_name).first()
        if not profile:
            profile = ScanProfile(
                user_id=current_user.id,
                name=profile_name,
                description="Missions orchestrated via AI Analyst."
            )
            db.session.add(profile)
            db.session.commit()
            user_logger.info(f"Created new AI profile: {profile_name}")

        # 3. Add/Update Config for this module in the profile
        # For simplicity, we create a new config for each scheduled request to allow different params
        config = ProfileScanConfig(
            profile_id=profile.id,
            module=module_id,
            config_json=json.dumps(tool_params),
            display_label=f"AI: {tool_name.replace('_', ' ').title()}"
        )
        db.session.add(config)
        
        # 4. Add/Update Target
        target = ProfileTarget.query.filter_by(profile_id=profile.id, target_url=target_val).first()
        if not target:
            target = ProfileTarget(
                profile_id=profile.id,
                target_url=target_val
            )
            db.session.add(target)
        
        db.session.commit()

        # 5. Create the Job
        # Handle datetime conversion for once/one-shot
        one_shot_at = None
        if schedule_type == 'once' and data.get('one_shot_at'):
            try:
                one_shot_at = datetime.fromisoformat(data['one_shot_at'])
            except (ValueError, TypeError):
                user_logger.warning(f"Invalid datetime format: {data['one_shot_at']}")

        job = ScheduledScanJob(
            profile_id=profile.id,
            schedule_type=schedule_type,
            cron_hour=data.get('hour', 0),
            cron_minute=data.get('minute', 0),
            cron_day_of_week=data.get('day_of_week'),
            cron_day_of_month=str(data.get('day_of_month', '')),
            interval_minutes=data.get('interval_minutes'),
            one_shot_at=one_shot_at,
            is_enabled=True,
            send_report_email=True
        )
        db.session.add(job)
        db.session.commit()

        # 6. Register with APScheduler
        aps_id = scheduler_service.register_job(job)
        if aps_id:
            job.apscheduler_job_id = aps_id
            db.session.commit()
            user_logger.info(f"Registered job {aps_id} with APScheduler.")

        return jsonify({
            'status': 'success',
            'message': f"Mission scheduled successfully for {target_val}.",
            'job_id': job.id,
            'schedule': schedule_type,
            'next_run': job.next_run_at.isoformat() if job.next_run_at else None
        })

    except Exception as e:
        user_logger.error(f"Error in execute_schedule: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500

@chatbot_bp.route('/get_action_status', methods=['GET'])
@login_required
def get_action_status():
    """
    Returns the real-time status of a scan based on its Chatbot action_id.
    """
    action_id = request.args.get('action_id')
    if not action_id:
        return jsonify({"status": "error", "message": "Missing action_id"}), 400
        
    try:
        from Services import scan_logger
        scan = scan_logger.get_scan_log_by_correlation_id(action_id)
        
        if not scan:
            return jsonify({"status": "not_found", "message": "Scan not found for this action_id"}), 404
            
        tool_stream_map = {
            'Nmap': '/network_scanner/log_stream',
            'ZAP': '/zap_scanner/log_stream',
            'SSLScan': '/ssl_scanner/log_stream',
            'SQLMap': '/sql_scanner/log_stream',
            'Sniffer': '/packet_sniffer/log_stream',
            'Semgrep SAST': '/semgrep_scanner/log_stream',
            'API': '/api_scanner/log_stream',
            'Kill Chain': '/killchain/log_stream'
        }
            
        return jsonify({
            "status": "success",
            "scan_status": scan.status, # Running, Completed, Failed
            "tool": scan.tool_name,
            "stream_url": tool_stream_map.get(scan.tool_name)
        })
    except Exception as e:
        logger.error(f"Error getting action status: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500

@chatbot_bp.route('/get_history', methods=['GET'])
@login_required
def get_chat_history_proxy():
    """
    Proxies the history fetch request to the backend.
    """
    user_result_dir = get_user_result_dir_name(current_user)
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        session_id = request.args.get('session_id') or session.get('chatbot_session_id')
        
        if not session_id:
            return jsonify({'chat_history': [], 'session_metadata': None})

        proxy_url = f"{SERVER_PROXY_URL}/get_history"
        params = {
            'user_id': user_identifier, 
            'session_id': session_id
        }
        
        try:
            response = http_session.get(proxy_url, params=params, timeout=5)
            # We handle 404/sync inside the proxy helper
            # But get_history needs extra logic for active scans
            if response.status_code != 200:
                return proxy_json_response(response, user_logger)
                
            history_data = response.json()
            
            # Inject active scan status
            history_data['active_scans'] = get_all_active_scans(user_identifier)
            
            return jsonify(history_data)
        except requests.exceptions.RequestException as e:
            user_logger.warning(f"Could not fetch history from backend: {e}")
            return jsonify({'chat_history': [], 'session_metadata': None})

    except Exception as e:
        user_logger.error(f"Error in get_chat_history_proxy: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500
    
    
@chatbot_bp.route('/get_sessions', methods=['GET'])
@login_required
def get_sessions_proxy():
    """Proxies the request to get all user sessions."""
    try:
        user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
        proxy_url = f"{SERVER_PROXY_URL}/get_user_sessions"
        params = {'user_id': user_identifier}
        
        response = http_session.get(proxy_url, params=params, timeout=5)
        return proxy_json_response(response)
    except Exception as e:
        return jsonify({'sessions': []})

@chatbot_bp.route('/switch_session', methods=['POST'])
@login_required
def switch_session():
    """Updates the Flask session to point to a specific past session ID or clears it."""
    try:
        data = request.json
        
        # Check if the key exists in the payload
        if 'session_id' in data:
            new_session_id = data.get('session_id')
            
            if new_session_id:
                # Switch to a specific history item
                session['chatbot_session_id'] = new_session_id
            else:
                # Logic for "New Chat" (Received null) -> Clear the cookie
                # This forces chatbot_page to generate a fresh UUID on reload
                session.pop('chatbot_session_id', None)
                
            return jsonify({'success': True})
            
        return jsonify({'success': False, 'message': 'No session_id provided'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@chatbot_bp.route('/session/<session_id>/graph', methods=['GET'])
@login_required
def get_session_graph_proxy(session_id):
    """Proxies the request to fetch the interactive topology graph."""
    user_result_dir = get_user_result_dir_name(current_user)
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        proxy_url = f"{SERVER_PROXY_URL}/chatbot/session/{session_id}/graph"
        params = {'user_id': user_identifier}
        response = http_session.get(proxy_url, params=params, timeout=5)
        return proxy_json_response(response, user_logger)
            
    except requests.exceptions.RequestException as e:
        user_logger.error(f"Error fetching graph proxy: {e}")
        return jsonify({'success': False, 'message': 'Failed to connect to backend service.'}), 500
    except Exception as e:
        user_logger.error(f"Unexpected error in graph proxy: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

# =======================================================================
# NEW ROUTES FOR PIN, RENAME, DELETE
# =======================================================================

@chatbot_bp.route('/delete_session', methods=['POST'])
@login_required
def delete_session_proxy():
    """
    Proxies the request to delete a SPECIFIC session (not necessarily the active one).
    """
    user_result_dir = get_user_result_dir_name(current_user)
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        data = request.json
        target_session_id = data.get('session_id')
        
        if not target_session_id:
             return jsonify({'error': 'Missing session_id'}), 400

        proxy_url = f"{SERVER_PROXY_URL}/delete_session"
        params = {'user_id': user_identifier}
        response = http_session.post(proxy_url, json={'session_id': target_session_id}, params=params)
        
        # If the deleted session was the currently active one, clear the cookie
        if session.get('chatbot_session_id') == target_session_id:
            session.pop('chatbot_session_id', None)
            
        return proxy_json_response(response, user_logger)
    except Exception as e:
        user_logger.error(f"Error deleting session: {e}")
        return jsonify({'error': str(e)}), 500


@chatbot_bp.route('/rename_session', methods=['POST'])
@login_required
def rename_session_proxy():
    """
    Proxies the request to rename a session.
    """
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        data = request.json
        # Expects: { session_id: "...", new_title: "..." }
        proxy_url = f"{SERVER_PROXY_URL}/rename_session"
        params = {'user_id': user_identifier}
        response = http_session.post(proxy_url, json=data, params=params)
        return proxy_json_response(response, user_logger)
    except Exception as e:
         return jsonify({'error': str(e)}), 500


@chatbot_bp.route('/toggle_pin', methods=['POST'])
@login_required
def toggle_pin_proxy():
    """
    Proxies the request to pin/unpin a session.
    """
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        data = request.json
        # Expects: { session_id: "...", is_pinned: boolean }
        proxy_url = f"{SERVER_PROXY_URL}/toggle_pin"
        params = {'user_id': user_identifier}
        response = http_session.post(proxy_url, json=data, params=params)
        return proxy_json_response(response, user_logger)
    except Exception as e:
         return jsonify({'error': str(e)}), 500

@chatbot_bp.route('/submit_feedback', methods=['POST'])
@login_required
def submit_feedback():
    """
    Handles Like/Dislike feedback for AI responses.
    Proxies to the backend if an endpoint exists, or simply logs it.
    """
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        data = request.json
        session_id = data.get('session_id')
        is_helpful = data.get('is_helpful')
        
        user_logger.info(f"[*] User Feedback: Session {session_id} | Helpful: {is_helpful}")
        
        # Proxy to FastAPI backend
        proxy_url = f"{SERVER_PROXY_URL}/submit_feedback"
        params = {'user_id': user_identifier}
        try:
            resp = http_session.post(proxy_url, json=data, timeout=3, params=params)
            return proxy_json_response(resp, user_logger)
        except Exception:
            # If backend doesn't have this yet, just return success since we logged it
            return jsonify({'success': True, 'message': 'Feedback received.'})
            
    except Exception as e:
        user_logger.error(f"Error in submit_feedback: {e}")
        return jsonify({'error': str(e)}), 500


@chatbot_bp.route('/log_scan_authorization', methods=['POST'])
@login_required
def log_scan_authorization():
    """
    Phase 3.3: Records analyst authorization confirmations for intrusive scan launches.
    Logs to the user audit log and appends a structured JSONL entry under .results/<user>/.
    """
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    try:
        data = request.get_json(silent=True) or {}
        tool = str(data.get('tool') or '').strip()[:64]
        target = str(data.get('target') or '').strip()[:255]
        profile = str(data.get('profile') or '').strip()[:64]
        allowlisted = bool(data.get('allowlisted', False))
        confirmed = bool(data.get('confirmed', False))

        if not tool or not target or not confirmed:
            return jsonify({'error': 'tool, target, and confirmed=true are required'}), 400

        record = {
            'user_id': current_user.id,
            'username': current_user.username,
            'tool': tool,
            'target': target,
            'profile': profile,
            'allowlisted': allowlisted,
            'confirmed': confirmed,
            'timestamp': get_now_ist_str(),
            'remote_addr': request.remote_addr
        }
        user_logger.info(
            f"[AUTH_AUDIT] User={current_user.username}({current_user.id}) Tool={tool} "
            f"Target={target} Profile={profile or '-'} Allowlisted={allowlisted}"
        )

        try:
            audit_dir = Path('.results') / user_identifier
            audit_dir.mkdir(parents=True, exist_ok=True)
            audit_file = audit_dir / 'scan_authorizations.jsonl'
            with audit_file.open('a', encoding='utf-8') as f:
                f.write(json.dumps(record) + '\n')
        except Exception as disk_err:
            user_logger.warning(f"[AUTH_AUDIT] Could not write JSONL audit file: {disk_err}")

        return jsonify({'success': True, 'logged_at': record['timestamp']}), 200
    except Exception as e:
        user_logger.error(f"Error in log_scan_authorization: {e}")
        return jsonify({'error': str(e)}), 500


@chatbot_bp.route('/get_mentions_context', methods=['GET'])
@login_required
def get_mentions_context():
    """
    Phase 4.3 & 4.4: Returns real targets, recent scans, and saved reports for
    the `@` mention picker and `Ctrl/Cmd+K` global command palette.
    """
    try:
        recent_scans = (
            ScanLog.query.filter_by(user_id=current_user.id)
            .order_by(ScanLog.start_time.desc())
            .limit(12)
            .all()
        )
        scans = []
        seen_targets = set()
        targets = []

        for s in recent_scans:
            date_str = s.start_time.strftime('%Y-%m-%d') if s.start_time else ''
            scans.append({
                'type': 'scan',
                'id': str(s.id),
                'label': f"{s.tool_name} · {s.target or 'target'} ({date_str or s.status})",
                'tool_name': s.tool_name,
                'target': s.target or '',
                'status': s.status or '',
                'finding_count': s.finding_count or 0,
                'date': date_str
            })
            if s.target and s.target not in seen_targets:
                seen_targets.add(s.target)
                targets.append({
                    'type': 'target',
                    'id': s.target,
                    'label': s.target
                })

        reports = []
        try:
            results_root = Path(report_manager.get_user_results_dir(current_user))
            if results_root.exists():
                pdfs = sorted(results_root.rglob('*.pdf'), key=lambda p: p.stat().st_mtime, reverse=True)[:10]
                for pdf in pdfs:
                    rel_id = str(pdf.relative_to(results_root))
                    reports.append({
                        'type': 'report',
                        'id': rel_id,
                        'label': pdf.name,
                        'scanner': pdf.parent.name
                    })
        except Exception:
            pass

        return jsonify({
            'targets': targets,
            'scans': scans,
            'reports': reports
        }), 200
    except Exception as e:
        logger.error(f"Error building mentions context: {e}")
        return jsonify({'targets': [], 'scans': [], 'reports': []}), 200


@chatbot_bp.route('/get_welcome_context', methods=['GET'])
@login_required
def get_welcome_context():
    """
    Phase 6.5: Context-aware welcome screen starters driven by recent ScanLog runs
    and overnight ScheduledScanJob activity. Returns up to 4 live starters.
    """
    try:
        starters = []
        recent_scans = (
            ScanLog.query.filter_by(user_id=current_user.id)
            .order_by(ScanLog.start_time.desc())
            .limit(10)
            .all()
        )
        user_profiles = ScanProfile.query.filter_by(user_id=current_user.id).all()
        profile_ids = [p.id for p in user_profiles]
        scheduled_ran = []
        if profile_ids:
            scheduled_ran = (
                ScheduledScanJob.query.filter(
                    ScheduledScanJob.profile_id.in_(profile_ids),
                    ScheduledScanJob.last_run_at.isnot(None)
                ).all()
            )

        if scheduled_ran:
            starters.append({
                'title': f"{len(scheduled_ran)} scheduled scan{'s' if len(scheduled_ran) != 1 else ''} active",
                'desc': "Review findings from recent automated runs and check regressions.",
                'icon': 'event_repeat',
                'badge': 'Scheduled',
                'prompt': 'Summarize findings and regressions from my most recent scheduled security scans.'
            })

        high_scan = next((s for s in recent_scans if (s.finding_count or 0) > 0), None)
        if high_scan:
            starters.append({
                'title': f"{high_scan.finding_count} findings on {high_scan.target or 'target'}",
                'desc': f"From latest {high_scan.tool_name} ({high_scan.status}) — inspect fixes & severity.",
                'icon': 'warning',
                'badge': high_scan.tool_name,
                'prompt': f"Analyze the {high_scan.finding_count} findings from my {high_scan.tool_name} scan on {high_scan.target} and prioritize fixes."
            })

        if recent_scans:
            latest = recent_scans[0]
            starters.append({
                'title': f"Resume {latest.tool_name} on {latest.target or 'target'}",
                'desc': f"Re-check {latest.target or 'last target'} or compare against previous baseline.",
                'icon': 'radar',
                'badge': latest.status or 'Recent',
                'prompt': f"Summarize the latest {latest.tool_name} scan on {latest.target} and suggest next checks."
            })

        return jsonify({'starters': starters[:4]}), 200
    except Exception as e:
        logger.error(f"Error building welcome context: {e}")
        return jsonify({'starters': []}), 200


@chatbot_bp.route('/get_raw_output', methods=['GET'])
@login_required
def get_raw_output():
    """
    Phase 6.2: Fetches raw scan log/output on demand for the Inspector Raw Output tab,
    strictly scoped to `current_user.id` and `.results/<user>`.
    """
    raw_ref = (request.args.get('raw_ref') or '').strip()
    if not raw_ref:
        return jsonify({'error': 'raw_ref required'}), 400

    try:
        results_root = Path(report_manager.get_user_results_dir(current_user)).resolve()
        if raw_ref.startswith('scanlog:'):
            scan_id = int(raw_ref.split(':', 1)[1])
            scan_row = ScanLog.query.filter_by(id=scan_id, user_id=current_user.id).first()
            if not scan_row:
                return jsonify({'error': 'Scan not found'}), 404
            content = (
                f"Tool: {scan_row.tool_name}\n"
                f"Target: {scan_row.target}\n"
                f"Type: {scan_row.scan_type}\n"
                f"Status: {scan_row.status}\n"
                f"Started: {scan_row.start_time}\n"
                f"Findings: {scan_row.finding_count}\n"
            )
            return jsonify({'raw_ref': raw_ref, 'title': f"{scan_row.tool_name} #{scan_row.id}", 'content': content}), 200

        # Check matching log/txt/json/xml files under .results/<user> safely
        if results_root.exists():
            parts = raw_ref.split(':')
            target_hint = parts[-1].lower()
            candidates = []
            for ext in ('*.log', '*.txt', '*.json', '*.xml'):
                candidates.extend(results_root.rglob(ext))
            candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            for cand in candidates:
                resolved = cand.resolve()
                if not str(resolved).startswith(str(results_root)):
                    continue
                if target_hint in resolved.name.lower() or len(parts) <= 1:
                    text = resolved.read_text(encoding='utf-8', errors='replace')[:24000]
                    return jsonify({'raw_ref': raw_ref, 'title': resolved.name, 'content': text}), 200

        return jsonify({
            'raw_ref': raw_ref,
            'title': raw_ref,
            'content': f"No raw output file cached for reference '{raw_ref}'. Run a new scan or download the full PDF report from the scanner module."
        }), 200
    except Exception as e:
        logger.error(f"Error fetching raw output for {raw_ref}: {e}")
        return jsonify({'error': str(e)}), 500


@chatbot_bp.route('/entity_lookup', methods=['GET'])
@login_required
def entity_lookup():
    """
    Phase 6.3: Resolves CVE/CWE (via FastAPI KB) or IP/domain (via user's ScanLog)
    for interactive hover/focus entity cards.
    """
    entity = (request.args.get('entity') or '').strip()
    if not entity:
        return jsonify({'found': False}), 400

    upper = entity.upper()
    if upper.startswith('CVE-') or upper.startswith('CWE-'):
        try:
            resp = http_session.get(f"{SERVER_PROXY_URL}/lookup_entity", params={'entity': upper}, timeout=3)
            if resp.status_code == 200:
                data = resp.json()
                return jsonify({
                    'found': bool(data.get('success')),
                    'entity': upper,
                    'kind': data.get('kind', 'cve'),
                    'summary': data.get('summary', '')
                }), 200
        except Exception:
            pass
        return jsonify({'found': False, 'entity': upper, 'kind': 'cve', 'summary': 'Local KB lookup unavailable.'}), 200

    # IP / Domain lookup against user's ScanLog
    latest = (
        ScanLog.query.filter(
            ScanLog.user_id == current_user.id,
            ScanLog.target.ilike(f"%{entity}%")
        )
        .order_by(ScanLog.start_time.desc())
        .first()
    )
    if latest:
        dt = latest.start_time.strftime('%Y-%m-%d %H:%M') if latest.start_time else 'N/A'
        return jsonify({
            'found': True,
            'entity': entity,
            'kind': 'asset',
            'summary': f"Last scan: {latest.tool_name} ({latest.status}) on {dt} · {latest.finding_count or 0} findings."
        }), 200
    return jsonify({'found': False, 'entity': entity, 'kind': 'asset', 'summary': 'No prior scans logged for this target.'}), 200


@chatbot_bp.route('/finding_action', methods=['POST'])
@login_required
def finding_action():
    """Phase 6.1: Logs analyst triage action on a finding card (ignore / fix / ticket)."""
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    data = request.get_json(silent=True) or {}
    finding_id = str(data.get('finding_id') or '').strip()[:64]
    action = str(data.get('action') or '').strip()[:32]
    title = str(data.get('title') or '').strip()[:200]
    if not finding_id or not action:
        return jsonify({'error': 'finding_id and action required'}), 400
    user_logger.info(f"[FINDING_TRIAGE] User={current_user.username} Action={action} Finding={finding_id} Title={title}")
    return jsonify({'success': True, 'finding_id': finding_id, 'action': action}), 200


@chatbot_bp.route('/switch_branch', methods=['POST'])
@login_required
def switch_branch_proxy():
    """Phase 7.1: Switches active conversation branch and returns restored branch history."""
    data = request.get_json(silent=True) or {}
    sid = data.get('session_id') or session.get('chatbot_session_id')
    msg_id = data.get('message_id') if data.get('message_id') is not None else data.get('target_message_id')
    if not sid or msg_id is None:
        return jsonify({'error': 'session_id and message_id required'}), 400
    try:
        resp = http_session.post(
            f"{SERVER_PROXY_URL}/switch_branch",
            json={'session_id': sid, 'message_id': int(msg_id)},
            timeout=5
        )
        return jsonify(resp.json()), resp.status_code
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@chatbot_bp.route('/export_pdf', methods=['POST'])
@login_required
def export_pdf_report():
    """Phase 7.3: Generates a PDF (or clean HTML fallback if WeasyPrint unavailable) of chat/scan output."""
    from markupsafe import escape
    data = request.get_json(silent=True) or {}
    title = str(data.get('title') or 'NetShield AI Analysis Export').strip()[:120]
    markdown_body = str(data.get('markdown') or '').strip()
    if not markdown_body and isinstance(data.get('messages'), list):
        formatted_msgs = []
        for m in data['messages']:
            if not isinstance(m, dict):
                continue
            role = str(m.get('role') or 'assistant').upper()
            content = str(m.get('content') or '').strip()
            if content:
                formatted_msgs.append(f"[{role}]\n{content}")
        markdown_body = "\n\n---\n\n".join(formatted_msgs)
    if not markdown_body.strip():
        return jsonify({'error': 'No content provided for export'}), 400

    html_doc = (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{escape(title)}</title>"
        "<style>body{font-family:Inter,Arial,sans-serif;padding:32px;color:#0f172a;line-height:1.6;max-width:820px;margin:auto;}"
        "h1{font-size:20px;border-bottom:1px solid #cbd5e1;padding-bottom:8px;}"
        "pre{background:#f1f5f9;padding:16px;border-radius:8px;white-space:pre-wrap;font-family:monospace;font-size:12px;}"
        ".meta{color:#64748b;font-size:12px;margin-bottom:20px;}</style></head>"
        f"<body><h1>{escape(title)}</h1>"
        f"<div class='meta'>Analyst: {escape(current_user.username)} | Exported: {escape(get_now_ist_str())}</div>"
        f"<pre>{escape(markdown_body)}</pre></body></html>"
    )

    try:
        import weasyprint
        pdf_bytes = weasyprint.HTML(string=html_doc).write_pdf()
        return Response(
            pdf_bytes,
            mimetype='application/pdf',
            headers={'Content-Disposition': 'attachment; filename="netshield_analysis.pdf"'}
        )
    except Exception:
        return Response(
            html_doc.encode('utf-8'),
            mimetype='text/html; charset=utf-8',
            headers={'Content-Disposition': 'attachment; filename="netshield_analysis.html"'}
        )


@chatbot_bp.route('/create_share_link', methods=['POST'])
@login_required
def create_share_link_proxy():
    """Phase 7.3: Creates an expiring read-only snapshot link for sharing."""
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    data = request.get_json(silent=True) or {}
    sid = data.get('session_id') or session.get('chatbot_session_id')
    if not sid:
        return jsonify({'error': 'No active session to share'}), 400
    try:
        resp = http_session.post(
            f"{SERVER_PROXY_URL}/create_share_link",
            json={'session_id': sid, 'user_id': user_identifier, 'ttl_hours': int(data.get('ttl_hours') or data.get('expires_hours') or 24)},
            timeout=5
        )
        if resp.status_code != 200:
            return jsonify(resp.json()), resp.status_code
        payload = resp.json()
        token = payload.get('token')
        share_url = f"/chatbot/shared/{token}"
        return jsonify({'success': True, 'share_url': share_url, 'expires_at': payload.get('expires_at')}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@chatbot_bp.route('/shared/<token>', methods=['GET'])
def view_shared_session(token):
    """Phase 7.3: Read-only HTML snapshot viewer for expiring shared links."""
    from markupsafe import escape
    try:
        resp = http_session.get(f"{SERVER_PROXY_URL}/shared_link/{token}", timeout=5)
        if resp.status_code == 410:
            return Response("<h3>Shared analysis link has expired.</h3>", status=410, mimetype='text/html')
        if resp.status_code != 200:
            return Response("<h3>Shared analysis link not found.</h3>", status=404, mimetype='text/html')
        data = resp.json()
        blocks = []
        for m in data.get('messages', []):
            role = escape(str(m.get('role', 'assistant')).upper())
            content = escape(str(m.get('content', '')))
            blocks.append(f"<section class='msg'><h4>{role}</h4><pre>{content}</pre></section>")
        page = (
            f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{escape(data.get('title') or 'Shared Analysis')}</title>"
            "<style>body{font-family:Inter,Arial,sans-serif;background:#09090b;color:#f1f5f9;padding:32px;max-width:800px;margin:auto;}"
            ".meta{color:#94a3b8;font-size:13px;margin-bottom:24px;}"
            ".msg{background:#111115;border:1px solid rgba(255,255,255,0.1);border-radius:12px;padding:16px;margin-bottom:16px;}"
            "h4{margin:0 0 8px;color:#3b82f6;font-size:12px;}pre{white-space:pre-wrap;margin:0;font-family:inherit;line-height:1.6;}</style></head>"
            f"<body><h2>{escape(data.get('title') or 'Shared Security Analysis')}</h2>"
            f"<div class='meta'>Read-only snapshot · Expires at {escape(data.get('expires_at') or '')}</div>"
            f"{''.join(blocks)}</body></html>"
        )
        return Response(page, status=200, mimetype='text/html; charset=utf-8')
    except Exception as e:
        return Response(f"<h3>Unable to load shared snapshot: {escape(str(e))}</h3>", status=500, mimetype='text/html')


@chatbot_bp.route('/create_ticket', methods=['POST'])
@login_required
def create_ticket_integration():
    """
    Phase 7.3: Builds and logs a prefilled GitHub / Jira security ticket payload from a finding card
    (and optionally forwards to a configured GITHUB_ISSUE_URL or JIRA_WEBHOOK_URL).
    """
    user_identifier = f"{secure_filename(current_user.username)}_{current_user.id}"
    user_logger = get_user_logger(user_identifier)
    data = request.get_json(silent=True) or {}
    provider = str(data.get('provider') or 'github').strip().lower()
    if provider not in ('github', 'jira'):
        provider = 'github'

    title = str(data.get('title') or '').strip()[:200]
    severity = str(data.get('severity') or 'medium').strip().upper()
    asset = str(data.get('asset') or 'Target Asset').strip()[:200]
    evidence = str(data.get('evidence') or '').strip()[:2000]
    remediation = str(data.get('remediation') or '').strip()[:2000]
    finding_id = str(data.get('finding_id') or '').strip()[:64]

    if not title:
        return jsonify({'error': 'Ticket title is required'}), 400

    ticket_id = f"SEC-{uuid.uuid4().hex[:6].upper()}"
    body_md = (
        f"## [{severity}] {title}\n\n"
        f"- **Finding ID:** `{finding_id or ticket_id}`\n"
        f"- **Asset:** `{asset}`\n"
        f"- **Reporter:** `{current_user.username}`\n\n"
        f"### Evidence\n```\n{evidence or 'N/A'}\n```\n\n"
        f"### Recommended Remediation\n{remediation or 'Review and remediate finding.'}\n"
    )

    record = {
        'ticket_id': ticket_id,
        'provider': provider,
        'title': title,
        'severity': severity,
        'asset': asset,
        'finding_id': finding_id,
        'body_markdown': body_md,
        'created_at': get_now_ist_str(),
        'user': current_user.username
    }
    user_logger.info(f"[TICKET_CREATED] Provider={provider} Ticket={ticket_id} Title={title}")

    try:
        t_dir = Path('.results') / user_identifier
        t_dir.mkdir(parents=True, exist_ok=True)
        with (t_dir / 'tickets.jsonl').open('a', encoding='utf-8') as f:
            f.write(json.dumps(record) + '\n')
    except Exception as disk_err:
        user_logger.warning(f"Could not write tickets.jsonl: {disk_err}")

    return jsonify({
        'success': True,
        'ticket_id': ticket_id,
        'provider': provider,
        'body_markdown': body_md
    }), 200

