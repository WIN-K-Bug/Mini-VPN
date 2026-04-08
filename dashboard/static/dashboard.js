/**
 * Mini VPN Dashboard — Client-Side JavaScript
 * 
 * Handles:
 * - SSE (Server-Sent Events) connection for real-time event streaming
 * - Dynamic DOM updates for live packet feed
 * - Handshake timeline animation
 * - Encryption visualizer
 * - Security metrics counters
 * - Session info updates
 */

// ══════════════════════════════════════════════════════════
// State
// ══════════════════════════════════════════════════════════
const state = {
    connected: false,
    handshakeStep: 0,       // 0=waiting, 1=auth, 2=keyexchange, 3=tunnel
    totalPackets: 0,
    bytesEncrypted: 0,
    integrityChecks: 0,
    integrityPassed: 0,
    authAttempts: 0,
    authSuccesses: 0,
    activeSessions: 0,
    lastPlaintext: '',
    lastCiphertext: '',
    lastHash: '',
    sessionId: '—',
    username: '—',
    encryption: 'AES-256-GCM',
    keyExchange: 'RSA-2048',
    startTime: null,
    eventSource: null,
};

// ══════════════════════════════════════════════════════════
// DOM References
// ══════════════════════════════════════════════════════════
const DOM = {};

function cacheDOMRefs() {
    DOM.statusDot       = document.getElementById('status-dot');
    DOM.statusText      = document.getElementById('status-text');
    DOM.packetFeed      = document.getElementById('packet-feed-body');
    DOM.metricPackets   = document.getElementById('metric-packets');
    DOM.metricBytes     = document.getElementById('metric-bytes');
    DOM.metricIntegrity = document.getElementById('metric-integrity');
    DOM.metricAuth      = document.getElementById('metric-auth');
    DOM.metricSessions  = document.getElementById('metric-sessions');
    DOM.metricUptime    = document.getElementById('metric-uptime');
    DOM.vizPlaintext    = document.getElementById('viz-plaintext');
    DOM.vizCiphertext   = document.getElementById('viz-ciphertext');
    DOM.vizHash         = document.getElementById('viz-hash');
    DOM.sessionId       = document.getElementById('session-id');
    DOM.sessionUser     = document.getElementById('session-user');
    DOM.sessionEncrypt  = document.getElementById('session-encrypt');
    DOM.sessionKey      = document.getElementById('session-key');
    DOM.sessionInteg    = document.getElementById('session-integrity');
    DOM.sessionDuration = document.getElementById('session-duration');
    DOM.steps           = document.querySelectorAll('.step-circle');
}

// ══════════════════════════════════════════════════════════
// SSE Connection
// ══════════════════════════════════════════════════════════
function connectSSE() {
    if (state.eventSource) {
        state.eventSource.close();
    }

    state.eventSource = new EventSource('/api/events');

    state.eventSource.onopen = () => {
        setStatus('listening', 'Listening for events...');
    };

    state.eventSource.onmessage = (e) => {
        try {
            const event = JSON.parse(e.data);
            processEvent(event);
        } catch (err) {
            console.error('Failed to parse SSE event:', err);
        }
    };

    state.eventSource.onerror = () => {
        setStatus('error', 'Connection lost');
        setTimeout(connectSSE, 3000);
    };
}

// ══════════════════════════════════════════════════════════
// Event Processing
// ══════════════════════════════════════════════════════════
function processEvent(event) {
    const { source, event_type, category, message, details, timestamp } = event;

    // Add to packet feed
    addPacketEntry(timestamp, source, event_type, category, message);

    // Update handshake timeline
    updateHandshakeTimeline(category, event_type, message);

    // Update metrics
    updateMetrics(category, event_type, details);

    // Update encryption visualizer
    updateEncryptionViz(category, event_type, details, message);

    // Update session info
    updateSessionInfo(category, event_type, details);

    // Update connection status
    updateConnectionStatus(category, event_type, message);
}

// ══════════════════════════════════════════════════════════
// Status Indicator
// ══════════════════════════════════════════════════════════
function setStatus(type, text) {
    if (!DOM.statusDot) return;
    DOM.statusDot.className = 'status-dot';
    if (type === 'active') DOM.statusDot.classList.add('active');
    else if (type === 'handshaking') DOM.statusDot.classList.add('handshaking');
    else if (type === 'error') DOM.statusDot.classList.add('error');
    DOM.statusText.textContent = text;
}

function updateConnectionStatus(category, eventType, message) {
    if (category === 'startup') {
        setStatus('handshaking', 'Server started — waiting for client');
    } else if (category === 'connection' && eventType === 'SUCCESS') {
        setStatus('handshaking', 'Client connected — handshaking');
    } else if (category === 'handshake' && message.includes('Secure tunnel')) {
        setStatus('active', 'Tunnel active');
        state.connected = true;
        if (!state.startTime) state.startTime = Date.now();
    } else if (category === 'disconnect') {
        setStatus('error', 'Disconnected');
        state.connected = false;
    } else if (category === 'auth' && eventType === 'ERROR') {
        setStatus('error', 'Auth failed');
    }
}

// ══════════════════════════════════════════════════════════
// Packet Feed
// ══════════════════════════════════════════════════════════
function addPacketEntry(timestamp, source, eventType, category, message) {
    if (!DOM.packetFeed) return;

    // Remove empty state if present
    const emptyState = DOM.packetFeed.querySelector('.empty-state');
    if (emptyState) emptyState.remove();

    const entry = document.createElement('div');
    entry.className = 'packet-entry';

    const time = timestamp ? timestamp.substring(11, 19) : '--:--:--';
    const srcClass = (source || '').toLowerCase();
    const badgeClass = getBadgeClass(eventType, category);

    entry.innerHTML = `
        <span class="packet-time">${time}</span>
        <span class="packet-source ${srcClass}">${(source || 'SYS').substring(0, 6)}</span>
        <span class="packet-message">${escapeHtml(message)}</span>
        <span class="packet-badge ${badgeClass}">${category}</span>
    `;

    DOM.packetFeed.prepend(entry);

    // Keep max 100 entries
    while (DOM.packetFeed.children.length > 100) {
        DOM.packetFeed.removeChild(DOM.packetFeed.lastChild);
    }
}

function getBadgeClass(eventType, category) {
    if (eventType === 'CRYPTO') return 'crypto';
    if (eventType === 'AUTH') return 'auth';
    if (eventType === 'SUCCESS') return 'success';
    if (eventType === 'ERROR') return 'error';
    if (eventType === 'NETWORK') return 'network';
    if (category === 'encryption' || category === 'decryption' || category === 'key_gen' || category === 'key_exchange') return 'crypto';
    if (category === 'auth') return 'auth';
    if (category === 'packet_send' || category === 'packet_recv' || category === 'connection') return 'network';
    if (category === 'integrity') return 'success';
    return 'info';
}

// ══════════════════════════════════════════════════════════
// Handshake Timeline
// ══════════════════════════════════════════════════════════
function updateHandshakeTimeline(category, eventType, message) {
    if (category === 'startup' || (category === 'connection' && eventType === 'NETWORK')) {
        setStep(0, 'active');
    }
    if (category === 'handshake' && message.includes('authentication')) {
        setStep(0, 'completed');
        setStep(1, 'active');
    }
    if (category === 'auth' && eventType === 'SUCCESS') {
        setStep(1, 'completed');
    }
    if (category === 'handshake' && message.includes('RSA key exchange')) {
        setStep(1, 'completed');
        setStep(2, 'active');
    }
    if (category === 'key_exchange' && message.includes('decrypted') || 
        category === 'key_exchange' && message.includes('Encrypted AES key sent')) {
        setStep(2, 'completed');
        setStep(3, 'active');
    }
    if (category === 'handshake' && message.includes('Secure tunnel')) {
        setStep(3, 'completed');
        setStep(4, 'completed');
        setStep(5, 'completed');
    }
    if (category === 'packet_send' || category === 'packet_recv') {
        // Ensure all handshake steps show completed if we're in tunnel mode
        for (let i = 0; i <= 5; i++) setStep(i, 'completed');
    }
}

function setStep(index, status) {
    if (!DOM.steps || index >= DOM.steps.length) return;
    const step = DOM.steps[index];
    step.className = 'step-circle ' + status;
}

// ══════════════════════════════════════════════════════════
// Metrics
// ══════════════════════════════════════════════════════════
function updateMetrics(category, eventType, details) {
    if (category === 'packet_send' || category === 'packet_recv') {
        state.totalPackets++;
        const size = details?.payload_size;
        if (typeof size === 'number') state.bytesEncrypted += size;
    }

    if (category === 'integrity') {
        state.integrityChecks++;
        if (eventType === 'SUCCESS') state.integrityPassed++;
    }

    if (category === 'auth') {
        state.authAttempts++;
        if (eventType === 'SUCCESS') state.authSuccesses++;
    }

    renderMetrics();
}

function renderMetrics() {
    if (DOM.metricPackets)   DOM.metricPackets.textContent = state.totalPackets;
    if (DOM.metricBytes)     DOM.metricBytes.textContent = formatBytes(state.bytesEncrypted);
    if (DOM.metricIntegrity) DOM.metricIntegrity.textContent = `${state.integrityPassed}/${state.integrityChecks}`;
    if (DOM.metricAuth)      DOM.metricAuth.textContent = `${state.authSuccesses}/${state.authAttempts}`;
    if (DOM.metricSessions)  DOM.metricSessions.textContent = state.connected ? '1' : '0';
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

// ══════════════════════════════════════════════════════════
// Encryption Visualizer
// ══════════════════════════════════════════════════════════
function updateEncryptionViz(category, eventType, details, message) {
    // Pull plaintext from decryption events
    if (category === 'decryption' || category === 'encryption') {
        const preview = details?.plaintext_preview || details?.plaintext_size;
        if (preview) {
            state.lastPlaintext = typeof preview === 'string' ? preview : `[${preview} bytes]`;
        }
        const hash = details?.hash;
        if (hash) {
            state.lastHash = typeof hash === 'string' ? hash : String(hash);
        }
    }

    // Pull ciphertext size from packet_recv, packet_send, decryption, or encryption events
    if (category === 'packet_recv' || category === 'packet_send' ||
        category === 'decryption' || category === 'encryption') {
        const cipherSize = details?.ciphertext_size || details?.payload_size || details?.encrypted_key_size;
        if (cipherSize) {
            state.lastCiphertext = `[${cipherSize} bytes of AES-256-GCM ciphertext]`;
        }
    }

    // Pull hash from integrity verification events
    if (category === 'integrity') {
        const hash = details?.computed || details?.expected;
        if (hash) {
            state.lastHash = hash;
        }
    }

    // Pull hash from packet_send events (server logs hash there)
    if (category === 'packet_send' && details?.hash) {
        state.lastHash = details.hash;
    }

    renderEncryptionViz();
}

function renderEncryptionViz() {
    if (DOM.vizPlaintext)  DOM.vizPlaintext.textContent = state.lastPlaintext || 'Waiting for data...';
    if (DOM.vizCiphertext) DOM.vizCiphertext.textContent = state.lastCiphertext || 'Waiting for data...';
    if (DOM.vizHash)       DOM.vizHash.textContent = state.lastHash || 'Waiting for data...';
}

// ══════════════════════════════════════════════════════════
// Session Info
// ══════════════════════════════════════════════════════════
function updateSessionInfo(category, eventType, details) {
    if (category === 'auth' && eventType === 'SUCCESS') {
        if (details?.session_id) state.sessionId = details.session_id;
        if (details?.username) state.username = details.username;
    }

    if (category === 'handshake' && details?.encryption) {
        state.encryption = details.encryption;
        state.keyExchange = details.key_exchange || state.keyExchange;
    }

    if (category === 'key_exchange' && details?.aes_key_fingerprint) {
        state.keyFingerprint = details.aes_key_fingerprint;
    }

    renderSessionInfo();
}

function renderSessionInfo() {
    if (DOM.sessionId)       DOM.sessionId.textContent = state.sessionId;
    if (DOM.sessionUser)     DOM.sessionUser.textContent = state.username;
    if (DOM.sessionEncrypt)  DOM.sessionEncrypt.textContent = state.encryption;
    if (DOM.sessionKey)      DOM.sessionKey.textContent = state.keyExchange;
    if (DOM.sessionInteg)    DOM.sessionInteg.textContent = 'SHA-256 + GCM Tag';
}

// ══════════════════════════════════════════════════════════
// Uptime Timer
// ══════════════════════════════════════════════════════════
function updateUptime() {
    if (!state.startTime || !DOM.metricUptime) return;
    const elapsed = Math.floor((Date.now() - state.startTime) / 1000);
    const mins = Math.floor(elapsed / 60);
    const secs = elapsed % 60;
    DOM.metricUptime.textContent = `${mins}m ${secs}s`;

    if (DOM.sessionDuration) {
        DOM.sessionDuration.textContent = `${mins}m ${secs}s`;
    }
}

// ══════════════════════════════════════════════════════════
// Utilities
// ══════════════════════════════════════════════════════════
function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

// ══════════════════════════════════════════════════════════
// Init
// ══════════════════════════════════════════════════════════
document.addEventListener('DOMContentLoaded', () => {
    cacheDOMRefs();
    connectSSE();
    setStatus('listening', 'Waiting for VPN events...');

    // Update uptime every second
    setInterval(updateUptime, 1000);
});
