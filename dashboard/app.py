"""
Dashboard Web Application for Mini VPN.

Flask app that provides a real-time visualization of all VPN security operations:
- Handshake timeline
- Live packet feed
- Encryption visualizer
- Security metrics
- Session info

Uses Server-Sent Events (SSE) for real-time streaming.
"""

import json
import os
import sys
import time
import threading
from flask import Flask, render_template, Response, jsonify, stream_with_context

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.logger import get_event_queue
from config.config import DASHBOARD_HOST, DASHBOARD_PORT

app = Flask(__name__,
            template_folder=os.path.join(os.path.dirname(__file__), 'templates'),
            static_folder=os.path.join(os.path.dirname(__file__), 'static'))

# In-memory stats
_stats = {
    'total_packets': 0,
    'bytes_encrypted': 0,
    'integrity_checks': 0,
    'integrity_passed': 0,
    'auth_attempts': 0,
    'auth_successes': 0,
    'active_sessions': 0,
    'events': [],
}
_stats_lock = threading.Lock()


def _update_stats(event):
    """Update aggregate stats based on an event."""
    with _stats_lock:
        category = event.get('category', '')
        event_type = event.get('event_type', '')
        
        if category in ('packet_send', 'packet_recv'):
            _stats['total_packets'] += 1
            payload_size = event.get('details', {}).get('payload_size', 0)
            if isinstance(payload_size, int):
                _stats['bytes_encrypted'] += payload_size
        
        if category == 'integrity':
            _stats['integrity_checks'] += 1
            if event_type == 'SUCCESS':
                _stats['integrity_passed'] += 1
        
        if category == 'auth':
            _stats['auth_attempts'] += 1
            if event_type == 'SUCCESS':
                _stats['auth_successes'] += 1
        
        # Keep last 200 events
        _stats['events'].append(event)
        if len(_stats['events']) > 200:
            _stats['events'] = _stats['events'][-200:]


@app.route('/')
def index():
    """Main dashboard page."""
    return render_template('index.html')


@app.route('/api/events')
def sse_events():
    """
    Server-Sent Events endpoint.
    Streams VPN events in real-time to the dashboard.
    """
    def event_stream():
        queue = get_event_queue()
        while True:
            try:
                event = queue.get(timeout=1.0)
                _update_stats(event)
                yield f"data: {json.dumps(event)}\n\n"
            except Exception:
                # Send keepalive
                yield f": keepalive\n\n"
    
    return Response(
        stream_with_context(event_stream()),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
            'Connection': 'keep-alive',
        }
    )


@app.route('/api/stats')
def get_stats():
    """Return aggregate statistics."""
    with _stats_lock:
        return jsonify(_stats)


@app.route('/api/health')
def health():
    """Health check endpoint."""
    return jsonify({'status': 'ok', 'timestamp': time.time()})


def run_dashboard(host=DASHBOARD_HOST, port=DASHBOARD_PORT):
    """Start the dashboard web server."""
    print(f"\n  🖥️  Dashboard: http://{host}:{port}")
    app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == '__main__':
    run_dashboard()
