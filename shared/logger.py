"""
VPN Event Logger for Mini VPN.

Thread-safe logger that:
- Prints color-coded events to the console
- Writes structured events to a log file
- Pushes events to an in-memory queue (consumed by the dashboard SSE endpoint)
"""

import json
import threading
import queue
import os
from datetime import datetime, timezone


# Global event queue for dashboard SSE consumption
_event_queue = queue.Queue(maxsize=1000)
_log_lock = threading.Lock()
_log_file = None

# ANSI color codes for console output
COLORS = {
    'INFO':      '\033[96m',   # Cyan
    'SUCCESS':   '\033[92m',   # Green
    'WARNING':   '\033[93m',   # Yellow
    'ERROR':     '\033[91m',   # Red
    'CRYPTO':    '\033[95m',   # Magenta
    'NETWORK':   '\033[94m',   # Blue
    'AUTH':      '\033[33m',   # Orange-ish
    'RESET':     '\033[0m',
    'BOLD':      '\033[1m',
    'DIM':       '\033[2m',
}

# Symbols for event types
SYMBOLS = {
    'INFO':      '●',
    'SUCCESS':   '✔',
    'WARNING':   '⚠',
    'ERROR':     '✖',
    'CRYPTO':    '🔐',
    'NETWORK':   '🌐',
    'AUTH':      '🔑',
}


class VPNLogger:
    """
    Thread-safe event logger for VPN operations.
    
    Each event has:
        - timestamp: ISO 8601
        - source: 'CLIENT' or 'SERVER'
        - event_type: INFO, SUCCESS, WARNING, ERROR, CRYPTO, NETWORK, AUTH
        - category: handshake, encryption, decryption, auth, packet, session, etc.
        - message: human-readable description
        - details: optional dict with extra data
    """
    
    def __init__(self, source='SYSTEM', log_dir=None):
        """
        Args:
            source: Event source identifier ('CLIENT', 'SERVER', 'SYSTEM')
            log_dir: Directory for log files (default: ./logs/)
        """
        self.source = source
        
        if log_dir is None:
            log_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'logs')
        
        os.makedirs(log_dir, exist_ok=True)
        self._log_path = os.path.join(log_dir, f'vpn_{source.lower()}.log')
    
    def log(self, event_type, category, message, details=None):
        """
        Log a VPN event.
        
        Args:
            event_type: INFO, SUCCESS, WARNING, ERROR, CRYPTO, NETWORK, AUTH
            category: Event category (handshake, encryption, packet, auth, etc.)
            message: Human-readable message
            details: Optional dict with extra context
        """
        event = {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'source': self.source,
            'event_type': event_type,
            'category': category,
            'message': message,
            'details': details or {},
        }
        
        # Print to console with colors
        self._console_print(event)
        
        # Write to log file
        self._file_write(event)
        
        # Push to dashboard queue
        self._queue_push(event)
    
    def _console_print(self, event):
        """Print color-coded event to console."""
        color = COLORS.get(event['event_type'], COLORS['INFO'])
        reset = COLORS['RESET']
        bold = COLORS['BOLD']
        dim = COLORS['DIM']
        symbol = SYMBOLS.get(event['event_type'], '●')
        
        ts = event['timestamp'][11:19]  # HH:MM:SS
        src = event['source'][:6].ljust(6)
        cat = event['category'][:12].ljust(12)
        msg = event['message']
        
        print(f"  {dim}{ts}{reset}  {color}{symbol} {bold}[{src}]{reset}  "
              f"{color}{cat}{reset}  {msg}")
        
        # Print details if present
        if event['details']:
            for key, value in event['details'].items():
                val_str = str(value)
                if len(val_str) > 80:
                    val_str = val_str[:77] + '...'
                print(f"           {dim}└─ {key}: {val_str}{reset}")
    
    def _file_write(self, event):
        """Write event to log file as JSON line."""
        with _log_lock:
            try:
                with open(self._log_path, 'a', encoding='utf-8') as f:
                    f.write(json.dumps(event) + '\n')
            except Exception:
                pass  # Don't crash on log write failure
    
    def _queue_push(self, event):
        """Push event to the dashboard SSE queue."""
        try:
            _event_queue.put_nowait(event)
        except queue.Full:
            # Drop oldest event if queue is full
            try:
                _event_queue.get_nowait()
                _event_queue.put_nowait(event)
            except (queue.Empty, queue.Full):
                pass
    
    # Convenience methods
    def info(self, category, message, details=None):
        self.log('INFO', category, message, details)
    
    def success(self, category, message, details=None):
        self.log('SUCCESS', category, message, details)
    
    def warning(self, category, message, details=None):
        self.log('WARNING', category, message, details)
    
    def error(self, category, message, details=None):
        self.log('ERROR', category, message, details)
    
    def crypto(self, category, message, details=None):
        self.log('CRYPTO', category, message, details)
    
    def network(self, category, message, details=None):
        self.log('NETWORK', category, message, details)
    
    def auth(self, category, message, details=None):
        self.log('AUTH', category, message, details)


def get_logger(source='SYSTEM'):
    """Get a VPNLogger instance for the given source."""
    return VPNLogger(source=source)


def get_event_queue():
    """Get the global event queue (used by the dashboard SSE endpoint)."""
    return _event_queue
