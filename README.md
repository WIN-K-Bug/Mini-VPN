# 🛡️ Mini VPN — Secure Communication Demo

A simplified Virtual Private Network demonstrating secure client-server communication using **hybrid encryption** (RSA + AES), **integrity verification** (SHA-256), and a real-time **security dashboard**.

> ⚠️ **Educational project** — This is NOT a production VPN. It demonstrates cryptographic and networking concepts.

---

## 🔑 Security Features

| Feature | Implementation |
|---------|---------------|
| **Confidentiality** | AES-256-GCM (Authenticated Encryption) |
| **Key Exchange** | RSA-2048 with PKCS1_OAEP padding |
| **Integrity** | SHA-256 hash + GCM authentication tag |
| **Authentication** | Username/password (SHA-256 hashed storage) |
| **Secure Channel** | Length-prefixed encrypted tunnel over TCP |

---

## 📁 Project Structure

```
mini_vpn/
├── crypto/                 # Cryptographic utilities
│   ├── rsa_utils.py       # RSA key generation, encrypt/decrypt
│   ├── aes_utils.py       # AES-GCM encryption/decryption
│   └── hash_utils.py      # SHA-256 hashing
├── protocol/              # Packet protocol
│   └── packet.py          # VPN packet structure & TCP framing
├── server/                # VPN server
│   ├── server.py          # Main server logic
│   └── auth.py            # Authentication module
├── client/                # VPN client
│   ├── client.py          # Main client logic
│   └── encryption.py      # Session encryption helper
├── dashboard/             # Web dashboard (Flask)
│   ├── app.py             # Flask application
│   ├── templates/         # HTML templates
│   └── static/            # CSS & JavaScript
├── config/                # Configuration
│   ├── config.py          # Central settings
│   └── users.json         # User database
├── shared/                # Shared utilities
│   └── logger.py          # Event logger
├── run_server.py          # Server entry point
├── run_client.py          # Client entry point
└── requirements.txt       # Python dependencies
```

---

## 🚀 Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Start the Server + Dashboard

```bash
python run_server.py
```

This starts:
- **VPN Server** on `127.0.0.1:5000`
- **Dashboard** on `http://127.0.0.1:8080`

### 3. Open the Dashboard

Open your browser to **http://127.0.0.1:8080** to watch the security operations in real time.

### 4. Connect a Client

In a **new terminal**:

```bash
python run_client.py
```

Use these credentials:
| Username | Password | Role |
|----------|----------|------|
| `admin` | `admin` | Admin |
| `user1` | `user1pass` | User |
| `demo` | `demopass` | User |

### 5. Send Commands

Once connected, try these commands in the client:

```
PING            → Test connectivity
MSG Hello!      → Send an encrypted message
STATUS          → View session details
QUIT            → Disconnect
```

---

## 🔄 Complete Handshake Workflow

```
Client                              Server
  │                                    │
  ├─── TCP Connect ──────────────────►│
  │                                    │
  ├─── Username + Password ──────────►│
  │                     Auth Verify ◄──┤
  │◄── Session ID + OK ──────────────┤
  │                                    │
  │          RSA Key Gen (2048-bit) ◄──┤
  │◄── RSA Public Key ───────────────┤
  │                                    │
  │  Generate AES-256 Session Key      │
  │  Encrypt AES Key with RSA PubKey   │
  │                                    │
  ├─── Encrypted AES Key ───────────►│
  │          Decrypt with RSA PrivKey ◄─┤
  │                                    │
  │◄── AES-Encrypted Confirmation ───┤
  │                                    │
  ╔════════════════════════════════════╗
  ║    🔒 SECURE TUNNEL ESTABLISHED   ║
  ╚════════════════════════════════════╝
  │                                    │
  ├─── AES-GCM Encrypted Packet ────►│
  │◄── AES-GCM Encrypted Response ──┤
  │                                    │
```

---

## 📦 Packet Structure

Every message through the tunnel uses this structure:

```json
{
    "session_id":        "uuid",
    "timestamp":         "2024-01-01T12:00:00Z",
    "msg_type":          "COMMAND",
    "sequence_number":   1,
    "encrypted_payload": "base64(AES-GCM ciphertext)",
    "nonce":             "base64(GCM nonce)",
    "tag":               "base64(GCM auth tag)",
    "hash_value":        "sha256(plaintext)"
}
```

---

## 🖥️ Dashboard

The web dashboard provides real-time visualization of:

- **Connection Status** — Live indicator with handshake state
- **Handshake Timeline** — Animated step-by-step protocol visualization
- **Live Event Feed** — Scrolling log of all security events
- **Encryption Visualizer** — Plaintext → Ciphertext → Hash transformation
- **Security Metrics** — Packets, bytes, integrity checks, auth stats
- **Session Details** — Active session parameters

---

## 🛠️ CLI Options

### Server
```bash
python run_server.py --help
python run_server.py --port 5001
python run_server.py --no-dashboard
python run_server.py --dashboard-port 9090
```

### Client
```bash
python run_client.py --help
python run_client.py --host 192.168.1.10 --port 5001
python run_client.py --user admin --pass admin
```

---

## 📚 Technologies

- **Python 3.10+**
- **PyCryptodome** — RSA, AES-GCM, SHA-256
- **Flask** — Dashboard web server
- **TCP Sockets** — Network communication
- **Server-Sent Events** — Real-time dashboard updates
