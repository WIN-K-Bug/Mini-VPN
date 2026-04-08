# Mini VPN — Complete Project Documentation

## Table of Contents

1. [Abstract](#1-abstract)
2. [System Architecture](#2-system-architecture)
3. [Complete Workflow](#3-complete-workflow)
4. [File-by-File Detailed Explanation](#4-file-by-file-detailed-explanation)
5. [Cryptographic Mechanisms](#5-cryptographic-mechanisms)
6. [Packet Structure & Protocol](#6-packet-structure--protocol)
7. [Security Analysis](#7-security-analysis)
8. [How to Run](#8-how-to-run)
9. [Technologies Used](#9-technologies-used)
10. [Limitations & Future Scope](#10-limitations--future-scope)

---

## 1. Abstract

This project implements a **simplified Virtual Private Network (VPN)** to demonstrate secure communication over an untrusted network. The system establishes a **secure encrypted tunnel** between a client and server using **hybrid encryption** — combining RSA (asymmetric) for key exchange and AES-GCM (symmetric) for data encryption — along with SHA-256 hashing for integrity verification.

A real-time **web dashboard** built with Flask visualizes all security operations as they happen: the handshake protocol, packet encryption/decryption, integrity checks, and session management. This makes the cybersecurity concepts tangible and observable.

**Key Cybersecurity Concepts Demonstrated:**
- Hybrid Encryption (RSA + AES)
- Authenticated Encryption (AES-GCM)
- Cryptographic Hashing (SHA-256)
- Key Exchange Protocols
- Secure Tunnel Establishment
- Packet Framing and Integrity Verification
- Authentication with Hashed Password Storage

---

## 2. System Architecture

```
┌───────────────────────────────────────────────────────────┐
│                    MINI VPN SYSTEM                         │
├───────────┬──────────────┬─────────────┬──────────────────┤
│  Client   │   Server     │  Dashboard  │  Shared Logger   │
│           │              │  (Flask)    │                  │
│ client.py │  server.py   │  app.py     │  logger.py       │
│ encrypt.  │  auth.py     │  index.html │                  │
│  py       │              │  style.css  │                  │
│           │              │  dashboard. │                  │
│           │              │    js       │                  │
├───────────┴──────────────┴─────────────┴──────────────────┤
│                    CORE LIBRARIES                          │
├──────────────────┬────────────────┬────────────────────────┤
│    crypto/       │   protocol/    │      config/           │
│  rsa_utils.py    │  packet.py     │   config.py            │
│  aes_utils.py    │                │   users.json           │
│  hash_utils.py   │                │                        │
└──────────────────┴────────────────┴────────────────────────┘
```

The system follows a **layered architecture**:

| Layer | Components | Purpose |
|-------|-----------|---------|
| **Entry Points** | `run_server.py`, `run_client.py` | Start the applications |
| **Application** | `server/server.py`, `client/client.py` | Core VPN logic — handshake, tunnel, commands |
| **Presentation** | `dashboard/` | Real-time web UI for security visualization |
| **Crypto** | `crypto/` | RSA, AES-GCM, SHA-256 primitives |
| **Protocol** | `protocol/packet.py` | Packet structure and TCP framing |
| **Infrastructure** | `shared/logger.py`, `config/` | Logging, configuration, user database |

---

## 3. Complete Workflow

### 3.1 High-Level Flow

```
Client                                          Server
  │                                                │
  │ ────── Step 1: TCP Connection ───────────────► │
  │                                                │
  │ ────── Step 2: Send Credentials ─────────────► │
  │                                  Verify hash ◄─┤
  │ ◄───── Step 2: Auth Result (session_id) ────── │
  │                                                │
  │                       Generate RSA-2048 pair ◄─┤
  │ ◄───── Step 3: Send RSA Public Key ─────────── │
  │                                                │
  │  Generate AES-256 key                          │
  │  Encrypt AES key with RSA public key           │
  │ ────── Step 4: Send Encrypted AES Key ───────► │
  │                       Decrypt with RSA priv. ◄─┤
  │                                                │
  │ ◄───── Step 5: AES-Encrypted Confirmation ──── │
  │        (Decrypts to "TUNNEL_READY")            │
  │                                                │
  ╔════════════════════════════════════════════════╗
  ║        🔒 SECURE TUNNEL ESTABLISHED            ║
  ╚════════════════════════════════════════════════╝
  │                                                │
  │ ────── Step 6: AES-GCM Encrypted Packet ─────► │
  │        (command + SHA-256 hash)                │
  │                       Decrypt, verify hash   ◄─┤
  │                       Process command        ◄─┤
  │ ◄───── Step 6: AES-GCM Encrypted Response ─── │
  │        Decrypt, verify hash                    │
  │                                                │
  │  ... repeat for each command ...               │
  │                                                │
  │ ────── Step 7: QUIT command (encrypted) ─────► │
  │ ◄───── Step 7: GOODBYE (encrypted) ─────────── │
  │                                                │
  │ ────── Step 8: TCP close ────────────────────► │
```

### 3.2 Detailed Step Breakdown

#### Step 1 — TCP Connection
- Client creates a TCP socket and connects to the server's IP and port (default `127.0.0.1:5000`).
- Server accepts the connection and spawns a new thread to handle the client.
- **No encryption yet** — this is just the raw transport layer connection.

#### Step 2 — Authentication
- Client sends a JSON payload containing `username` and `password` using length-prefixed framing.
- Server loads the user database (`config/users.json`) and computes the SHA-256 hash of the provided password.
- Server compares the computed hash with the stored hash.
- If valid, server generates a UUID `session_id` and sends back `{status: "OK", session_id: "...", role: "..."}`.
- If invalid, server sends `{status: "FAILED"}` and closes the connection.

#### Step 3 — RSA Key Generation & Exchange
- Server generates a fresh **2048-bit RSA key pair** (new pair per session for forward secrecy).
- Server exports the **public key** in PEM format and sends it to the client.
- Client receives and imports the public key.

#### Step 4 — AES Session Key Establishment
- Client generates a random **256-bit AES session key** using a cryptographically secure random number generator.
- Client encrypts this AES key using the server's RSA public key with **PKCS1_OAEP padding**.
- Encrypted AES key is sent to the server.
- Server decrypts the AES key using its RSA private key.
- **Result:** Both client and server now share the same AES-256 key, securely exchanged.

#### Step 5 — Tunnel Confirmation
- Server encrypts the string `"TUNNEL_READY"` with the shared AES key (using AES-GCM) and sends it.
- Client decrypts this confirmation — if it reads `"TUNNEL_READY"`, it confirms that:
  1. The AES key was correctly exchanged.
  2. Both sides can successfully encrypt/decrypt.
  3. The tunnel is operational.

#### Step 6 — Encrypted Communication (Tunnel Loop)
- Every message is now sent as a structured `VPNPacket`:
  1. Plaintext is encrypted using **AES-256-GCM** (produces ciphertext + nonce + authentication tag).
  2. A **SHA-256 hash** of the plaintext is computed separately.
  3. All fields are packed into a `VPNPacket` (JSON) and sent with length-prefix framing.
- On reception:
  1. The packet is deserialized.
  2. The ciphertext is decrypted using AES-GCM (the GCM tag verifies no tampering occurred).
  3. The SHA-256 hash is independently verified as an additional integrity check.
  4. The command is processed and a response is sent back (also encrypted).

#### Step 7 — Graceful Disconnect
- Client sends the `QUIT` command (encrypted).
- Server responds with `GOODBYE` (encrypted).
- Both sides close the socket.

---

## 4. File-by-File Detailed Explanation

### 4.1 Crypto Layer — `crypto/`

These files provide all the cryptographic primitives used by both the client and server.

---

#### `crypto/__init__.py`

**Purpose:** Python package initializer that re-exports all cryptographic functions for convenient importing.

**What it does:** Instead of writing `from crypto.rsa_utils import generate_rsa_keypair`, other modules can simply use `from crypto import generate_rsa_keypair`. It imports and re-exports all functions from:
- `rsa_utils` — 5 functions for RSA operations
- `aes_utils` — 3 functions for AES operations
- `hash_utils` — 2 functions for SHA-256 operations

---

#### `crypto/rsa_utils.py`

**Purpose:** Handles all RSA (asymmetric) cryptographic operations — the key exchange mechanism.

**Library used:** `PyCryptodome` (`Crypto.PublicKey.RSA`, `Crypto.Cipher.PKCS1_OAEP`)

**Functions:**

| Function | Parameters | Returns | Description |
|----------|-----------|---------|-------------|
| `generate_rsa_keypair(key_size=2048)` | Key size in bits | `(private_key, public_key)` | Generates a 2048-bit RSA key pair using PyCryptodome's `RSA.generate()`. The private key contains both the private and public components; the public key is extracted from it. |
| `export_public_key(public_key)` | RSA key object | PEM bytes | Converts the public key into PEM format (a standard text-based encoding beginning with `-----BEGIN PUBLIC KEY-----`) so it can be transmitted over the network. |
| `import_public_key(pem_data)` | PEM bytes | RSA key object | Reconstructs an RSA key object from PEM-encoded bytes. Used by the client to import the server's public key after receiving it. |
| `rsa_encrypt(public_key, plaintext)` | RSA public key, raw bytes | Base64-encoded ciphertext | Encrypts data using RSA with **PKCS1_OAEP padding**. OAEP (Optimal Asymmetric Encryption Padding) is critical for security — it adds randomized padding to prevent various attacks against textbook RSA. The output is base64-encoded for safe transport. |
| `rsa_decrypt(private_key, ciphertext_b64)` | RSA private key, base64 ciphertext | Raw plaintext bytes | Decrypts RSA-encrypted data. First base64-decodes the ciphertext, then decrypts using the private key with OAEP padding. |

**Why RSA?** RSA is an asymmetric algorithm — it uses a public/private key pair. The public key can encrypt, but only the private key can decrypt. This allows the client to securely send the AES key to the server without any prior shared secret. However, RSA is too slow for encrypting large amounts of data, which is why we only use it for the key exchange (encrypting the 32-byte AES key).

---

#### `crypto/aes_utils.py`

**Purpose:** Handles all AES (symmetric) encryption/decryption — the data encryption mechanism.

**Library used:** `PyCryptodome` (`Crypto.Cipher.AES`, `Crypto.Random`)

**Functions:**

| Function | Parameters | Returns | Description |
|----------|-----------|---------|-------------|
| `generate_aes_key(key_size=32)` | Key size in bytes (32 = 256-bit) | Random bytes | Uses `get_random_bytes()` from PyCryptodome to generate a cryptographically secure random AES key. The 32-byte default gives us AES-256. |
| `aes_encrypt(key, plaintext)` | AES key bytes, plaintext (str or bytes) | `dict{ciphertext, nonce, tag}` (all base64-encoded) | Encrypts data using **AES-GCM (Galois/Counter Mode)**. Returns three components: the encrypted data (ciphertext), a random nonce (number used once) that ensures identical plaintexts produce different ciphertexts, and an authentication tag that detects any tampering. |
| `aes_decrypt(key, encrypted_data)` | AES key bytes, dict from `aes_encrypt()` | Plaintext bytes | Decrypts AES-GCM encrypted data. Crucially, it calls `decrypt_and_verify()` which checks the authentication tag — if the ciphertext has been modified even by a single bit, this will raise a `ValueError` and refuse to decrypt. |

**Why AES-GCM?** GCM is an _authenticated encryption_ mode. Unlike basic AES modes (like CBC), GCM provides both:
1. **Confidentiality** — data is encrypted and unreadable without the key.
2. **Integrity** — the authentication tag mathematically proves the data hasn't been tampered with.

This is crucial for a VPN because an attacker on the network could try to modify encrypted packets in transit.

**Nonce handling:** A fresh random nonce is generated automatically for every encryption operation via `AES.new(key, AES.MODE_GCM)`. This ensures that encrypting the same plaintext twice produces completely different ciphertexts (semantic security). The nonce must be sent alongside the ciphertext because the receiver needs it for decryption.

---

#### `crypto/hash_utils.py`

**Purpose:** Provides SHA-256 hashing for integrity verification.

**Library used:** Python standard library `hashlib`

**Functions:**

| Function | Parameters | Returns | Description |
|----------|-----------|---------|-------------|
| `compute_sha256(data)` | bytes or str | Hex-encoded hash string (64 chars) | Computes the SHA-256 hash of the input data. SHA-256 always produces a fixed 256-bit (32-byte) output regardless of input size. Even a single-bit change in the input produces a completely different hash (avalanche effect). |
| `verify_sha256(data, expected_hash)` | data + expected hash string | `True` or `False` | Computes the SHA-256 hash of `data` and compares it to `expected_hash`. Used to verify that received data hasn't been altered. |

**Why SHA-256 on top of GCM?** AES-GCM already provides integrity via its authentication tag. The SHA-256 hash is an **additional educational layer** — it demonstrates a separate integrity mechanism. In a real-world system, the GCM tag alone would suffice. Including both lets us demonstrate and explain two different integrity approaches.

---

### 4.2 Protocol Layer — `protocol/`

This module defines the structured packet format and handles reliable message framing over TCP.

---

#### `protocol/__init__.py`

**Purpose:** Package initializer. Re-exports `VPNPacket`, `send_packet`, and `recv_packet`.

---

#### `protocol/packet.py`

**Purpose:** Defines the `VPNPacket` class and TCP framing helpers. This is the "wire protocol" — it determines exactly how data is structured and transmitted.

**Class: `VPNPacket`**

Each packet has these fields:

| Field | Type | Purpose |
|-------|------|---------|
| `session_id` | UUID string | Uniquely identifies the session. Generated during authentication. |
| `timestamp` | ISO 8601 string | When the packet was created. Used for logging/auditing. |
| `msg_type` | Enum string | Type of message: `HANDSHAKE`, `DATA`, `COMMAND`, `RESPONSE`, `ERROR`, `AUTH` |
| `sequence_number` | Integer | Monotonically increasing counter. Provides anti-replay protection — if a packet arrives with an unexpected sequence number, it could indicate a replay attack. |
| `encrypted_payload` | Base64 string | The AES-GCM encrypted data (the actual message content). |
| `nonce` | Base64 string | The AES-GCM nonce used for this specific encryption. Required for decryption. |
| `tag` | Base64 string | The AES-GCM authentication tag. Verifies the ciphertext hasn't been tampered with. |
| `hash_value` | Hex string | SHA-256 hash of the original plaintext. Second layer of integrity verification. |

**Methods:**
- `to_dict()` / `from_dict()` — Serialize/deserialize to/from Python dictionaries.
- `to_json()` / `from_json()` — Serialize/deserialize to/from JSON bytes (used for network transmission).

**TCP Framing Functions:**

TCP is a _stream_ protocol — it doesn't have built-in message boundaries. If you send two 100-byte messages, the receiver might get one 200-byte chunk, or five 40-byte chunks. To solve this, we use **length-prefix framing**:

```
┌────────────────┬──────────────────────────────┐
│ 4 bytes:       │ Variable-length:             │
│ payload length │ JSON-encoded VPN packet      │
│ (big-endian    │                              │
│  uint32)       │                              │
└────────────────┴──────────────────────────────┘
```

| Function | Purpose |
|----------|---------|
| `send_packet(sock, packet)` | Serializes a `VPNPacket` to JSON bytes, prepends a 4-byte length header, and sends everything over the TCP socket using `sendall()`. |
| `recv_packet(sock)` | Reads exactly 4 bytes to get the length, then reads exactly that many bytes to get the payload, then deserializes into a `VPNPacket`. |
| `send_raw(sock, data)` | Same length-prefix framing but for raw bytes. Used during the handshake phase before encrypted packets are established (e.g., sending credentials, PEM keys). |
| `recv_raw(sock)` | Receives raw bytes with length-prefix framing. |
| `_recv_exact(sock, num_bytes)` | Internal helper that keeps calling `sock.recv()` in a loop until exactly `num_bytes` have been received. This handles TCP's stream nature where a single `recv()` might return fewer bytes than requested. |

---

### 4.3 Server — `server/`

---

#### `server/__init__.py`

**Purpose:** Empty package initializer marking `server/` as a Python package.

---

#### `server/auth.py`

**Purpose:** Handles user authentication — loading the user database and verifying credentials.

**Functions:**

| Function | Parameters | Returns | Description |
|----------|-----------|---------|-------------|
| `load_users()` | None | dict | Reads `config/users.json` and returns the user database as a Python dictionary. Handles file-not-found and JSON decode errors gracefully. |
| `authenticate(username, password)` | username string, password string | `(success, session_id, role)` | Looks up the username in the database. If found, computes `SHA-256(password)` and compares it to the stored `password_hash`. If matched, generates a UUID `session_id` and returns `(True, session_id, role)`. If not matched or user not found, returns `(False, None, None)`. |

**Security detail:** Passwords are **never stored in plaintext**. The `users.json` file only contains SHA-256 hashes. When a user provides a password, the server hashes it and compares hashes. This means even if the database file is compromised, the actual passwords remain unknown (an attacker would need to brute-force or use rainbow tables to reverse the hashes).

---

#### `server/server.py`

**Purpose:** The core VPN server — the largest and most important file. Manages the entire server-side lifecycle.

**Class: `VPNServer`**

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `host` | str | IP address to bind to (default `127.0.0.1`) |
| `port` | int | TCP port to listen on (default `5000`) |
| `logger` | VPNLogger | Logger instance tagged with `SERVER` source |
| `running` | bool | Flag to control the accept loop |
| `clients` | dict | Maps `session_id` → client info (address, username, role, connect time) |
| `server_socket` | socket | The listening TCP socket |
| `_seq_counters` | dict | Maps `session_id` → expected sequence number (for response numbering) |

**Methods:**

**`start()`** — Creates a TCP socket, binds to the configured host/port, and enters the main accept loop. For each incoming connection, spawns a new daemon thread running `_handle_client()`. Uses a 1-second timeout on `accept()` so the loop can check the `running` flag and shut down gracefully.

**`stop()`** — Sets `running = False` and closes the server socket.

**`_handle_client(client_socket, address)`** — The heart of the server. This method runs in a separate thread for each connected client and orchestrates the **entire VPN lifecycle**:

1. **Authentication Phase:**
   - Receives credential JSON via `recv_raw()`.
   - Calls `authenticate()` from `auth.py`.
   - If valid: sends OK response with session ID. If invalid: sends FAILED and closes socket.

2. **RSA Key Exchange Phase:**
   - Calls `generate_rsa_keypair(2048)` to create a fresh key pair.
   - Sends the public key (PEM-encoded) to the client via `send_raw()`.
   - Receives the RSA-encrypted AES key from the client via `recv_raw()`.
   - Decrypts the AES key using `rsa_decrypt()` with the private key.

3. **Tunnel Confirmation:**
   - Encrypts `"TUNNEL_READY"` with the shared AES key.
   - Sends it to the client as proof that the key exchange succeeded.

4. **Encrypted Tunnel Loop:**
   - Calls `_tunnel_loop()` to enter the main communication phase.

**`_tunnel_loop(client_socket, session_id, aes_key, username)`** — Receives encrypted packets in a loop, decrypts them, verifies integrity, processes the command, encrypts the response, and sends it back. This continues until the client sends `QUIT` or the connection drops.

For each received packet:
1. Calls `recv_packet()` to receive a `VPNPacket`.
2. Extracts `ciphertext`, `nonce`, `tag` from the packet.
3. Calls `aes_decrypt()` — if the GCM tag doesn't match (data tampered), decryption fails and an error is sent back.
4. Verifies the SHA-256 hash by calling `verify_sha256()`.
5. Passes the plaintext command to `_process_command()`.
6. Encrypts the response and sends it via `_send_encrypted_response()`.

**`_process_command(command, username, session_id)`** — A simple command dispatcher:

| Command | Action | Response |
|---------|--------|----------|
| `PING` | Connectivity check | `"PONG — Server is alive"` |
| `MSG <text>` | Echo message | `"[SERVER ECHO] Message received (N chars): \"text\""` |
| `STATUS` | Session info | Multi-line string with session ID, user, role, uptime, crypto details, active sessions |
| `QUIT` | Disconnect | Returns `None` (signals the tunnel loop to exit) |
| Anything else | Error | `"Unknown command"` with usage help |

**`_send_encrypted_response(sock, session_id, aes_key, seq, text)`** — Helper that takes plaintext response text, encrypts it with AES-GCM, computes its SHA-256 hash, wraps everything in a `VPNPacket` with type `RESPONSE`, and sends it.

---

### 4.4 Client — `client/`

---

#### `client/__init__.py`

**Purpose:** Empty package initializer.

---

#### `client/encryption.py`

**Purpose:** Client-side encryption helper class that wraps the raw crypto utilities with session context.

**Class: `SessionEncryptor`**

This class holds the AES session key and provides high-level, session-aware encryption methods so `client.py` doesn't need to deal with raw crypto details.

| Method | Description |
|--------|-------------|
| `generate_session_key(key_size=32)` | Generates a random AES-256 key using `generate_aes_key()` and stores it internally. |
| `encrypt_session_key(server_public_key_pem)` | Takes the server's RSA public key (PEM bytes), imports it, and encrypts the stored AES key using RSA. Returns the encrypted AES key for transmission. This is the critical key exchange step — the AES key is protected by RSA during transit. |
| `encrypt_message(plaintext)` | Encrypts a message using the stored AES key. Returns `(encrypted_data_dict, sha256_hash)`. |
| `decrypt_message(encrypted_data)` | Decrypts a received message using the stored AES key. Returns the plaintext string. |

---

#### `client/client.py`

**Purpose:** The core VPN client — handles connection, handshake, and interactive communication.

**Class: `VPNClient`**

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `host`, `port` | str, int | Server address to connect to |
| `logger` | VPNLogger | Logger tagged with `CLIENT` source |
| `encryptor` | SessionEncryptor | Manages the AES session key and encryption |
| `socket` | socket | TCP socket connection to server |
| `session_id` | str | UUID assigned by server after authentication |
| `connected` | bool | Whether the tunnel is active |
| `_seq_counter` | int | Outgoing packet sequence number |

**Methods:**

**`connect(username, password)`** — Performs the full handshake:
1. Creates a TCP socket and connects to the server.
2. Sends credentials as JSON via `send_raw()`.
3. Receives auth result. If OK, saves the `session_id`.
4. Receives the server's RSA public key.
5. Generates a random AES-256 key via `self.encryptor.generate_session_key()`.
6. Encrypts the AES key with the RSA public key via `self.encryptor.encrypt_session_key()`.
7. Sends the encrypted AES key to the server.
8. Receives the AES-encrypted `"TUNNEL_READY"` confirmation and decrypts it.
9. If confirmed, sets `self.connected = True` and prints the connection banner.

**`send_command(command)`** — Sends an encrypted command through the tunnel:
1. Encrypts the command with AES-GCM via `self.encryptor.encrypt_message()`.
2. Builds a `VPNPacket` with the ciphertext, nonce, tag, SHA-256 hash, and sequence number.
3. Sends it via `send_packet()`.
4. Receives the response packet via `recv_packet()`.
5. Decrypts the response via `self.encryptor.decrypt_message()`.
6. Verifies the response's SHA-256 hash.
7. Returns the plaintext response string.

**`interactive()`** — Runs the interactive CLI loop. Prompts the user with `🔒 vpn>`, reads input, calls `send_command()`, and displays the response in a formatted box. Continues until `QUIT` is entered or the connection drops.

**`disconnect()`** — Sends a `QUIT` command (if connected), closes the socket, and resets state.

---

### 4.5 Dashboard — `dashboard/`

The dashboard is a **Flask web application** that visualizes all VPN security operations in real time using Server-Sent Events (SSE).

---

#### `dashboard/app.py`

**Purpose:** Flask application with API routes and SSE streaming.

**How it connects to the VPN:** The dashboard reads from the same **global event queue** (`shared/logger.py`) that the server and client write to. Since the server and dashboard run in the same Python process (the dashboard runs on a background thread), they share memory. Every time the server or client logs an event, it's pushed to this queue, and the dashboard SSE endpoint streams it to the browser.

**Routes:**

| Route | Method | Purpose |
|-------|--------|---------|
| `/` | GET | Serves the main dashboard HTML page (`templates/index.html`). |
| `/api/events` | GET | SSE endpoint. Opens a persistent HTTP connection and streams VPN events as `data: {JSON}\n\n` messages. The browser listens to this using the `EventSource` API. Sends keepalive comments (`: keepalive\n\n`) when the queue is empty (every 1 second) to prevent the connection from timing out. |
| `/api/stats` | GET | Returns aggregate statistics as JSON (total packets, bytes encrypted, integrity checks, etc.). |
| `/api/health` | GET | Simple health check endpoint returning `{status: "ok"}`. |

**In-memory stats tracking:** The `_update_stats()` function is called every time an event is consumed from the queue. It categorizes events and increments counters:
- `packet_send` / `packet_recv` → increments packet count and bytes
- `integrity` events → increments integrity check counts
- `auth` events → increments authentication attempt/success counts

---

#### `dashboard/templates/index.html`

**Purpose:** The single-page dashboard HTML. Uses semantic HTML5 structure.

**Sections:**

| Section | HTML ID / Class | What it shows |
|---------|----------------|---------------|
| **Header** | `.header` | Logo, title ("Mini VPN — Security Operations Dashboard"), and a live status indicator dot that changes color (green = active, amber = handshaking, red = error). |
| **Metrics Strip** | `.metrics-strip` | Six cards showing real-time counters: Packets Encrypted, Bytes Encrypted, Integrity Checks (passed/total), Auth Success (passed/total), Active Sessions, Session Uptime. Each has a colored accent bar on top. |
| **Handshake Timeline** | `.handshake-timeline` | Six circular step indicators showing the handshake progression: TCP Connect → Authentication → RSA Key Exchange → AES Key Transfer → Tunnel Verify → Tunnel Active. Steps animate from "pending" (grey, dimmed) to "active" (amber, pulsing) to "completed" (green, glowing). |
| **Live Event Feed** | `.packet-feed` | A scrolling list of security events in reverse chronological order. Each entry shows: timestamp, source (SERVER/CLIENT), message, and a color-coded category badge (crypto/network/auth/success/error). Limited to 100 entries. |
| **Encryption Visualizer** | `.encryption-viz` | Three stacked boxes showing the data transformation pipeline: Plaintext (green box) → AES-256-GCM Encryption → Ciphertext (red box) → SHA-256 Hash → Hash Value (blue box). Updates in real time as data flows through the tunnel. |
| **Session Details** | `.session-info` | A three-column grid showing: Session ID, Username, Encryption method (AES-256-GCM), Key Exchange method (RSA-2048), Integrity method (SHA-256 + GCM Tag), and Duration (live counter). |

---

#### `dashboard/static/style.css`

**Purpose:** Complete CSS styling with a **dark cybersecurity theme**.

**Design system:**
- **Color palette:** Uses CSS custom properties (`--cyan`, `--green`, `--magenta`, `--amber`, `--red`, `--blue`) for a cohesive neon-on-dark look.
- **Typography:** `Inter` for UI text, `JetBrains Mono` for data/code values (loaded from Google Fonts).
- **Background:** Deep navy (`#0a0e17`) with a subtle grid overlay and radial color glows for depth.
- **Glassmorphism:** Cards use `backdrop-filter: blur(16px)` with semi-transparent backgrounds and subtle borders.
- **Animations:**
  - `pulse` — status dot breathing animation.
  - `stepComplete` — handshake step completion bounce.
  - `slideIn` — new packet entries slide in from the left.
  - `scanLine` — a horizontal cyan line sweeps down the screen continuously (CRT/cyber aesthetic).
  - `glow` — subtle pulsing box-shadow on accent elements.
- **Responsive:** CSS Grid layout collapses from 2-column to 1-column below 900px. Metrics grid goes from 6 to 3 to 2 columns.

---

#### `dashboard/static/dashboard.js`

**Purpose:** Client-side JavaScript that drives all dynamic behavior.

**Architecture:** The file follows a clear pattern:
1. **State object** — holds all dashboard state (counters, last plaintext/ciphertext, session info).
2. **DOM cache** — caches element references on load for performance.
3. **SSE connection** — connects to `/api/events` and processes events.
4. **Processing pipeline** — each event triggers updates to multiple UI sections.

**Key functions:**

| Function | Purpose |
|----------|---------|
| `connectSSE()` | Opens an `EventSource` connection to `/api/events`. On each message, parses the JSON and calls `processEvent()`. On error, automatically reconnects after 3 seconds. |
| `processEvent(event)` | Central dispatcher — calls `addPacketEntry()`, `updateHandshakeTimeline()`, `updateMetrics()`, `updateEncryptionViz()`, `updateSessionInfo()`, and `updateConnectionStatus()` for each event. |
| `addPacketEntry()` | Creates a new DOM element for the event and prepends it to the feed (newest first). Applies the `slideIn` animation. Removes entries beyond 100 to prevent memory issues. |
| `updateHandshakeTimeline()` | Monitors event categories and progressively marks handshake steps as completed. For example, when it sees a `key_exchange` category with "decrypted" in the message, it marks step 3 as completed. |
| `updateMetrics()` | Increments packet/byte/integrity/auth counters based on event categories and re-renders the metric cards. |
| `updateEncryptionViz()` | Extracts plaintext previews, ciphertext sizes, and hash values from event details and updates the three visualization boxes. |
| `updateConnectionStatus()` | Changes the header status dot color and text based on connection phase (startup → handshaking → active → disconnected). |
| `updateUptime()` | Called every second via `setInterval`. Calculates elapsed time since tunnel establishment and updates the uptime metric and session duration. |
| `formatBytes()` | Converts raw byte counts to human-readable format (B, KB, MB). |
| `escapeHtml()` | Sanitizes strings before inserting into DOM to prevent XSS. |

---

### 4.6 Shared — `shared/`

---

#### `shared/__init__.py`

**Purpose:** Package initializer. Re-exports `VPNLogger` and `get_logger`.

---

#### `shared/logger.py`

**Purpose:** Thread-safe event logging system that outputs to three destinations simultaneously.

**Class: `VPNLogger`**

Every security event logged goes to **three destinations**:

1. **Console** — Color-coded, formatted output with ANSI escape codes. Each event shows: timestamp, colored symbol, source tag, category, and message. Details are printed as indented sub-items with `└─` tree connectors.

2. **Log file** — Each event is appended as a JSON line to `logs/vpn_server.log` or `logs/vpn_client.log`. This provides a persistent audit trail.

3. **In-memory queue** — Events are pushed to a global `queue.Queue(maxsize=1000)`. If the queue is full, the oldest event is dropped. The dashboard SSE endpoint consumes from this queue.

**Event types and their console colors:**
| Type | Color | Symbol | Used for |
|------|-------|--------|----------|
| `INFO` | Cyan | ● | General information |
| `SUCCESS` | Green | ✔ | Successful operations |
| `WARNING` | Yellow | ⚠ | Non-critical issues |
| `ERROR` | Red | ✖ | Failures |
| `CRYPTO` | Magenta | 🔐 | Cryptographic operations |
| `NETWORK` | Blue | 🌐 | Network events |
| `AUTH` | Orange | 🔑 | Authentication events |

**Thread safety:** File writes are protected by a global `threading.Lock()`. Queue operations use the thread-safe `queue.Queue` class. This is essential because the server handles multiple clients on separate threads, and all of them log through the same logger.

**Convenience methods:** `logger.info()`, `logger.success()`, `logger.crypto()`, `logger.network()`, `logger.auth()`, `logger.error()`, `logger.warning()` — each just calls `self.log()` with the appropriate event type pre-filled.

---

### 4.7 Configuration — `config/`

---

#### `config/config.py`

**Purpose:** Central configuration file. All settings are defined as module-level constants.

| Constant | Default | Description |
|----------|---------|-------------|
| `VPN_HOST` | `'127.0.0.1'` | Server bind address |
| `VPN_PORT` | `5000` | Server TCP port |
| `DASHBOARD_HOST` | `'127.0.0.1'` | Dashboard web server address |
| `DASHBOARD_PORT` | `8080` | Dashboard web server port |
| `RSA_KEY_SIZE` | `2048` | RSA key size in bits |
| `AES_KEY_SIZE` | `32` | AES key size in bytes (256-bit) |
| `SESSION_TIMEOUT` | `300` | Session timeout in seconds |
| `MAX_CLIENTS` | `5` | Maximum concurrent clients |
| `BASE_DIR` | (auto-computed) | Project root directory |
| `USERS_FILE` | `config/users.json` | Path to user database |
| `LOG_DIR` | `logs/` | Path to log directory |

---

#### `config/users.json`

**Purpose:** User database with pre-configured accounts.

**Format:**
```json
{
    "username": {
        "password_hash": "SHA-256 hash of the password",
        "role": "admin or user"
    }
}
```

**Default users:**
| Username | Password | SHA-256 Hash (stored) | Role |
|----------|----------|-----------------------|------|
| `admin` | `admin` | `8c6976e5b541041...` | admin |
| `user1` | `user1pass` | `0a041b9462caa4a...` | user |
| `demo` | `demopass` | `2a97516c354b688...` | user |

Passwords are **never stored in plaintext**. Only their SHA-256 hashes are stored. During authentication, the server hashes the provided password and compares hashes.

---

### 4.8 Entry Points

---

#### `run_server.py`

**Purpose:** Main entry point to start the VPN server and dashboard.

**What it does:**
1. Parses command-line arguments (`--host`, `--port`, `--dashboard-port`, `--no-dashboard`).
2. Prints a startup banner showing configuration.
3. If dashboard is enabled (default), imports `run_dashboard` from `dashboard/app.py` and starts it on a **background daemon thread** on port 8080.
4. Creates a `VPNServer` instance and calls `server.start()` (this is blocking — the main thread runs the accept loop).
5. Handles `Ctrl+C` for graceful shutdown.

**CLI usage:**
```bash
python run_server.py                    # Default: VPN on 5000, dashboard on 8080
python run_server.py --port 5001        # Custom VPN port
python run_server.py --no-dashboard     # Server only, no web UI
python run_server.py --dashboard-port 9090  # Custom dashboard port
```

---

#### `run_client.py`

**Purpose:** Main entry point to connect a VPN client.

**What it does:**
1. Parses command-line arguments (`--host`, `--port`, `--user`, `--pass`).
2. Prints a connection banner.
3. Prompts for username and password (if not provided via CLI args).
4. Creates a `VPNClient` instance and calls `client.connect(username, password)`.
5. If connection succeeds, enters the interactive loop via `client.interactive()`.

**CLI usage:**
```bash
python run_client.py                          # Interactive login prompt
python run_client.py --user admin --pass admin  # Direct login
python run_client.py --host 192.168.1.10        # Connect to remote server
```

---

#### `requirements.txt`

**Purpose:** Lists Python package dependencies.

| Package | Version | Purpose |
|---------|---------|---------|
| `pycryptodome` | ≥ 3.19.0 | Provides RSA, AES-GCM, and secure random number generation. This is the cryptographic backbone of the entire project. |
| `flask` | ≥ 3.0.0 | Lightweight web framework for the dashboard. Handles HTTP routing, template rendering, and SSE streaming. |
| `colorama` | ≥ 0.4.6 | Enables ANSI color codes on Windows terminals. Without this, the colored console output may not render properly on Windows. |

---

## 5. Cryptographic Mechanisms

### 5.1 Hybrid Encryption

The system uses **hybrid encryption** — a combination of asymmetric and symmetric cryptography:

| Phase | Algorithm | Purpose | Speed |
|-------|-----------|---------|-------|
| **Key Exchange** | RSA-2048 (PKCS1_OAEP) | Securely transport the AES key from client to server | Slow (only used once per session) |
| **Data Encryption** | AES-256-GCM | Encrypt all tunnel traffic | Fast (used for every message) |
| **Integrity** | SHA-256 + GCM Tag | Detect tampering | Fast |

**Why not just RSA?** RSA can only encrypt data smaller than the key size (about 214 bytes for 2048-bit RSA with OAEP padding). It's also ~1000x slower than AES. So we use RSA just to exchange a small AES key securely, then use AES for all actual data.

**Why not just AES?** AES is symmetric — both sides need the same key. But how do you share that key over an insecure network? You can't send it in plaintext (an attacker would see it). RSA solves this: the server sends its public key (which is safe to expose), the client encrypts the AES key with it, and only the server's private key can decrypt it.

### 5.2 AES-GCM Authenticated Encryption

AES-GCM (Galois/Counter Mode) combines:
- **CTR mode** for encryption (counter-based, stream cipher style).
- **GHASH** for authentication (polynomial hashing over GF(2^128)).

Each encryption produces:
- **Ciphertext** — the encrypted data.
- **Nonce** — a 16-byte random value ensuring unique ciphertexts.
- **Tag** — a 16-byte authentication code that detects any modification.

If an attacker modifies even one bit of the ciphertext, the tag check will fail and `decrypt_and_verify()` will raise an exception.

### 5.3 PKCS1_OAEP Padding

Raw RSA (textbook RSA) is vulnerable to several attacks. OAEP (Optimal Asymmetric Encryption Padding) adds randomized padding before encryption, which:
- Prevents chosen-ciphertext attacks.
- Ensures identical plaintexts produce different ciphertexts.
- Is the industry standard for RSA encryption (recommended by NIST, PKCS#1 v2).

---

## 6. Packet Structure & Protocol

### 6.1 Wire Format

Every TCP transmission uses **length-prefix framing**:

```
Byte 0-3:   [uint32 big-endian] Length of payload in bytes
Byte 4..N:  [JSON UTF-8] The payload data
```

### 6.2 Handshake Messages (Raw JSON)

During the handshake, messages are sent as raw JSON (not VPNPackets):

| Message | Direction | Content |
|---------|-----------|---------|
| Credentials | Client → Server | `{"username": "admin", "password": "admin"}` |
| Auth Result | Server → Client | `{"status": "OK", "session_id": "uuid", "role": "admin"}` |
| RSA Public Key | Server → Client | PEM-encoded bytes |
| Encrypted AES Key | Client → Server | Base64-encoded RSA-encrypted AES key |
| Tunnel Confirmation | Server → Client | AES-encrypted `"TUNNEL_READY"` as JSON dict |

### 6.3 Tunnel Messages (VPNPacket JSON)

After the tunnel is established, all messages use the `VPNPacket` structure:

```json
{
    "session_id":        "95c5e2f9-aef6-4f0f-ba7e-a6f6562f947e",
    "timestamp":         "2026-04-02T11:08:59.123456+00:00",
    "msg_type":          "COMMAND",
    "sequence_number":   0,
    "encrypted_payload": "dGhpcyBpcyBiYXNlNjQgZW5jb2RlZA==",
    "nonce":             "YWJjZGVmZ2hpamts",
    "tag":               "bW5vcHFyc3R1dnd4",
    "hash_value":        "906055e56391a936...64-char hex string..."
}
```

---

## 7. Security Analysis

| Threat | Mitigation | Implementation |
|--------|-----------|----------------|
| **Eavesdropping** | All data encrypted with AES-256-GCM | `aes_utils.py` → `aes_encrypt()` |
| **Man-in-the-Middle (Key Exchange)** | RSA encryption of AES key | `rsa_utils.py` → `rsa_encrypt()` |
| **Data Tampering** | GCM authentication tag + SHA-256 hash | `aes_decrypt()` + `verify_sha256()` |
| **Password Theft** | SHA-256 hashed storage | `users.json` stores hashes only |
| **Replay Attacks** | Sequence numbers + unique nonces | `VPNPacket.sequence_number` + GCM nonce |
| **Brute Force Auth** | Logged authentication attempts | `logger.py` → audit trail |

---

## 8. How to Run

### Prerequisites
- Python 3.10 or newer
- pip (Python package manager)

### Installation
```bash
cd "mini_vpn draft2"
pip install -r requirements.txt
```

### Running
```bash
# Terminal 1 — Start Server + Dashboard
python run_server.py

# Terminal 2 — Connect Client
python run_client.py

# Browser — Open Dashboard
http://127.0.0.1:8080
```

### Default Credentials
| Username | Password |
|----------|----------|
| admin | admin |
| user1 | user1pass |
| demo | demopass |

### Available Commands (after connecting)
| Command | Description |
|---------|-------------|
| `PING` | Test server connectivity |
| `MSG <text>` | Send an encrypted message |
| `STATUS` | View session security details |
| `QUIT` | Disconnect from VPN |

---

## 9. Technologies Used

| Technology | Version | Purpose |
|-----------|---------|---------|
| **Python** | 3.10+ | Core programming language |
| **PyCryptodome** | 3.19+ | RSA, AES-GCM, secure random generation |
| **Flask** | 3.0+ | Dashboard web server |
| **TCP Sockets** | stdlib | Network communication |
| **hashlib** | stdlib | SHA-256 hashing |
| **threading** | stdlib | Multi-client support, concurrent dashboard |
| **HTML5/CSS3/JS** | — | Dashboard frontend |
| **Server-Sent Events** | — | Real-time dashboard updates |
| **JSON** | stdlib | Data serialization |

---

## 10. Limitations & Future Scope

### Limitations
- **Not an OS-level VPN** — does not route or tunnel actual network traffic at the IP layer.
- **No certificate authority** — RSA public key is trusted on first use (vulnerable to MITM on first connection).
- **Limited scalability** — uses threads per client (suitable for demos, not production).
- **No persistent sessions** — re-keying and session resumption are not implemented.
- **Password hashing** — uses plain SHA-256 instead of bcrypt/scrypt (adequate for demo, not production).

### Future Enhancements
- Multi-client GUI dashboard with per-client monitoring.
- TLS certificate validation for MITM protection.
- bcrypt/Argon2 for password hashing.
- Session resumption and re-keying.
- File transfer support.
- Traffic analysis dashboard with packet size/frequency graphs.
- Rate limiting and brute-force protection.

---

*Document prepared for the Mini VPN cybersecurity project. This system is intended for educational purposes to demonstrate cryptographic and networking concepts.*
