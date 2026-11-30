# Network Layer (Phase 3)

## Layers

Each layer imports only the layers below it. Tests NT-11 and NT-12 enforce this.

```
app/voice_link.py      audio <-> PayloadCodec <-> MessageChannel   (the only place joining audio + network)
net/handshake.py       ParameterHandshake (Phase 3) -> replaced by the authenticated handshake in Phase 4
net/channel.py         MessageChannel: 32-B header, seq, replay/reorder rejection, session id, PING/PONG RTT, BYE
net/connection.py      Connection: one TCP socket, reader + writer threads, bounded queues, status, timeouts
net/endpoints.py       Listener (bind/listen/accept, rejects extra clients), connect() with retry/backoff
protocol/framing.py    u32 length prefix; incremental decoder (partial + coalesced input), size limits
protocol/header.py     32-byte header (becomes AES-GCM AAD in Phase 4)
protocol/codec.py      PayloadCodec interface (encoded_length / encode(header) / decode(header))
testing/insecure_plaintext.py   TEST HARNESS ONLY: plaintext codec (never imported by app code)
```

**Independence.** `protocol/` and `net/` do not import crypto, audio, GUI or the test harness.

**One link, both directions.** A single TCP connection per link carries traffic in both directions.

## Wire format

```
| u32 length = 32 + body | header 32 B | body (0..8192 B) |
header: "SV" | ver=1 | type | direction | flags | reserved(2)=0 | session_id(8) | seq u64 | send_time_ms u32 | payload_len u32
types: HELLO=1 HELLO_ACK=2 CONFIRM=3 AUDIO=4 PING=5 PONG=6 BYE=7      flags: 0x01 = END_OF_STREAM
```

**Length checks.** The length field must be between 32 and 8224. It is checked as soon as the 4-byte prefix arrives, before any memory is reserved for the frame. A bad length fails the connection, because the stream can no longer be resynchronised.

**Header checks** (the bad frame is dropped and counted, but the link stays up):
- magic, version, reserved bits, message type and direction;
- `payload_len` must equal the body length;
- the session id, once it is locked after the handshake;
- the sequence number must be greater than the last one accepted. A smaller or equal value counts as a replay or reorder; a jump counts the missing numbers as gaps.

## Connection lifecycle and threads

```
CONNECTED --close()--> CLOSING --flush, SHUT_WR, wait peer EOF (<= linger)--> CLOSED
    any error (reset, framing error, idle timeout, send timeout) -----------> FAILED(reason)
```

**Reader thread.** It waits for data with `select()` (0.1 s poll), then calls `recv()`. Bytes go into the `FrameDecoder` and complete frames into the receive queue (256 frames). When that queue is full, the reader waits, so TCP flow control slows the peer down. If nothing is received for 5 s, the connection fails with an idle timeout. The channel sends a PING every 1 s, so a healthy link is never idle.

**Writer thread.** It takes frames from the send queue (64 frames) and calls `sendall()` with a 5 s send timeout. Each send uses one of two policies:
- `block` waits for queue space and raises `SendQueueFull` on timeout;
- `drop_oldest` (used for live audio) discards the oldest queued frame and counts it. The receiver then sees that frame as a seq gap.

**Socket options.** `TCP_NODELAY` and `SO_KEEPALIVE` are on. The listener uses `SO_EXCLUSIVEADDRUSE` (Windows).

**Closing.** `close()` can be called more than once. Teardown always closes the socket and joins both threads.

**BYE.** `MessageChannel.close()` sends BYE first, then closes the connection gracefully.

**Extra clients.** While a link is active, the listener accepts and immediately closes any additional client (`reject_extra_connections`).

## Secure mode (Phase 4, the normal mode)

**Creating the channel.** Use `MessageChannel(conn, role, secure=True)`. `SecureHandshake` then installs an AES-256-GCM `FrameProtector`; see `docs/crypto_models.md` §6.

**What is protected.** After the handshake, every message except HELLO and HELLO_ACK is sealed. That includes PING, PONG and BYE.

**Processing order for each received frame:**
1. Verify the tag. If it fails, count an `auth_failure` and drop the frame.
2. Check the sequence number (replay protection). This runs on authenticated frames only.
3. Deliver the frame.

**Frames arriving early.** Protected frames that arrive before the keys are ready are held, up to a limit, and processed once the keys are installed.

**Too many failures.** More than 50 authentication failures within 5 seconds aborts the link.

**Refusals.** `VoiceLink` refuses to start unless the channel is secure, protected and confirmed. The insecure plaintext codec is refused on a secure channel.

**Commands:**
```powershell
.\.venv\Scripts\python.exe tools\keygen.py new keys\lab.svkey
```
```powershell
.\.venv\Scripts\python.exe tools\net_demo.py listen --host 127.0.0.1 --port 50011 --key-file keys\lab.svkey --source-wav recordings\fixtures\chirp_5s.wav --sink-wav recordings\sec_rx_at_dest.wav --overwrite
```
```powershell
.\.venv\Scripts\python.exe tools\net_demo.py connect --host 127.0.0.1 --port 50011 --key-file keys\lab.svkey --source-wav recordings\fixtures\speech_like_60s.wav --sink-wav recordings\sec_rx_at_source.wav --expect-wav recordings\fixtures\chirp_5s.wav --seconds 15 --overwrite
```

**Live audio and the LAN.** In secure mode you can use the microphone (`--source-mic`) and the speakers (`--sink-speaker`). For the two-laptop LAN test, use `--key-file` on both laptops in place of the `--insecure-plaintext-lab` flags. Copy the same `.svkey` to both laptops by USB.

## Plaintext test harness (Phase 3 only)

`InsecurePlaintextCodec` sends raw PCM with no protection. These guards apply:

- It must be constructed with `allow_insecure_plaintext=True`.
- `VoiceLink` calls `enforce_insecure_policy`. Both endpoints must be loopback (127.x), unless the `--insecure-plaintext-lab` flag is used. That flag permits only private or link-local addresses.
- The live microphone is always refused in plaintext mode. Only synthetic or WAV fixtures may be sent.
- Every run prints `*** INSECURE PLAINTEXT TEST MODE ... ***`.
- Phase 4 replaces this codec with Affine → Playfair → AES-256-GCM. The normal application path never offers plaintext.

## Local commands (PowerShell, project root, two terminals)

**Terminal 1 (destination / listener):**
```powershell
.\.venv\Scripts\python.exe tools\net_demo.py listen --host 127.0.0.1 --port 50001 --insecure-plaintext-localhost --source-wav recordings\fixtures\chirp_5s.wav --sink-wav recordings\net_rx_at_dest.wav --overwrite
```

**Terminal 2 (source / connector):**
```powershell
.\.venv\Scripts\python.exe tools\net_demo.py connect --host 127.0.0.1 --port 50001 --insecure-plaintext-localhost --source-wav recordings\fixtures\speech_like_60s.wav --sink-wav recordings\net_rx_at_source.wav --expect-wav recordings\fixtures\chirp_5s.wav --seconds 15 --overwrite
```

**Connectivity only (no audio, no plaintext flag needed):** `listen ... --ping-only` and `connect ... --ping-only`.

**Other options:**
- `--fast`: no real-time pacing and a lossless send policy (used by tests).
- `--sink-speaker`: play received audio on the speakers.
- `-v`: log connection events.

## Two-laptop direct LAN test (fixtures only)

1. Connect both laptops to the same authorized Wi-Fi network or hotspot.
   - The hotspot must allow client-to-client traffic.
   - In Windows, set the network profile to **Private**.
   - On each laptop, run `ipconfig` and note the IPv4 address (for example, B = 192.168.1.20).
2. On **laptop B (listener)**, once, from an **administrator** PowerShell:
   ```powershell
   New-NetFirewallRule -DisplayName "SecureVoice 12347" -Direction Inbound -Protocol TCP -LocalPort 12347 -Profile Private -Action Allow
   ```
3. On laptop B:
   ```powershell
   .\.venv\Scripts\python.exe tools\net_demo.py listen --host 0.0.0.0 --port 12347 --ping-only --seconds 10
   ```
4. On **laptop A**, check that B is reachable, then connect:
   ```powershell
   Test-NetConnection 192.168.1.20 -Port 12347
   ```
   ```powershell
   .\.venv\Scripts\python.exe tools\net_demo.py connect --host 192.168.1.20 --port 12347 --ping-only --seconds 10
   ```
   Expected: `HANDSHAKE OK` on both laptops, then RTT figures.
5. **Fixture audio over the LAN.** This is plaintext, so use synthetic or WAV fixtures only, never the microphone.
   - On B:
     ```powershell
     .\.venv\Scripts\python.exe tools\net_demo.py listen --host 0.0.0.0 --port 12347 --insecure-plaintext-lab --source-wav recordings\fixtures\chirp_5s.wav --sink-wav recordings\lan_rx_at_B.wav --overwrite
     ```
   - On A:
     ```powershell
     .\.venv\Scripts\python.exe tools\net_demo.py connect --host 192.168.1.20 --port 12347 --insecure-plaintext-lab --source-wav recordings\fixtures\speech_like_60s.wav --sink-wav recordings\lan_rx_at_A.wav --expect-wav recordings\fixtures\chirp_5s.wav --seconds 20 --overwrite
     ```
   - Expected: `STREAMS COMPLETE`, and `BYTE-EXACT ... PASS` on A.
   - The fixtures come from `tools\audio_demo.py make-fixtures`. Generate them on each laptop, or copy the `recordings\fixtures` folder across.
6. **Troubleshooting:**
   - `actively refused` means the listener is not running, the port is wrong, or the firewall is blocking it.
   - A timeout usually means client isolation or a different subnet.
   - `localhost-only` means you used `--insecure-plaintext-localhost` on a LAN address. Use `--insecure-plaintext-lab` instead.
7. **Afterwards**, remove the firewall rule if you want:
   ```powershell
   Remove-NetFirewallRule -DisplayName "SecureVoice 12347"
   ```
