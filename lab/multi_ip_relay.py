"""Bounded HTTP/1.x multi-IP lab relay for Kunato ARTEX testing.

When `--ip-pool N` (N > 1) is selected on the ARTEX lab lane, this relay sits
on the host dummy interface in front of Kunato, strips any client-supplied
`X-Real-IP` header, injects a simulated client IP from an RFC 5737 TEST-NET-3
pool (`203.0.113.10..`), and rotates the pool according to the selected policy
(`on-429`, `round-robin`, or `per-n`). Kunato resolves the client IP strictly
from the Docker `front` gateway via `client_ip: { trusted_proxies: [<gw>/32],
header: x-real-ip }`, leaving in-container probes unaffected.
"""

import ipaddress
import re
import socket
import socketserver
import threading

MAX_HEADER_BYTES = 65536
_HEADER_NAME_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CTL_VALUE_RE = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
MAX_KEEPALIVE_REQUESTS = 100
CLIENT_IDLE_TIMEOUT = 30.0
UPSTREAM_TIMEOUT = 30.0
IO_CHUNK_SIZE = 65536

DEFAULT_POOL_BASE = "203.0.113.10"
MAX_IP_POOL = 64
ROTATION_MODES = ("on-429", "round-robin", "per-n")


def build_ip_pool(count, *, base=DEFAULT_POOL_BASE):
    """Return `count` consecutive IPv4 addresses starting at `base`."""
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= MAX_IP_POOL:
        raise ValueError(f"--ip-pool must be between 1 and {MAX_IP_POOL}")
    start = ipaddress.IPv4Address(base)
    last_octet = int(start) & 0xFF
    if last_octet + count - 1 > 254:
        raise ValueError("IP pool overflows its /24 test subnet")
    return [str(start + offset) for offset in range(count)]


class IpRotator:
    """Thread-safe simulated client IP pool with rotation statistics."""

    def __init__(self, pool, *, mode="on-429", rotate_every=5):
        if not pool:
            raise ValueError("IP pool must not be empty")
        if mode not in ROTATION_MODES:
            raise ValueError(
                f"Unsupported IP rotation mode {mode!r}; "
                f"choose from {', '.join(ROTATION_MODES)}"
            )
        if not isinstance(rotate_every, int) or isinstance(rotate_every, bool) or rotate_every < 1:
            raise ValueError("--ip-rotate-every must be >= 1")
        self.pool = list(pool)
        self.mode = mode
        self.rotate_every = rotate_every
        self._lock = threading.Lock()
        self._index = 0
        self._requests_on_current = 0
        self._total_requests = 0
        self._rotations = 0
        self._per_ip = {
            ip: {"requests": 0, "status_403": 0, "status_429": 0}
            for ip in self.pool
        }

    def select(self):
        """Return `(ip, index)` for the next outbound request."""
        with self._lock:
            index = self._index
            ip = self.pool[index]
            if self.mode == "round-robin":
                if len(self.pool) > 1:
                    self._index = (self._index + 1) % len(self.pool)
                    self._rotations += 1
            elif self.mode == "per-n":
                self._requests_on_current += 1
                if self._requests_on_current >= self.rotate_every and len(self.pool) > 1:
                    self._requests_on_current = 0
                    self._index = (self._index + 1) % len(self.pool)
                    self._rotations += 1
            return ip, index

    def observe(self, ip, index, status_code):
        """Record an upstream HTTP response and rotate on 429 when configured."""
        with self._lock:
            self._total_requests += 1
            bucket = self._per_ip.setdefault(
                ip, {"requests": 0, "status_403": 0, "status_429": 0}
            )
            bucket["requests"] += 1
            if status_code == 403:
                bucket["status_403"] += 1
            elif status_code == 429:
                bucket["status_429"] += 1
                if (
                    self.mode == "on-429"
                    and len(self.pool) > 1
                    and index == self._index
                ):
                    self._index = (self._index + 1) % len(self.pool)
                    self._rotations += 1

    def snapshot(self):
        """Return a JSON-serializable summary of multi-IP relay activity."""
        with self._lock:
            return {
                "enabled": len(self.pool) > 1,
                "pool_size": len(self.pool),
                "pool": list(self.pool),
                "rotation": self.mode,
                "rotate_every": self.rotate_every if self.mode == "per-n" else None,
                "active_ip": self.pool[self._index],
                "total_requests": self._total_requests,
                "rotations": self._rotations,
                "per_ip": {
                    ip: dict(counts) for ip, counts in self._per_ip.items()
                },
            }


def _read_until_header_end(sock, leftover):
    """Read bytes until `\\r\\n\\r\\n` or return `(None, b'')` on clean EOF."""
    buf = bytearray(leftover)
    while True:
        marker = buf.find(b"\r\n\r\n")
        if marker != -1:
            end = marker + 4
            return bytes(buf[:end]), bytes(buf[end:])
        if len(buf) >= MAX_HEADER_BYTES:
            raise ValueError("HTTP header block exceeded limit")
        chunk = sock.recv(min(IO_CHUNK_SIZE, MAX_HEADER_BYTES - len(buf)))
        if not chunk:
            if not buf:
                return None, b""
            raise ValueError("Truncated HTTP header block")
        buf.extend(chunk)


def _parse_headers(header_block):
    """Parse start line and raw header tuples `(name_bytes, value_bytes)`."""
    lines = header_block[:-4].split(b"\r\n")
    if not lines or not lines[0]:
        raise ValueError("Empty HTTP start line")
    start_line = lines[0]
    if _CTL_VALUE_RE.search(start_line):
        raise ValueError("Control character in HTTP start line")
    headers = []
    for line in lines[1:]:
        if line.startswith((b" ", b"\t")):
            raise ValueError("Obsolete HTTP header line folding is not allowed")
        if b":" not in line:
            raise ValueError("Malformed HTTP header line")
        name, value = line.split(b":", 1)
        if not _HEADER_NAME_RE.match(name):
            raise ValueError("Invalid HTTP header name")
        if _CTL_VALUE_RE.search(value):
            raise ValueError("Control character in HTTP header value")
        headers.append((name, value.strip(b" \t")))
    return start_line, headers


def _header_values(headers, lower_name):
    return [value for name, value in headers if name.lower() == lower_name]


def _is_chunked(headers):
    for value in _header_values(headers, b"transfer-encoding"):
        tokens = [part.strip().lower() for part in value.split(b",")]
        if b"chunked" in tokens:
            return True
    return False


def _content_length(headers):
    values = _header_values(headers, b"content-length")
    if not values:
        return None
    parsed = None
    for raw in values:
        for item in raw.split(b","):
            token = item.strip()
            if not token or not token.isdigit():
                raise ValueError("Invalid Content-Length")
            length = int(token)
            if parsed is not None and parsed != length:
                raise ValueError("Conflicting Content-Length headers")
            parsed = length
    return parsed


def _connection_tokens(headers):
    tokens = set()
    for value in _header_values(headers, b"connection"):
        for part in value.split(b","):
            token = part.strip().lower()
            if token:
                tokens.add(token)
    return tokens


def _forward_exact(src, dst, leftover, remaining):
    """Forward exactly `remaining` bytes from `(leftover, src)` to `dst`."""
    if leftover:
        take = min(len(leftover), remaining)
        dst.sendall(leftover[:take])
        leftover = leftover[take:]
        remaining -= take
    while remaining > 0:
        chunk = src.recv(min(IO_CHUNK_SIZE, remaining))
        if not chunk:
            raise EOFError("Unexpected EOF while forwarding fixed-length body")
        dst.sendall(chunk)
        remaining -= len(chunk)
    return leftover


def _read_line(src, buf):
    """Read one CRLF-terminated line from `(buf, src)`."""
    while True:
        idx = buf.find(b"\r\n")
        if idx != -1:
            line = bytes(buf[:idx + 2])
            del buf[:idx + 2]
            return line
        if len(buf) > MAX_HEADER_BYTES:
            raise ValueError("Chunk line exceeded limit")
        chunk = src.recv(IO_CHUNK_SIZE)
        if not chunk:
            raise EOFError("Unexpected EOF inside chunked stream")
        buf.extend(chunk)


def _forward_chunked(src, dst, leftover):
    """Forward an HTTP/1.1 chunked body and return any trailing unread bytes."""
    buf = bytearray(leftover)
    while True:
        size_line = _read_line(src, buf)
        dst.sendall(size_line)
        size_token = size_line[:-2].split(b";", 1)[0].strip()
        if not size_token:
            raise ValueError("Empty chunk size")
        size = int(size_token, 16)
        if size == 0:
            while True:
                trailer = _read_line(src, buf)
                dst.sendall(trailer)
                if trailer == b"\r\n":
                    return bytes(buf)
        need = size + 2  # payload + trailing CRLF
        if buf:
            take = min(len(buf), need)
            dst.sendall(buf[:take])
            del buf[:take]
            need -= take
        while need > 0:
            chunk = src.recv(min(IO_CHUNK_SIZE, need))
            if not chunk:
                raise EOFError("Unexpected EOF inside chunk payload")
            dst.sendall(chunk)
            need -= len(chunk)


def _forward_until_eof(src, dst, leftover):
    if leftover:
        dst.sendall(leftover)
    while True:
        chunk = src.recv(IO_CHUNK_SIZE)
        if not chunk:
            break
        dst.sendall(chunk)


def _pipe_bidirectional(sock_a, sock_b, extra_a=b"", extra_b=b""):
    if extra_a:
        sock_b.sendall(extra_a)
    if extra_b:
        sock_a.sendall(extra_b)

    def pump(source, sink):
        try:
            while True:
                data = source.recv(IO_CHUNK_SIZE)
                if not data:
                    break
                sink.sendall(data)
        except OSError:
            pass
        finally:
            try:
                sink.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    threads = [
        threading.Thread(target=pump, args=(sock_a, sock_b), daemon=True),
        threading.Thread(target=pump, args=(sock_b, sock_a), daemon=True),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


class MultiIpForwarder(socketserver.ThreadingTCPServer):
    """Bounded HTTP/1.x relay injecting rotating `X-Real-IP` headers."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, server_address, target, rotator, *,
                 header_name="X-Real-IP", limit=64):
        self.target = target
        self.rotator = rotator
        self.header_name = header_name.encode("ascii")
        self.header_name_lower = self.header_name.lower()
        self.limit = threading.BoundedSemaphore(limit)
        super().__init__(server_address, MultiIpForwarderHandler)

    def process_request(self, request, client_address):
        if not self.limit.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.limit.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.limit.release()


class MultiIpForwarderHandler(socketserver.BaseRequestHandler):
    """Forward HTTP/1.x exchanges with per-request `X-Real-IP` injection."""

    def handle(self):
        client = self.request
        client.settimeout(CLIENT_IDLE_TIMEOUT)
        leftover = b""
        for _ in range(MAX_KEEPALIVE_REQUESTS):
            try:
                raw_head, leftover = _read_until_header_end(client, leftover)
            except (OSError, ValueError):
                return
            if raw_head is None:
                return
            try:
                start_line, headers = _parse_headers(raw_head)
                parts = start_line.split(b" ")
                if len(parts) != 3 or not parts[2].startswith(b"HTTP/1."):
                    return
                method = parts[0].upper()
                version = parts[2]
                conn_tokens = _connection_tokens(headers)
                is_upgrade = b"upgrade" in conn_tokens and bool(_header_values(headers, b"upgrade"))
                client_keep_alive = (
                    (version == b"HTTP/1.1" and b"close" not in conn_tokens)
                    or (version == b"HTTP/1.0" and b"keep-alive" in conn_tokens)
                )
                te_values = _header_values(headers, b"transfer-encoding")
                if te_values and _header_values(headers, b"content-length"):
                    return
                req_chunked = _is_chunked(headers)
                if te_values and not req_chunked:
                    return
                req_length = None if req_chunked else _content_length(headers)
            except ValueError:
                return

            client_ip, ip_index = self.server.rotator.select()
            outbound_lines = [start_line]
            for name, value in headers:
                low = name.lower()
                if low == self.server.header_name_lower:
                    continue
                if not is_upgrade and low == b"connection":
                    continue
                outbound_lines.append(name + b": " + value)
            if not is_upgrade:
                outbound_lines.append(b"Connection: close")
            outbound_lines.append(self.server.header_name + b": " + client_ip.encode("ascii"))
            outbound_head = b"\r\n".join(outbound_lines) + b"\r\n\r\n"

            upstream = None
            try:
                upstream = socket.create_connection(self.server.target, timeout=UPSTREAM_TIMEOUT)
                upstream.settimeout(UPSTREAM_TIMEOUT)
                upstream.sendall(outbound_head)
                if req_chunked:
                    leftover = _forward_chunked(client, upstream, leftover)
                elif req_length:
                    leftover = _forward_exact(client, upstream, leftover, req_length)

                up_leftover = b""
                while True:
                    resp_head, up_leftover = _read_until_header_end(upstream, up_leftover)
                    if resp_head is None:
                        return
                    resp_start, resp_headers = _parse_headers(resp_head)
                    resp_parts = resp_start.split(b" ", 2)
                    if len(resp_parts) < 2 or not resp_parts[1].isdigit():
                        return
                    status_code = int(resp_parts[1])
                    if 100 <= status_code < 200 and status_code != 101:
                        client.sendall(resp_head)
                        continue
                    break

                self.server.rotator.observe(client_ip, ip_index, status_code)

                if status_code == 101 and is_upgrade:
                    client.sendall(resp_head)
                    client.settimeout(None)
                    upstream.settimeout(None)
                    _pipe_bidirectional(client, upstream, leftover, up_leftover)
                    return

                resp_te_values = _header_values(resp_headers, b"transfer-encoding")
                if resp_te_values and _header_values(resp_headers, b"content-length"):
                    return
                resp_chunked = _is_chunked(resp_headers)
                resp_length = None if resp_chunked else _content_length(resp_headers)
                no_body = (
                    method == b"HEAD"
                    or status_code in (204, 304)
                    or (100 <= status_code < 200)
                )
                eof_framed = not no_body and not resp_chunked and resp_length is None
                keep_client = client_keep_alive and not eof_framed

                # Forward upstream headers, preserving keep-alive framing for
                # the client when the response length is explicit.
                client_resp_lines = [resp_start]
                for name, value in resp_headers:
                    if name.lower() == b"connection":
                        continue
                    client_resp_lines.append(name + b": " + value)
                client_resp_lines.append(
                    b"Connection: keep-alive" if keep_client else b"Connection: close"
                )
                client.sendall(b"\r\n".join(client_resp_lines) + b"\r\n\r\n")

                if no_body:
                    pass
                elif resp_chunked:
                    _forward_chunked(upstream, client, up_leftover)
                elif resp_length is not None:
                    _forward_exact(upstream, client, up_leftover, resp_length)
                else:
                    _forward_until_eof(upstream, client, up_leftover)
                    return

                if not keep_client:
                    return
            except (OSError, EOFError, ValueError):
                return
            finally:
                if upstream is not None:
                    try:
                        upstream.close()
                    except OSError:
                        pass
