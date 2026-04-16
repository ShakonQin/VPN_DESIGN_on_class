"""
vpn_server.py - 多客户端 VPN 服务端
支持：多客户端并发、虚拟 IP 分配、AES-256-GCM 加密、优雅关闭
"""
import socket
import struct
import threading
import logging
import time
from pytap2 import TapDevice
from crypto import DiffieHellman, AESCipher, generate_mac, verify_mac, AUTH_SECRET, derive_key
from config import SERVER_PORT, VPN_SERVER_IP, VPN_SUBNET, CLIENT_IP_START, CLIENT_IP_END

logging.basicConfig(format="[%(asctime)s] %(levelname)-5s %(message)s", datefmt="%H:%M:%S", level=logging.INFO)
log = logging.getLogger("server")

# ── TCP 粘包处理 ──────────────────────────────────────────────
def send_packet(sock, data: bytes):
    sock.sendall(struct.pack("!H", len(data)) + data)

def recv_packet(sock) -> bytes | None:
    buf = b""
    while len(buf) < 2:
        chunk = sock.recv(2 - len(buf))
        if not chunk:
            return None
        buf += chunk
    length = struct.unpack("!H", buf)[0]
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            return None
        data += chunk
    return data

# ── IP 包解析 ─────────────────────────────────────────────────
def get_dst_ip(packet: bytes) -> str | None:
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        return None
    return f"{packet[16]}.{packet[17]}.{packet[18]}.{packet[19]}"

def get_src_ip(packet: bytes) -> str | None:
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        return None
    return f"{packet[12]}.{packet[13]}.{packet[14]}.{packet[15]}"

# ── 客户端管理 ────────────────────────────────────────────────
class ClientManager:
    def __init__(self):
        self._lock = threading.Lock()
        self._clients: dict[str, dict] = {}   # virtual_ip -> {sock, cipher, addr}
        self._used_ips: set[int] = set()

    def alloc_ip(self) -> str | None:
        with self._lock:
            for i in range(CLIENT_IP_START, CLIENT_IP_END + 1):
                if i not in self._used_ips:
                    self._used_ips.add(i)
                    return VPN_SUBNET.format(i)
        return None

    def add(self, vip: str, sock, cipher: AESCipher, addr):
        with self._lock:
            self._clients[vip] = {"sock": sock, "cipher": cipher, "addr": addr, "connected_at": time.time()}
        log.info(f"客户端 {addr} 已连接，分配虚拟 IP: {vip}")

    def remove(self, vip: str):
        with self._lock:
            if vip in self._clients:
                idx = int(vip.split(".")[-1])
                self._used_ips.discard(idx)
                del self._clients[vip]
        log.info(f"客户端 {vip} 已断开")

    def get(self, vip: str) -> dict | None:
        with self._lock:
            return self._clients.get(vip)

    def all_clients(self) -> list[dict]:
        with self._lock:
            return list(self._clients.items())

    def count(self) -> int:
        with self._lock:
            return len(self._clients)

# ── 数据转发线程 ──────────────────────────────────────────────
def client_to_tap(vip: str, sock, cipher: AESCipher, mac_key: bytes, tap, manager: ClientManager):
    """从客户端接收数据 → 解密 → 写入 TAP"""
    try:
        while True:
            packet = recv_packet(sock)
            if not packet:
                break
            try:
                raw = cipher.decrypt(packet)
            except Exception:
                log.warning(f"[{vip}] 解密失败，丢弃数据包")
                continue
            tap.write(raw)
    except Exception as e:
        log.debug(f"[{vip}] 接收线程退出: {e}")
    finally:
        manager.remove(vip)
        try:
            sock.close()
        except Exception:
            pass

def tap_to_clients(tap, manager: ClientManager):
    """从 TAP 读取数据 → 按目标 IP 路由 → 加密发送给对应客户端"""
    while True:
        try:
            raw = tap.read()
            dst = get_dst_ip(raw)
            if dst is None:
                continue
            client = manager.get(dst)
            if client:
                try:
                    encrypted = client["cipher"].encrypt(raw)
                    send_packet(client["sock"], encrypted)
                except Exception as e:
                    log.warning(f"发送到 {dst} 失败: {e}")
        except Exception as e:
            log.error(f"TAP 读取错误: {e}")
            break

# ── 握手流程 ──────────────────────────────────────────────────
def handshake(sock, addr) -> tuple[str, AESCipher, bytes] | None:
    """完成 DH 握手，返回 (virtual_ip_assigned, cipher, mac_key)"""
    try:
        # 1. 接收客户端公钥 + 签名
        data = recv_packet(sock)
        if not data or len(data) < 33:
            return None
        client_pub_bytes, client_sig = data[:-32], data[-32:]
        if not verify_mac(AUTH_SECRET, client_pub_bytes, client_sig):
            log.warning(f"[{addr}] 身份认证失败：非法客户端")
            return None

        # 2. 发送服务端公钥 + 签名
        dh = DiffieHellman()
        server_pub_bytes = dh.get_public_key_bytes()
        server_sig = generate_mac(AUTH_SECRET, server_pub_bytes)
        send_packet(sock, server_pub_bytes + server_sig)

        # 3. 计算共享密钥，派生加密密钥
        client_pub = int.from_bytes(client_pub_bytes, "big")
        shared_secret = dh.generate_shared_secret(client_pub)
        enc_key = derive_key(shared_secret, b"aes-gcm-encryption-key")
        mac_key = derive_key(shared_secret, b"hmac-mac-key")
        cipher = AESCipher.__new__(AESCipher)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        cipher.aesgcm = AESGCM(enc_key)

        log.info(f"[{addr}] 握手成功")
        return cipher, mac_key
    except Exception as e:
        log.error(f"[{addr}] 握手异常: {e}")
        return None

# ── 主服务端 ──────────────────────────────────────────────────
def handle_client(sock, addr, tap, manager: ClientManager):
    result = handshake(sock, addr)
    if not result:
        sock.close()
        return
    cipher, mac_key = result

    vip = manager.alloc_ip()
    if not vip:
        log.error("IP 池已耗尽，拒绝连接")
        sock.close()
        return

    # 告知客户端分配的虚拟 IP
    send_packet(sock, vip.encode())
    manager.add(vip, sock, cipher, addr)

    t = threading.Thread(target=client_to_tap, args=(vip, sock, cipher, mac_key, tap, manager), daemon=True)
    t.start()


def start_server(port: int = SERVER_PORT):
    tap = TapDevice(name="vpn_tap")
    tap.up()
    log.info(f"虚拟网卡已启动，服务端 IP: {VPN_SERVER_IP}")

    manager = ClientManager()

    # TAP → 所有客户端（单独线程）
    threading.Thread(target=tap_to_clients, args=(tap, manager), daemon=True).start()

    bind_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bind_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bind_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    bind_sock.bind(("0.0.0.0", port))
    bind_sock.listen(16)
    log.info(f"监听端口 {port}，等待连接...")

    try:
        while True:
            raw_sock, addr = bind_sock.accept()
            log.info(f"新连接来自 {addr}")
            threading.Thread(target=handle_client, args=(raw_sock, addr, tap, manager), daemon=True).start()
    except KeyboardInterrupt:
        log.info("服务端关闭")
    finally:
        bind_sock.close()


if __name__ == "__main__":
    start_server()
