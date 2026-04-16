"""
vpn_client.py - VPN 客户端
支持：AES-256-GCM 加密、自动重连、优雅关闭
"""
import socket
import struct
import threading
import logging
import time
from pytap2 import TapDevice
from crypto import DiffieHellman, AESCipher, generate_mac, verify_mac, AUTH_SECRET, derive_key
from config import SERVER_IP, SERVER_PORT

logging.basicConfig(format="[%(asctime)s] %(levelname)-5s %(message)s", datefmt="%H:%M:%S", level=logging.INFO)
log = logging.getLogger("client")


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


# ── 数据搬运线程 ──────────────────────────────────────────────
def tap_to_sock(tap, sock, cipher: AESCipher, stop_event: threading.Event):
    """读 TAP → 加密 → 发送到服务端"""
    try:
        while not stop_event.is_set():
            raw = tap.read()
            encrypted = cipher.encrypt(raw)
            send_packet(sock, encrypted)
    except Exception as e:
        if not stop_event.is_set():
            log.debug(f"发送线程退出: {e}")
    finally:
        stop_event.set()


def sock_to_tap(sock, tap, cipher: AESCipher, stop_event: threading.Event):
    """接收服务端数据 → 解密 → 写 TAP"""
    try:
        while not stop_event.is_set():
            packet = recv_packet(sock)
            if not packet:
                break
            try:
                raw = cipher.decrypt(packet)
            except Exception:
                log.warning("解密失败，丢弃数据包（可能被篡改）")
                continue
            tap.write(raw)
    except Exception as e:
        if not stop_event.is_set():
            log.debug(f"接收线程退出: {e}")
    finally:
        stop_event.set()


# ── 握手流程 ──────────────────────────────────────────────────
def handshake(sock) -> tuple[AESCipher, str] | None:
    """DH 握手 + 身份认证，返回 (cipher, assigned_vip)"""
    dh = DiffieHellman()

    # 1. 发送客户端公钥 + 签名
    client_pub_bytes = dh.get_public_key_bytes()
    client_sig = generate_mac(AUTH_SECRET, client_pub_bytes)
    send_packet(sock, client_pub_bytes + client_sig)

    # 2. 接收服务端公钥 + 签名
    server_data = recv_packet(sock)
    if not server_data or len(server_data) < 33:
        log.error("服务端响应无效")
        return None
    server_pub_bytes, server_sig = server_data[:-32], server_data[-32:]

    if not verify_mac(AUTH_SECRET, server_pub_bytes, server_sig):
        log.error("身份认证失败：遭遇假冒的 VPN 服务器！")
        return None

    # 3. 计算共享密钥
    server_pub = int.from_bytes(server_pub_bytes, "big")
    shared_secret = dh.generate_shared_secret(server_pub)
    enc_key = derive_key(shared_secret, b"aes-gcm-encryption-key")
    cipher = AESCipher.__new__(AESCipher)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    cipher.aesgcm = AESGCM(enc_key)

    # 4. 接收分配的虚拟 IP
    vip_data = recv_packet(sock)
    if not vip_data:
        log.error("未收到虚拟 IP 分配")
        return None
    vip = vip_data.decode()

    return cipher, vip


# ── 客户端主逻辑 ──────────────────────────────────────────────
def start_client(server_ip: str = SERVER_IP, server_port: int = SERVER_PORT, auto_reconnect: bool = True):
    tap = TapDevice(name="vpn_tap")
    tap.up()

    while True:
        try:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            log.info(f"正在连接 {server_ip}:{server_port} ...")
            raw_sock.connect((server_ip, server_port))

            result = handshake(raw_sock)
            if not result:
                raw_sock.close()
                raise ConnectionError("握手失败")

            cipher, vip = result
            log.info(f"连接成功！虚拟 IP: {vip}")

            stop_event = threading.Event()
            t1 = threading.Thread(target=tap_to_sock, args=(tap, raw_sock, cipher, stop_event), daemon=True)
            t2 = threading.Thread(target=sock_to_tap, args=(raw_sock, tap, cipher, stop_event), daemon=True)
            t1.start()
            t2.start()

            # 等待任一线程结束
            stop_event.wait()
            raw_sock.close()
            log.warning("连接已断开")

        except KeyboardInterrupt:
            log.info("客户端关闭")
            return
        except Exception as e:
            log.error(f"连接异常: {e}")

        if not auto_reconnect:
            return
        log.info("5 秒后重连...")
        time.sleep(5)


if __name__ == "__main__":
    start_client()
