"""
crypto.py - VPN 加密模块
提供：身份认证 (HMAC-SHA256)、密钥协商 (DH-2048)、加密传输 (AES-256-GCM)
"""
import hmac
import hashlib
import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# ============================================================
# 预共享密钥 (PSK)，用于握手阶段的身份认证
# ============================================================
AUTH_SECRET = b"SEU_CS_VPN_2026_WASA"


# ============================================================
# HMAC 工具函数
# ============================================================
def generate_mac(key: bytes, data: bytes) -> bytes:
    """生成 HMAC-SHA256 消息认证码 (32 字节)"""
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_mac(key: bytes, data: bytes, mac: bytes) -> bool:
    """时序安全的 HMAC 验证，防止侧信道攻击"""
    expected = generate_mac(key, data)
    return hmac.compare_digest(expected, mac)


# ============================================================
# HKDF 密钥派生
# ============================================================
def derive_key(shared_secret: bytes, info: bytes, length: int = 32) -> bytes:
    """使用 HKDF-SHA256 从共享密钥派生子密钥"""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=info,
    ).derive(shared_secret)


# ============================================================
# AES-256-GCM 认证加密（替代 RC4）
# GCM 模式自带完整性校验，无需额外 MAC
# ============================================================
class AESCipher:
    """AES-256-GCM 认证加密引擎"""

    def __init__(self, key: bytes):
        derived = derive_key(key, b"aes-gcm-encryption-key")
        self.aesgcm = AESGCM(derived)

    def encrypt(self, plaintext: bytes) -> bytes:
        """加密：返回 nonce(12B) + 密文 + GCM tag(16B)"""
        nonce = os.urandom(12)
        ciphertext = self.aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ciphertext

    def decrypt(self, data: bytes) -> bytes:
        """解密：自动校验完整性，篡改则抛出 InvalidTag"""
        if len(data) < 28:  # 12 nonce + 16 tag
            raise ValueError("密文数据太短，可能已损坏")
        nonce, ciphertext = data[:12], data[12:]
        return self.aesgcm.decrypt(nonce, ciphertext, None)


# ============================================================
# Diffie-Hellman 密钥协商（升级到 2048-bit MODP, RFC 3526）
# ============================================================
class DiffieHellman:
    """DH-2048 密钥协商"""

    # RFC 3526 Group 14: 2048-bit MODP 素数
    P = int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16
    )
    G = 2

    def __init__(self):
        self.private_key = secrets.randbelow(self.P - 3) + 2

    def get_public_key(self) -> int:
        return pow(self.G, self.private_key, self.P)

    def get_public_key_bytes(self) -> bytes:
        """返回固定长度的公钥字节串"""
        byte_len = (self.P.bit_length() + 7) // 8
        return self.get_public_key().to_bytes(byte_len, "big")

    def generate_shared_secret(self, other_public_key: int) -> bytes:
        """计算共享密钥，含公钥合法性校验"""
        if not (2 <= other_public_key <= self.P - 2):
            raise ValueError("非法的 DH 公钥，可能遭受攻击")
        secret_int = pow(other_public_key, self.private_key, self.P)
        byte_len = (self.P.bit_length() + 7) // 8
        return secret_int.to_bytes(byte_len, "big")
