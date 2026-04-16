"""
config.py - VPN 共享配置
"""

# 网络配置
SERVER_IP = "127.0.0.1"
SERVER_PORT = 4433
BUFFER_SIZE = 65535

# 虚拟网络配置
VPN_SUBNET = "10.8.0.{}"
VPN_SERVER_IP = "10.8.0.1"
VPN_NETMASK = "255.255.255.0"
VPN_MTU = 1400

# 客户端 IP 池: 10.8.0.2 ~ 10.8.0.254
CLIENT_IP_START = 2
CLIENT_IP_END = 254

# 日志格式
LOG_FORMAT = "[%(asctime)s] %(levelname)-5s %(message)s"
LOG_DATE_FORMAT = "%H:%M:%S"
