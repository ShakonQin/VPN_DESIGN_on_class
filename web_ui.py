import subprocess
import threading
import logging
import sys
import os
import time
import signal
from collections import deque
from flask import Flask, render_template, jsonify, request

app = Flask(__name__)

# ── 双进程管理（server / client 各自独立）─────────────────────
_procs = {"server": None, "client": None}
_start_times = {"server": None, "client": None}
_log_buffers = {"server": deque(maxlen=500), "client": deque(maxlen=500)}
_lock = threading.Lock()
_log_lock = threading.Lock() # 新增：专门用于日志读写的锁

# ── 优化点 1：屏蔽 Flask 的 HTTP 访问日志套娃 ─────────────────
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR) # 只有报错才记录

# ── 捕获应用日志到 buffer ─────────────────────────
class BufferHandler(logging.Handler):
    def emit(self, record):
        import datetime
        t = datetime.datetime.fromtimestamp(record.created).strftime("%H:%M:%S")
        entry = {"time": t, "level": record.levelname, "msg": record.getMessage()}
        with _log_lock: # 加锁保证线程安全
            for buf in _log_buffers.values():
                buf.append(entry)

_buf_handler = BufferHandler()
logging.getLogger().addHandler(_buf_handler)
logging.getLogger().setLevel(logging.INFO)

def _stream_output(proc: subprocess.Popen, mode: str):
    """将子进程输出转发到对应模式的日志缓冲"""
    for line in proc.stdout:
        line = line.rstrip()
        if line:
            with _log_lock: # 加锁写入
                _log_buffers[mode].append({"time": time.strftime("%H:%M:%S"), "level": "INFO", "msg": line})
    proc.wait()
    with _log_lock:
        _log_buffers[mode].append({"time": time.strftime("%H:%M:%S"), "level": "WARN", "msg": f"VPN {mode} 进程已退出"})

# ── REST API ──────────────────────────────────────────────────
@app.get("/api/status")
def api_status():
    mode = request.args.get("mode", "server")
    with _lock:
        proc = _procs.get(mode)
        running = proc is not None and proc.poll() is None
        st = _start_times.get(mode)
    return jsonify({
        "running": running,
        "mode": mode,
        "uptime": int(time.time() - st) if running and st else 0,
    })

@app.post("/api/start")
def api_start():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "server")
    server_ip = data.get("server_ip", "127.0.0.1")
    port = str(data.get("port", 4433))

    with _lock:
        proc = _procs.get(mode)
        if proc and proc.poll() is None:
            return jsonify({"ok": False, "msg": f"VPN {mode} 已在运行"}), 400

        script = "vpn_server.py" if mode == "server" else "vpn_client.py"
        env = os.environ.copy()
        env["VPN_SERVER_IP"] = server_ip
        env["VPN_PORT"] = port

        script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), script)
        
        # 优化点 2：如果 web_ui 本身就是 sudo 运行的，子进程不需要再加 sudo
        # 并且使用 preexec_fn=os.setsid 将其放入独立的进程组
        cmd = [sys.executable, script_path]
        if os.geteuid() != 0: # 如果不是 root 用户，才加 sudo
            cmd = ["sudo"] + cmd

        _procs[mode] = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, env=env,
            preexec_fn=os.setsid # 关键修复：分配独立进程组
        )
        _start_times[mode] = time.time()

    threading.Thread(target=_stream_output, args=(_procs[mode], mode), daemon=True).start()
    with _log_lock:
        _log_buffers[mode].append({"time": time.strftime("%H:%M:%S"), "level": "INFO", "msg": f"已启动 VPN {mode}"})
    return jsonify({"ok": True})

@app.post("/api/stop")
def api_stop():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "server")
    with _lock:
        proc = _procs.get(mode)
        if not proc or proc.poll() is not None:
            return jsonify({"ok": False, "msg": f"VPN {mode} 未运行"}), 400
        
        # 优化点 3：杀掉整个进程组，彻底清除残留进程
        try:
            if os.geteuid() != 0: # 需要提权杀进程
                subprocess.run(["sudo", "kill", "-9", f"-{os.getpgid(proc.pid)}"])
            else:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception as e:
            pass
            
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
            
        _procs[mode] = None
        _start_times[mode] = None
        
    with _log_lock:
        _log_buffers[mode].append({"time": time.strftime("%H:%M:%S"), "level": "WARN", "msg": f"VPN {mode} 已停止"})
    return jsonify({"ok": True})

@app.get("/api/logs")
def api_logs():
    mode = request.args.get("mode", "server")
    since = int(request.args.get("since", 0))
    with _log_lock:
        buf = _log_buffers.get(mode, deque())
        logs = list(buf)
        # 加上越界保护，完美配合前端的增量拉取
        if since > len(logs):
            since = len(logs)
    return jsonify({"logs": logs[since:], "total": len(logs)})

@app.post("/api/logs/clear")
def api_logs_clear():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "server")
    with _log_lock:
        if mode in _log_buffers:
            _log_buffers[mode].clear()
    return jsonify({"ok": True})

@app.get("/")
def index():
    return render_template("index.html")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)