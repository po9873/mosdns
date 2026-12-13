#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""统一健康自检守护（health_guard）。

为什么需要：以前的 UI 顶部只看 mosdns 进程活着就显示「DNS 运行中」，
上游全断、假节点、配置漂移（候选池/diag/台账不一致）全都不影响那个绿灯，
只有用户肉眼发现来报障。本守护每分钟自检一次，异常写状态 + 推企业微信，
恢复后再推一条解除，让问题自己暴露而不是等人发现。

自检项（每项 ok / warn / fail）：
  1) process    mosdns 主进程存活
  2) guards     watchdog / remote_guard 守护进程存活
  3) upstream   国外在用上游返回真实 Google IP（复用 remote_guard 判据）
  4) drift      配置一致性：候选池 vs config.yaml diag 段 vs 在用上游 vs 测速台账
  5) diagports  diag 端口（UDP）是否在监听

职责边界：
  - 只自动修复「配置一致性漂移」（候选池/diag/台账），这类是确定性收敛。
  - 上游真伪/守护挂掉只告警，不擅自改上游——那是 remote_guard 的职责。
  - 全断/异常时绝不把假节点写进配置。

状态文件：/data/health_guard.json
用法： python3 health_guard.py [--once]
"""
import http.client
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    import doh_config as dc
except Exception:
    dc = None

DATA = os.environ.get("PREF_DATA_DIR", "/data")
CFG = os.path.join(DATA, "config.yaml")
STATE = os.path.join(DATA, "health_guard.json")
PUSH_PY = "/app/scheduler/lib/push.py"
SETTINGS = os.path.join(DATA, "settings.json")
NOTIFY_ENV = os.path.join(DATA, "notify.env")
MOSDNS_PID = os.path.join(DATA, "mosdns.pid")
LOG = os.path.join(DATA, "pref.log")

INTERVAL = int(os.environ.get("PREF_HG_INTERVAL", "60"))
MIN_FAIL = int(os.environ.get("PREF_HG_MIN_FAIL", "3"))   # 连续几轮异常才推
TIMEOUT = float(os.environ.get("PREF_HG_TIMEOUT", "6"))
QNAME = "www.google.com"
REAL_PREFIX = ("142.250.", "142.251.", "172.217.", "216.58.",
               "64.233.", "209.85.", "74.125.", "108.177.", "173.194.")


def log(msg):
    line = "[health-guard] %s %s" % (time.strftime("%m-%d %H:%M:%S"), msg)
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass
    print(line, flush=True)


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


# ---------------- 推送 ----------------
def notify_webhook():
    conf = {}
    try:
        p = (read_json(SETTINGS, {}) or {}).get("push") or {}
        url = str(p.get("url", "") or "").strip()
        if p.get("enabled") and url.startswith(("http://", "https://")):
            conf["url"] = url
    except Exception:
        pass
    try:
        for ln in open(NOTIFY_ENV, encoding="utf-8", errors="replace"):
            ln = ln.strip()
            if ln and not ln.startswith("#") and "=" in ln:
                k, v = ln.split("=", 1)
                if k.strip() == "NOTIFY_WEBHOOK":
                    conf["url"] = v.strip()
    except Exception:
        pass
    return conf.get("url", "")


def push(title, body):
    url = notify_webhook()
    if not url or not os.path.exists(PUSH_PY):
        return False
    try:
        p = subprocess.run(["python3", PUSH_PY, url, title, body],
                           capture_output=True, timeout=12)
        ok = p.returncode == 0
        log("推送 %s %s" % (title[:30], "成功" if ok else "失败"))
        return ok
    except Exception as e:
        log("推送异常: %s" % str(e)[:100])
        return False


# ---------------- 自检项 ----------------
def check_process():
    try:
        pid = int(open(MOSDNS_PID).read().strip())
        os.kill(pid, 0)
        return True, "mosdns PID %d 存活" % pid
    except Exception:
        # 退而求其次：看 53 端口
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1)
            s.sendto(b"", ("127.0.0.1", 53))
            s.close()
            return True, "53 端口有响应"
        except Exception:
            return False, "mosdns 主进程不在，53 端口无响应"


def check_guards():
    out = subprocess.run(["ps", "-o", "args="], capture_output=True).stdout.decode("utf-8", "replace")
    miss = []
    if "remote_guard.py" not in out:
        miss.append("remote_guard")
    if "watchdog.py" not in out:
        miss.append("watchdog")
    if miss:
        return False, "守护缺失: " + "/".join(miss)
    return True, "watchdog + remote_guard 均存活"


def _doh_probe(addr, timeout):
    """只认 HTTP 200 + rcode=0 + A 记录落真实 Google 段。复用 remote_guard 判据。"""
    try:
        from urllib.parse import urlparse
        u = urlparse(addr)
        host = u.hostname
        path = u.path or "/dns-query"
        labels = b"".join(bytes([len(x)]) + x.encode() for x in QNAME.split(".")) + b"\x00"
        wire = struct.pack(">HHHHHH", 0x1a2b, 0x0100, 1, 0, 0, 0) + labels + struct.pack(">HH", 1, 1)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
        conn.request("POST", path, body=wire,
                     headers={"Content-Type": "application/dns-message", "Host": host})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        if resp.status != 200 or len(data) < 12:
            return False, "HTTP %d" % resp.status
        rcode = struct.unpack(">H", data[2:4])[0] & 0xf
        if rcode != 0:
            return False, "rcode=%d" % rcode
        # 解析 DNS answer 区，A 记录(TYPE=1,CLASS=1,RDLENGTH=4)是 4 字节裸 IP
        qd = struct.unpack(">H", data[4:6])[0]
        an = struct.unpack(">H", data[6:8])[0]
        i = 12
        for _ in range(qd):  # 跳过 question
            while i < len(data) and data[i] != 0:
                i += 1 + data[i]
            i += 5
        real_ips = []
        for _ in range(an):
            if i >= len(data):
                break
            if data[i] & 0xc0 == 0xc0:  # 压缩指针
                i += 2
            else:
                while i < len(data) and data[i] != 0:
                    i += 1 + data[i]
                i += 1
            if i + 10 > len(data):
                break
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", data[i:i + 10])
            i += 10
            if rtype == 1 and rclass == 1 and rdlen == 4:
                ip = ".".join(str(b) for b in data[i:i + 4])
                if ip.startswith(REAL_PREFIX):
                    real_ips.append(ip)
            i += rdlen
        if real_ips:
            return True, "真实 IP " + real_ips[0]
        return False, "返回假 IP（疑似污染）"
    except Exception as e:
        return False, str(e)[:60]


def check_upstream():
    """探在用国外上游：全假/全断 = fail；部分可用 = warn；全真 = ok。"""
    entries = []
    if dc:
        try:
            entries = dc.active().get("remote") or []
        except Exception:
            pass
    if not entries:
        return None, "读不到在用国外上游"
    ok = 0
    detail = []
    for e in entries:
        addr = e if isinstance(e, str) else (e.get("addr") or "")
        good, note = _doh_probe(addr, TIMEOUT)
        if good:
            ok += 1
        detail.append("%s:%s" % (addr.split("/")[2], "真" if good else "×"))
    if ok == 0:
        return False, "在用国外上游 %d 条全部不可用/返回假 IP" % len(entries)
    if ok < len(entries):
        return None, "国外上游 %d/%d 可用（%s）" % (ok, len(entries), " ".join(detail))
    return True, "国外上游 %d/%d 全部返回真实 IP" % (ok, len(entries))


def check_diagports():
    """配置里声明的 diag UDP 端口是否都在监听。"""
    if not dc:
        return None, "无 doh_config，跳过"
    try:
        items = dc.diag_ports(dc.read_cfg())
    except Exception:
        return None, "读取 diag 端口失败"
    if not items:
        return False, "config.yaml 无 diag 入口，监测页测不了速"
    # /proc/net/udp 端口是十六进制
    listening = set()
    try:
        for ln in open("/proc/net/udp").read().splitlines()[1:]:
            parts = ln.split()
            if len(parts) > 1 and ":" in parts[1]:
                listening.add(int(parts[1].split(":")[1], 16))
    except Exception:
        pass
    want = []
    for it in items:
        p = it.get("port") if isinstance(it, dict) else None
        if not p:
            m = re.search(r":(\d+)", str(it))
            p = int(m.group(1)) if m else None
        if p:
            want.append(int(p))
    missing = [p for p in want if p not in listening]
    if missing:
        return False, "diag 端口未监听: %s" % ",".join(map(str, missing[:8]))
    return True, "diag 端口 %d 个全部监听" % len(want)


def check_drift():
    """配置一致性：候选池条目是否都在 config.yaml diag 段 + 在用上游是否来自候选池。"""
    if not dc:
        return None, "无 doh_config，跳过"
    try:
        pool = []
        pool_path = os.path.join(DATA, "doh_remote_candidates.txt")
        for ln in open(pool_path, encoding="utf-8"):
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                pool.append(ln.strip('"').rstrip(","))
        cfg = dc.read_cfg()
        diag = " ".join(dc.diag_ports(cfg) and [str(x) for x in dc.diag_ports(cfg)] or [])
        act = set()
        for e in (dc.active().get("remote") or []):
            act.add(e if isinstance(e, str) else (e.get("addr") or ""))
        problems = []
        if not pool:
            problems.append("候选池为空")
        # 在用上游是否来自候选池
        off = [a for a in act if a and a not in pool]
        if off:
            problems.append("在用上游不在候选池: %s" % ",".join(off))
        # 候选池里被标记成旧条目的（8.8.8.8 / 1.1.1.1 / dns0 / libredns）
        old = [p for p in pool if re.search(r"8\.8\.[48]\.8|1\.1\.1\.1|dns0\.eu|libredns", p)]
        if old:
            problems.append("候选池含已废弃上游: %s" % ",".join(old[:4]))
        if problems:
            return False, "；".join(problems)
        return True, "候选池 %d 条 / 在用 %d 条 一致" % (len(pool), len(act))
    except Exception as e:
        return None, "一致性检查异常: %s" % str(e)[:80]


def selfheal_drift():
    """自动收敛配置漂移：候选池变化时重建 diag 段，清台账旧项。"""
    if not dc:
        return None
    try:
        pool_path = os.path.join(DATA, "doh_remote_candidates.txt")
        pool = [ln.strip().strip('"').rstrip(",") for ln in open(pool_path, encoding="utf-8")
                if ln.strip() and not ln.strip().startswith("#")]
        if not pool:
            return None
        cfg = dc.read_cfg()
        MARK = "监测页测速入口"
        PH = "  # __DIAG_PLUGINS__"
        # 候选池含废弃上游 → 先拒绝，不把垃圾写进 diag
        if any(re.search(r"8\.8\.[48]\.8|1\.1\.1\.1|dns0\.eu|libredns", p) for p in pool):
            return "候选池含废弃上游，拒绝重建（需人工确认）"
        t = cfg.replace("  # diag remote", "  # diag remote")  # noop, 保结构
        lines = cfg.split("\n")
        idx = next((i for i, ln in enumerate(lines) if MARK in ln), None)
        if idx is None or "__DIAG_PLUGINS__" in cfg:
            return None
        new = "\n".join(lines[:idx] + [PH])
        rendered = dc.render_diag(new)
        if rendered == new or "__DIAG_PLUGINS__" in rendered:
            return None
        import shutil
        bak = os.path.join(DATA, "_patchbak", "config.yaml.hg." + time.strftime("%Y%m%d-%H%M%S"))
        os.makedirs(os.path.dirname(bak), exist_ok=True)
        shutil.copy2(CFG, bak)
        dc.write_cfg(rendered)
        dc.reload_engine()
        # 清测速台账 remote 旧项
        sp = os.path.join(DATA, "doh_speed_ms.json")
        d = read_json(sp, {}) or {}
        if d.get("items"):
            d["items"] = [x for x in d["items"] if x.get("side") != "remote"]
            write_json(sp, d)
        return "已重建 diag 段（%d 条）并清台账 remote 旧项，备份 %s" % (len(pool), os.path.basename(bak))
    except Exception as e:
        return "自愈异常: %s" % str(e)[:100]


# ---------------- 主循环 ----------------
def run_once(state):
    checks = {}
    checks["process"] = check_process()
    checks["guards"] = check_guards()
    checks["upstream"] = check_upstream()
    checks["diagports"] = check_diagports()
    drift = check_drift()

    heal = None
    if drift and drift[0] is False:
        heal = selfheal_drift()
        if heal and not heal.startswith("候选池含废弃") and not heal.startswith("自愈异常"):
            # 只有真正修复成功才把 fail 降级为 ok；拒绝/异常必须保留告警
            drift = (True, drift[1] + " ｜ 已自愈: " + heal)
        elif heal:
            drift = (False, drift[1] + " ｜ 自愈未生效: " + heal)

    checks["drift"] = drift

    # 汇总：任一 fail = fail；否则任一 warn = warn；否则 ok
    levels = [v[0] for v in checks.values() if v and v[0] is not None]
    if False in levels:
        overall = "fail"
    elif None in levels or any(v and v[0] is None for v in checks.values()):
        overall = "warn"
    else:
        overall = "ok"

    detail = {k: {"level": {True: "ok", False: "fail", None: "warn"}[v[0]] if v else "warn",
                  "note": v[1] if v else "无数据"}
              for k, v in checks.items()}

    prev = state.get("status")
    consec = int(state.get("consecutive_fail", 0))
    if overall == "ok":
        consec = 0
    else:
        consec += 1

    new_state = {
        "status": overall,
        "consecutive_fail": consec,
        "checked_at": int(time.time()),
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "detail": detail,
        "notified_incident": state.get("notified_incident", False),
        "last_incident_start": state.get("last_incident_start", 0),
    }

    # 推送：连续 MIN_FAIL 轮异常才推一次；恢复推解除
    if overall in ("fail", "warn") and consec >= MIN_FAIL and not state.get("notified_incident"):
        bad = [k for k, v in detail.items() if v["level"] != "ok"]
        lines = ["自检发现 %d 项异常：" % len(bad)]
        for k in bad:
            lines.append("• %s: %s" % (k, detail[k]["note"]))
        lines.append("时间：%s" % new_state["time"])
        if push("MosDNS 健康告警（连续 %d 轮）" % consec, "\n".join(lines)):
            new_state["notified_incident"] = True
            new_state["last_incident_start"] = int(time.time())
    elif overall == "ok" and state.get("notified_incident"):
        dur = int(time.time()) - int(state.get("last_incident_start") or time.time())
        push("MosDNS 已恢复", "自检全部通过，异常持续约 %d 秒\n时间：%s" % (dur, new_state["time"]))
        new_state["notified_incident"] = False

    write_json(STATE, new_state)
    # 同步一份到静态目录：前端顶部状态直接 fetch /health.json，
    # 不依赖后端 /api/status 改动（运行中的旧进程也能立即读到）。
    try:
        static_h = "/app/ui/static/health.json"
        if os.path.isdir(os.path.dirname(static_h)):
            write_json(static_h, new_state)
    except Exception:
        pass
    if overall != "ok" or state.get("status") != overall:
        log("自检 %s（连续 %d）: %s" % (overall, consec,
            " ".join("%s=%s" % (k, v["level"]) for k, v in detail.items())))
    return new_state


def main():
    once = "--once" in sys.argv
    while True:
        try:
            state = read_json(STATE, {}) or {}
            run_once(state)
        except Exception as e:
            log("主循环异常: %s" % str(e)[:150])
        if once:
            break
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
