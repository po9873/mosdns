#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""国外上游兜底守卫。

为什么需要：doh_watch 只按 rcode/answers 判「通」，境内 DoH 会把
www.google.com 解析到假 IP（69.171.x / 113.31.x / 106.75.x）也算 ok，
所以不能拿它守国外侧。本脚本只认「A 记录落在真实 Google 段」的端点。

分工：
  doh_watch    管国内侧 + 候选池自动发现
  remote_guard 管国外侧：定时探活在用的每条 + 备用池，坏连续 N 轮就从
               备用池补进来，写入 custom + config.yaml 并重载；
               全断时保持原配置不动（宁缺毋滥，绝不用假节点）。

用法： python3 remote_guard.py [--once]
"""
import http.client
import json
import os
import socket
import ssl
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    import doh_config as dc
except Exception:
    dc = None

DATA_DIR = os.environ.get("PREF_DATA_DIR", "/data")
STATE_FILE = os.path.join(DATA_DIR, "remote_guard_state.json")
LOG_FILE = os.path.join(DATA_DIR, "pref.log")

# 探测间隔（秒）；连续失败几轮才判定坏；补进来后保护几轮防抖
INTERVAL = int(os.environ.get("PREF_RG_INTERVAL", "120"))
STRIKES = int(os.environ.get("PREF_RG_STRIKES", "2"))
PROTECT = int(os.environ.get("PREF_RG_PROTECT", "3"))
KEEP = int(os.environ.get("PREF_RG_KEEP", "4"))
TIMEOUT = float(os.environ.get("PREF_RG_TIMEOUT", "6"))
QNAME = "www.google.com"

# 真实 Google A 段。假节点（境内 DoH 抢答）几乎都落在
# 69.171.x(FB) / 31.13.x(FB) / 157.240.x(FB) / 113.31.x / 106.75.x(腾讯)，
# 一个都不在这里面。
REAL_PREFIX = (
    "142.250.", "142.251.", "172.217.", "216.58.",
    "64.233.", "209.85.", "74.125.", "108.177.", "173.194.",
)

# 备用池：2026-12-14 容器内逐个实测 www.google.com 返回真实 142.251.x 的端点。
# 全部是 IP-SNI（URL host 即 IP，SNI=IP 字面量），绕开域名 SNI 阻断。
SPARE = [
    "https://76.76.2.2/dns-query",
    "https://76.76.10.11/dns-query",
    "https://76.76.10.2/dns-query",
    "https://76.76.2.0/dns-query",
    "https://76.76.10.0/dns-query",
    "https://76.76.2.5/dns-query",
    "https://76.76.10.5/dns-query",
    "https://45.90.28.0/dns-query",
    "https://45.90.30.0/dns-query",
    "https://45.90.28.141/dns-query",
    "https://45.90.30.141/dns-query",
    "https://45.90.28.1/dns-query",
    "https://45.90.30.1/dns-query",
    "https://194.242.2.2/dns-query",
    "https://185.95.218.42/dns-query",
    "https://130.59.31.248/dns-query",
]


def log(msg):
    line = "[remote-guard] %s %s" % (time.strftime("%H:%M:%S"), msg)
    print(line, flush=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            s = json.load(f)
        if isinstance(s, dict):
            return s
    except Exception:
        pass
    return {}


def save_state(s):
    s["at"] = int(time.time())
    tmp = STATE_FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(s, f, ensure_ascii=False, indent=2)
        os.replace(tmp, STATE_FILE)
    except Exception as e:
        log("状态写入失败 %s" % e)


def wire_query(name):
    tid = os.urandom(2)
    p = tid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
    for x in name.split("."):
        p += bytes([len(x)]) + x.encode("idna")
    return p + b"\x00" + struct.pack("!HH", 1, 1)


def parse_a(data, tid):
    if len(data) < 12 or data[:2] != tid:
        return []
    ancount = struct.unpack("!H", data[6:8])[0]
    i = 12
    # 跳过 question
    for _ in range(struct.unpack("!H", data[4:6])[0]):
        while i < len(data) and data[i]:
            i += 1 + data[i]
        i += 5
    ips = []
    for _ in range(ancount):
        if i >= len(data):
            break
        if data[i] & 0xC0 == 0xC0:  # 压缩指针
            i += 2
        else:
            while i < len(data) and data[i]:
                i += 1 + data[i]
            i += 1
        if i + 10 > len(data):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[i:i + 10])
        i += 10
        rd = data[i:i + rdlen]; i += rdlen
        if rtype == 1 and rclass == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(rd))
    return ips


def probe(entry):
    """只认 HTTP 200 + rcode=0 + A 记录落在真实 Google 段。"""
    parts = str(entry or "").split()
    url = parts[0] if parts else ""
    host = url.split("//", 1)[-1].split("/", 1)[0].split(":")[0].strip("[]")
    res = {"line": entry, "ok": False, "ms": 0, "ips": [], "err": ""}
    if not host:
        res["err"] = "无 host"
        return res
    q = wire_query(QNAME)
    t0 = time.time()
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, 443, context=ctx, timeout=TIMEOUT)
        conn.request("POST", "/dns-query", body=q,
                     headers={"Content-Type": "application/dns-message",
                              "User-Agent": "mosdns-remote-guard/1.0"})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        ms = int((time.time() - t0) * 1000)
        res["ms"] = ms
        if resp.status != 200:
            res["err"] = "HTTP %d" % resp.status
            return res
        if len(body) < 12 or body[2:4] != b"\x81\x80":
            res["err"] = "非 DNS 应答"
            return res
        if body[3] & 0x0F:
            res["err"] = "rcode=%d" % (body[3] & 0x0F)
            return res
        ips = parse_a(body, q[:2])
        res["ips"] = ips
        real = [x for x in ips if x.startswith(REAL_PREFIX)]
        if real:
            res["ok"] = True
        else:
            res["err"] = "假 IP/无真实 A: %s" % (",".join(ips[:4]) or "none")
    except Exception as e:
        res["err"] = "%s: %s" % (type(e).__name__, str(e)[:80])
    return res


def active_remote():
    if dc:
        try:
            return list(dc.active().get("remote") or [])
        except Exception:
            pass
    # 兜底：直接解析 config.yaml
    out = []
    try:
        text = open(os.path.join(DATA_DIR, "config.yaml"), encoding="utf-8").read()
        in_tag = False
        for ln in text.splitlines():
            if "- tag: forward_remote" in ln:
                in_tag = True; continue
            if in_tag and ln.strip().startswith("- tag:") and "forward_remote" not in ln:
                break
            if in_tag and "addr:" in ln:
                out.append(ln.split("addr:", 1)[1].strip().strip('"'))
    except Exception:
        pass
    return out


def apply(entries):
    entries = list(dict.fromkeys(entries))
    if dc:
        dc.write_custom(None, entries)
        dc.apply_entries(None, entries)
        dc.reload_engine()
    return entries


def guard_once():
    state = load_state()
    cur = active_remote()
    # 参与探测的：当前在用 + 全部备用池
    targets = list(dict.fromkeys(cur + SPARE))
    with ThreadPoolExecutor(max_workers=8) as ex:
        results = dict(zip(targets, ex.map(probe, targets)))

    strikes = dict(state.get("strikes") or {})
    protect = dict(state.get("protect") or {})
    now_round = int(state.get("round", 0)) + 1
    good = {e: results[e] for e in cur if results.get(e, {}).get("ok")}

    # 每条在用的：成功清零失败计数，失败累加
    for e in cur:
        r = results.get(e, {})
        if r.get("ok"):
            strikes[e] = 0
        else:
            strikes[e] = int(strikes.get(e, 0)) + 1

    # 受保护的新条目不参与本轮淘汰
    for e in list(protect):
        protect[e] -= 1
        if protect[e] <= 0:
            del protect[e]

    bad = [e for e in cur
           if strikes.get(e, 0) >= STRIKES and e not in protect]
    need = max(0, KEEP - (len(cur) - len(bad)))

    spare_ok = [e for e in SPARE
                if results.get(e, {}).get("ok") and e not in cur]
    spare_ok.sort(key=lambda e: results[e]["ms"])
    replacements = spare_ok[:need]

    changed = False
    if bad or replacements:
        if replacements:
            new = [e for e in cur if e not in bad] + replacements
            new = list(dict.fromkeys(new))[:KEEP]
            log("换上游：坏[%s] → 新[%s]" % (
                ",".join(bad) or "无", ",".join(replacements)))
            apply(new)
            for e in replacements:
                protect[e] = PROTECT
                strikes[e] = 0
            changed = True
        else:
            log("当前 %d 条中 %d 条失效，但备用池无可用真实端点；保持原配置不动" % (
                len(cur), len(bad)))

    alive_now = [e for e in cur if results.get(e, {}).get("ok")]
    save_state({
        "round": now_round,
        "strikes": strikes,
        "protect": protect,
        "active": cur,
        "alive": alive_now,
        "bad": bad,
        "changed": changed,
        "results": {e: {"ok": results[e]["ok"], "ms": results[e]["ms"],
                        "err": results[e]["err"]} for e in targets},
        "last_change": int(time.time()) if changed else state.get("last_change", 0),
    })
    log("轮 %d：在用 %d 条，真实可用 %d 条，备用可用 %d 条%s" % (
        now_round, len(cur), len(alive_now), len(spare_ok),
        "，已切换" if changed else ""))
    return changed


def main():
    once = "--once" in sys.argv
    if once:
        guard_once()
        return
    log("启动：间隔 %ds，连续 %d 轮失败才换，保护 %d 轮，保持 %d 条" % (
        INTERVAL, STRIKES, PROTECT, KEEP))
    while True:
        try:
            guard_once()
        except Exception as e:
            log("守护异常：%s" % e)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
