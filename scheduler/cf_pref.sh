#!/bin/bash
# Cloudflare 路优选：目标 cloudflare.com，候选=实时解析 + 种子兜底 IP
set -u

# 只有这一路允许「实在没有验证通过的 IP 时，降级用 TCP 结果」：
# Cloudflare 的 TCP 通基本等于能开（除了 1034/1016 那几种会被直接判死），
# 首轮降级至少让站点能动。其它路端口开着不代表认这个域名，一律不降级。
export PREF_ALLOW_DOWNGRADE=1

# 测速地址：cloudflare.com 首页是个 178 字节的跳转页，拿它算速度等于没算。
# Cloudflare 有官方测速端点，任何边缘 IP 都能服务（实测 v4/v6 都回 200，
# 一次约 270KB），直连优选出的 IP + SNI 使用该域名，测的就是这条链路。
export PREF_SPEED_URL='https://speed.cloudflare.com/__down?bytes=300000'

# 同一批边缘节点能顺带服务的域名：这些都是 Cloudflare 站点，用的是同一批
# anycast IP，跟 cloudflare.com 一起写进 hosts 没有额外成本。
#   theaudiodb.com  —— MoviePilot 音乐元数据（专辑/封面）
#   lrclib.net      —— MoviePilot 歌词源
#   anilist.co      —— 动画元数据；刮削走的是 graphql 那个域名，一起带上
# 写之前会逐个 IP 验一遍，验不过的域名这次就不映射，不会拖累主域名。
export PREF_EXTRA_DOMAINS="theaudiodb.com www.theaudiodb.com lrclib.net anilist.co graphql.anilist.co"

source /app/scheduler/common.sh
acquire_lock || exit 1

# ---- CloudflareSpeedTest 真的参与 cf 路优选 --------------------------------
# 工具就在本容器里（/app/bin/cft/cfst），由 101 自己跑：收集 cf 候选 → TCP
# 延迟实测排序 → 结果灌进 cf 候选池。它只负责「找候选」，最终写不写 hosts
# 仍由 101 严格复核 + 粘滞守卫决定：在用 IP 全能用就一个字不改。
# 每轮定时优选跑一次，并发/次数/输入量都有限，不常驻、不洗牌。
# 同一个工具同时接了 github / ghcr / gt / google / tmdb / imdb 六路，
# 各自按自己的域名测速（见 lib/cfst_pref.py 的 ROUTES 表）。
CFST_SEED="/app/config/seeds/cloudflare.txt"
if [ -x /app/bin/cft/cfst ] && [ "${CFST_SKIP:-0}" != "1" ]; then
  cfst_out=$(python3 "$SELF_DIR/lib/cfst_pref.py" cf 2>>"${PREF_LOG:-$DATA_DIR/pref.log}")
  log "cf: CloudflareSpeedTest 101 实测 → $cfst_out"
  if [ -s "$DATA_DIR/cfst_seed.txt" ]; then
    CFST_SEED="$DATA_DIR/cfst_seed.txt"
  fi
fi
run_route "cf" "$CFST_SEED" 443

# ---- *.cloudflare.com wildcard mapping ----
# mosdns hosts supports domain:example.com (domain + all subdomains), but this
# project's merge_hosts / watchdog / entrypoint validators only accept plain
# domains and would drop a domain: line. Write to a standalone .txt file loaded
# directly by config.yaml pref_hosts (not under prefs/, not .hosts suffix).
cf_wild="$DATA_DIR/cf_wildcard.txt"
# FIX: cf.hosts first line is the official DNS answer, not the preferred IP.
# Take verified preferred IPv4 from cf.state.json so *.cloudflare.com really
# resolves to the optimized edge. Fallback to cf.hosts only if state is empty.
cf_ips=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(" ".join(x["ip"] for x in d.get("selected",[]) if x.get("verify")=="ok" and ":" not in x["ip"]))' "$PREF_DIR/cf.state.json" 2>/dev/null)
if [ -z "$cf_ips" ]; then
  cf_ips=$(awk 'NR==1{for(i=2;i<=NF;i++) printf "%s ", $i}' "$PREF_DIR/cf.hosts" | sed 's/ *$//')
fi
if [ -n "$cf_ips" ]; then
  printf 'domain:cloudflare.com %s\n' "$cf_ips" > "$cf_wild.tmp" && mv "$cf_wild.tmp" "$cf_wild"
  log "cf: wrote *.cloudflare.com wildcard mapping (preferred: $cf_ips)"
fi
