#!/usr/bin/env bash
set -Eeuo pipefail

export LANG=C
export LC_ALL=C

PORT="${PORT:-59999}"
OUT="/tmp/goaccess-report-$(date +%Y%m%d_%H%M%S)"
TMP="/tmp/goaccess-once-$$"
mkdir -p "$OUT" "$TMP"

echo "请选择分析范围："
echo "  1) 仅 1天日志"
echo "  2) 1天 + 7天日志"
echo "  3) 1天 + 7天 + 30天日志"
echo "  4) 1天 + 7天 + 30天 + 全部日志"
echo
read -t 10 -rp "请输入选项 [默认 3，10秒自动继续]: " RANGE_CHOICE || RANGE_CHOICE="3"
RANGE_CHOICE="${RANGE_CHOICE:-3}"

case "$RANGE_CHOICE" in
  1) NEED_1=1; NEED_7=0; NEED_30=0; NEED_ALL=0; MAX_SOURCE_DAYS=1 ;;
  2) NEED_1=1; NEED_7=1; NEED_30=0; NEED_ALL=0; MAX_SOURCE_DAYS=7 ;;
  3) NEED_1=1; NEED_7=1; NEED_30=1; NEED_ALL=0; MAX_SOURCE_DAYS=30 ;;
  4) NEED_1=1; NEED_7=1; NEED_30=1; NEED_ALL=1; MAX_SOURCE_DAYS=30 ;;
  *) NEED_1=1; NEED_7=1; NEED_30=1; NEED_ALL=0; MAX_SOURCE_DAYS=30 ;;
esac

NEED_REMOVE=0

install_pkgs() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y "$@"
  elif command -v yum >/dev/null 2>&1; then
    yum install -y epel-release || true
    yum install -y "$@"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y "$@"
  else
    echo "不支持当前系统包管理器"
    exit 1
  fi
}

if ! command -v python3 >/dev/null 2>&1; then
  install_pkgs python3
fi

if ! command -v curl >/dev/null 2>&1; then
  install_pkgs curl
fi

if ! command -v goaccess >/dev/null 2>&1; then
  NEED_REMOVE=1
  install_pkgs goaccess
fi

cat > "$TMP/tool.py" <<'PY'
#!/usr/bin/env python3
import os
import re
import sys
import gzip
import json
import html
import time as pytime
import subprocess
from datetime import datetime, timedelta, time
from collections import Counter
from urllib.parse import unquote_to_bytes

mode = sys.argv[1]

line_re = re.compile(
    rb'(?P<ip>\S+) \S+ \S+ \[(?P<t>[^\]]+)\] "(?P<m>\S+)? (?P<u>\S+)? (?P<p>[^"]*)?" (?P<s>\d{3}) (?P<b>\S+) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)

def parse_dt(raw):
    # 核心级提速：放弃高开销正则匹配，直接使用字节流切片提取时间戳
    try:
        start = raw.find(b'[')
        if start == -1: return None
        end = raw.find(b' ', start)
        if end == -1: return None
        t_str = raw[start+1:end].decode("ascii")
        return datetime.strptime(t_str, "%d/%b/%Y:%H:%M:%S")
    except Exception:
        return None

def clean_text(s):
    # 彻底修复中文与嵌套URL乱码：降维到 bytes 层处理
    if isinstance(s, str):
        s = s.encode("utf-8", "ignore")

    for _ in range(5):
        ns = unquote_to_bytes(s)
        if ns == s:
            break
        s = ns

    # 使用 replace 容错解码，防止非法字符导致整行丢失
    s_str = s.decode("utf-8", "replace")

    for bad in ["\\x16", "\\x03", "\\x02", "\x16", "\x03", "\x02"]:
        s_str = s_str.replace(bad, "")

    return html.escape(s_str)

def open_log(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rb")
    return open(path, "rb")

def human_bytes(n):
    n = float(n or 0)
    for u in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024:
            return f"{n:.1f}{u}"
        n /= 1024
    return f"{n:.1f}PB"

def read_text(path):
    try:
        with open(path, "r", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""

def nginx_map():
    dirs = [
        "/etc/nginx",
        "/usr/local/nginx/conf",
        "/www/server/panel/vhost/nginx",
        "/opt/1panel/apps/openresty/openresty/conf",
    ]

    mp = {}

    for d in dirs:
        if not os.path.exists(d):
            continue

        for root, _, files in os.walk(d):
            for f in files:
                if not (f.endswith(".conf") or f.endswith(".vhost") or "." not in f):
                    continue

                path = os.path.join(root, f)
                txt = read_text(path)

                for block in re.findall(r"server\s*\{([\s\S]*?)\n\}", txt):
                    names = []
                    for s in re.findall(r"server_name\s+([^;]+);", block):
                        for x in s.split():
                            if x not in ["_", "localhost"] and not x.startswith("$"):
                                names.append(x)

                    if not names:
                        continue

                    logs = re.findall(r"access_log\s+([^;\s]+)", block)
                    if not logs:
                        logs = ["/var/log/nginx/access.log"]

                    for lp in logs:
                        if lp == "off":
                            continue
                        mp.setdefault(os.path.realpath(lp), set()).update(names)

    for k, v in mp.items():
        print(k + "\t" + ",".join(sorted(v)))

def latest_dt(path):
    if path.endswith(".gz"):
        last = None
        total = 0
        with open_log(path) as f:
            for raw in f:
                total += 1
                x = parse_dt(raw)
                if x:
                    last = x
                if total % 300000 == 0:
                    print(f"\r寻找最新时间：已扫描 {total:,} 行", end="", file=sys.stderr, flush=True)

        print("", file=sys.stderr)
        if last:
            print(f"检测到日志最新时间：{last.strftime('%Y-%m-%d %H:%M:%S')}", file=sys.stderr)
        return last

    size = os.path.getsize(path)
    chunk = 8 * 1024 * 1024
    pos = size
    buf = b""
    checked = 0
    last_print = pytime.time()

    with open(path, "rb") as f:
        while pos > 0:
            n = min(chunk, pos)
            pos -= n
            f.seek(pos)
            data = f.read(n) + buf
            lines = data.split(b"\n")
            buf = lines[0]

            for raw in reversed(lines[1:]):
                checked += 1
                x = parse_dt(raw)
                if x:
                    print(f"\n检测到日志最新时间：{x.strftime('%Y-%m-%d %H:%M:%S')}", file=sys.stderr)
                    return x

            now = pytime.time()
            if now - last_print >= 0.5:
                pct = (size - pos) / size * 100 if size else 100
                print(f"\r寻找最新时间：{pct:5.1f}% | 已检查 {checked:,} 行", end="", file=sys.stderr, flush=True)
                last_print = now

    print("", file=sys.stderr)
    return None

def filter_from_source(path, days, out):
    base = latest_dt(path)
    if not base:
        print("RANGE=无可解析时间|无")
        return

    base_day = base.date()

    if days >= 30000:
        print(f"筛选全部日志，基准最新时间：{base.strftime('%Y-%m-%d %H:%M:%S')}", file=sys.stderr)

        if path.endswith(".gz"):
            with open_log(path) as a, open(out, "wb") as b:
                for raw in a:
                    b.write(raw)
        else:
            subprocess.call(["cp", path, out])

        print(f"RANGE=全部|{base.strftime('%Y-%m-%d')}")
        return

    start_day = base_day - timedelta(days=days - 1)
    start = datetime.combine(start_day, time.min)
    end = datetime.combine(base_day + timedelta(days=1), time.min)

    print(f"时间范围：{start_day} 00:00:00 至 {base_day} 23:59:59", file=sys.stderr)

    if path.endswith(".gz"):
        total = 0
        kept = 0
        with open_log(path) as a, open(out, "wb") as b:
            for raw in a:
                total += 1
                x = parse_dt(raw)
                if x and start <= x < end:
                    b.write(raw)
                    kept += 1
                if total % 200000 == 0:
                    print(f"\r筛选最近{days}天：已扫描 {total:,} 行，命中 {kept:,} 行", end="", file=sys.stderr, flush=True)

        print("", file=sys.stderr)
        print(f"RANGE={start_day} 至 {base_day}|{base.strftime('%Y-%m-%d')}")
        return

    rev = out + ".rev"
    size = os.path.getsize(path)
    pos = size
    buf = b""
    stop = False
    checked = 0
    kept = 0
    last_print = pytime.time()

    print(f"开始从日志尾部倒读：{human_bytes(size)}", file=sys.stderr)

    with open(path, "rb") as f, open(rev, "wb") as w:
        while pos > 0 and not stop:
            n = min(8 * 1024 * 1024, pos)
            pos -= n
            f.seek(pos)
            data = f.read(n) + buf
            lines = data.split(b"\n")
            buf = lines[0]

            for raw in reversed(lines[1:]):
                checked += 1
                x = parse_dt(raw)

                if x and x < start:
                    stop = True
                    break

                if x and start <= x < end and raw:
                    w.write(raw + b"\n")
                    kept += 1

            now = pytime.time()
            if now - last_print >= 0.5 or stop:
                pct = (size - pos) / size * 100 if size else 100
                print(f"\r筛选最近{days}天：{pct:5.1f}% | 已读 {checked:,} 行 | 命中 {kept:,} 行", end="", file=sys.stderr, flush=True)
                last_print = now

    print("", file=sys.stderr)

    subprocess.call(f"tac {rev} > {out}", shell=True)

    try:
        os.remove(rev)
    except Exception:
        pass

    print(f"RANGE={start_day} 至 {base_day}|{base.strftime('%Y-%m-%d')}")

def filter_from_filtered(src, days, out):
    latest = None
    total = 0

    with open(src, "rb") as f:
        for raw in f:
            total += 1
            x = parse_dt(raw)
            if x:
                latest = x

    if not latest:
        print("RANGE=无数据|无")
        return

    base_day = latest.date()
    start_day = base_day - timedelta(days=days - 1)
    start = datetime.combine(start_day, time.min)
    end = datetime.combine(base_day + timedelta(days=1), time.min)

    kept = 0
    scanned = 0
    last_print = pytime.time()

    with open(src, "rb") as a, open(out, "wb") as b:
        for raw in a:
            scanned += 1
            x = parse_dt(raw)
            if x and start <= x < end:
                b.write(raw)
                kept += 1

            now = pytime.time()
            if now - last_print >= 0.5:
                print(f"\r从上级结果筛{days}天：已扫描 {scanned:,}/{total:,} 行，命中 {kept:,} 行", end="", file=sys.stderr, flush=True)
                last_print = now

    print("", file=sys.stderr)
    print(f"从上级结果筛{days}天：完成，最终命中 {kept:,} 行", file=sys.stderr)
    print(f"RANGE={start_day} 至 {base_day}|{latest.strftime('%Y-%m-%d')}")

def add_counter(counter, key, limit=300):
    counter[key] += 1
    if len(counter) > limit:
        keep = Counter(dict(counter.most_common(limit // 2)))
        counter.clear()
        counter.update(keep)

def pct(a, b):
    return "0%" if not b else f"{a * 100 / b:.1f}%"

def empty_summary():
    return {
        "pv": 0,
        "real": 0,
        "real_uv": 0,
        "uv": 0,
        "bot": 0,
        "scan": 0,
        "s2": 0,
        "s3": 0,
        "s4": 0,
        "s5": 0,
        "bytes": 0,
        "real_rate": "0%",
        "scan_rate": "0%",
        "bot_rate": "0%",
        "advice": "无数据",
        "reason": "这个时间段没有可解析日志。",
        "risk": ["无数据"],
        "first": "-",
        "last": "-",
        "urls": [],
        "ips": [],
        "bad": [],
        "ua": [],
        "ref": [],
        "status": []
    }

def summary(path):
    try:
        pv = real = bot = scan = s2 = s3 = s4 = s5 = bytes_ = 0
        ips = set()
        real_ips = set()

        urls = Counter()
        ips_top = Counter()
        bad = Counter()
        ua_top = Counter()
        ref_top = Counter()
        status_top = Counter()

        first_dt = None
        last_dt = None

        bots = (
            "bot", "spider", "crawler", "curl", "wget", "python",
            "go-http-client", "scanner", "nuclei", "sqlmap", "zgrab", "masscan"
        )
        bads = (
            ".env", "phpinfo", "/cgi-bin/", "/.git", "wp-login",
            "wp-admin", "actuator", "vendor/phpunit", "boaform",
            "manager/html", "solr"
        )
        statics = (
            ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg",
            ".ico", ".webp", ".woff", ".woff2", ".map", ".mp4", ".mp3"
        )

        with open(path, "rb") as f:
            for raw in f:
                m = line_re.match(raw)
                if not m:
                    continue

                dt = parse_dt(raw)
                if dt:
                    if first_dt is None or dt < first_dt:
                        first_dt = dt
                    if last_dt is None or dt > last_dt:
                        last_dt = dt

                pv += 1

                ip = m.group("ip").decode("utf-8", "ignore")
                url = (m.group("u") or b"-")
                ua = (m.group("ua") or b"").decode("utf-8", "ignore")
                ref = (m.group("ref") or b"-").decode("utf-8", "ignore")
                status = int(m.group("s"))
                b = m.group("b")

                if b.isdigit():
                    bytes_ += int(b)

                low_ua = ua.lower()
                low_mix = (url.decode('utf-8','ignore') + " " + ua).lower()

                isbot = any(x in low_ua for x in bots)
                isbad = any(x in low_mix for x in bads)
                isstatic = url.decode('utf-8','ignore').lower().split("?")[0].endswith(statics)
                isreal = (not isbot) and (not isbad) and (not isstatic) and status < 400

                ips.add(ip)

                if isbot:
                    bot += 1

                if isbad:
                    scan += 1
                    add_counter(bad, clean_text(url))

                if 200 <= status < 300:
                    s2 += 1
                elif 300 <= status < 400:
                    s3 += 1
                elif 400 <= status < 500:
                    s4 += 1
                elif status >= 500:
                    s5 += 1

                if isreal:
                    real += 1
                    real_ips.add(ip)

                add_counter(urls, clean_text(url))
                add_counter(ips_top, ip)
                add_counter(ua_top, html.escape(ua or "-"))
                add_counter(ref_top, html.escape(ref or "-"))
                add_counter(status_top, str(status))

        if pv == 0:
            print(json.dumps(empty_summary(), ensure_ascii=False))
            return

        scan_rate = (scan + s4) / pv
        bot_rate = bot / pv

        if real >= 1000 or len(real_ips) >= 100:
            advice = "建议保留"
            reason = "真实访问量较高。"
        elif real >= 200 or len(real_ips) >= 20:
            advice = "可以保留"
            reason = "有一定真实访问。"
        elif real >= 50 or len(real_ips) >= 5:
            advice = "低流量观察"
            reason = "有少量真实访问，建议结合业务价值判断。"
        else:
            advice = "可考虑不续费"
            reason = "真实访问很少。"

        risk = []
        if scan_rate >= 0.5:
            risk.append("扫描/404占比高")
        if bot_rate >= 0.5:
            risk.append("机器人占比高")
        if s5 > 0:
            risk.append("存在5xx错误")
        if not risk:
            risk.append("暂无明显异常")

        obj = {
            "pv": pv,
            "real": real,
            "real_uv": len(real_ips),
            "uv": len(ips),
            "bot": bot,
            "scan": scan,
            "s2": s2,
            "s3": s3,
            "s4": s4,
            "s5": s5,
            "bytes": bytes_,
            "real_rate": pct(real, pv),
            "scan_rate": pct(scan + s4, pv),
            "bot_rate": pct(bot, pv),
            "advice": advice,
            "reason": reason,
            "risk": risk,
            "first": first_dt.strftime("%Y-%m-%d %H:%M:%S") if first_dt else "-",
            "last": last_dt.strftime("%Y-%m-%d %H:%M:%S") if last_dt else "-",
            "urls": urls.most_common(10),
            "ips": ips_top.most_common(10),
            "bad": bad.most_common(10),
            "ua": ua_top.most_common(10),
            "ref": ref_top.most_common(10),
            "status": status_top.most_common(10)
        }

        print(json.dumps(obj, ensure_ascii=False))
    except Exception as e:
        obj = empty_summary()
        obj["reason"] = "中文概览解析失败，但 GoAccess 原始报告可能仍可打开。"
        obj["risk"] = [str(e)]
        print(json.dumps(obj, ensure_ascii=False))

if mode == "map":
    nginx_map()
elif mode == "filter-source":
    filter_from_source(sys.argv[2], int(sys.argv[3]), sys.argv[4])
elif mode == "filter-file":
    filter_from_filtered(sys.argv[2], int(sys.argv[3]), sys.argv[4])
elif mode == "summary":
    summary(sys.argv[2])
PY

chmod +x "$TMP/tool.py"

declare -A MAP
while IFS=$'\t' read -r log domains; do
  [[ -n "${log:-}" ]] && MAP["$log"]="$domains"
done < <(python3 "$TMP/tool.py" map)

detect_logs() {
  {
    find /www/wwwlogs -type f \( -name "*.log" -o -name "*.log.gz" \) 2>/dev/null || true
    find /var/log/nginx /usr/local/nginx/logs /var/log/caddy -type f \( -name "*.log" -o -name "*.log.gz" \) 2>/dev/null || true
    find /opt/1panel -type f \( -name "access.log" -o -name "*.log" -o -name "*.log.gz" \) 2>/dev/null || true
  } | awk 'NF && !seen[$0]++' | grep -vi error || true
}

domain_name() {
  local p="$1"
  local real
  local b

  real="$(realpath "$p" 2>/dev/null || echo "$p")"

  if [[ -n "${MAP[$real]:-}" ]]; then
    echo "${MAP[$real]}"
    return
  fi

  b="$(basename "$p")"
  b="${b%.gz}"
  b="${b%.log}"
  b="${b%.access}"
  b="${b%-access}"
  b="${b%_access}"

  if [[ "$p" =~ /sites/([^/]+)/log/ ]]; then
    echo "${BASH_REMATCH[1]}"
  elif [[ "$b" == "access" || "$b" == "nginx" || "$b" == "tcp" || "$b" == "tcp-access" ]]; then
    echo "shared-access"
  else
    echo "$b"
  fi
}

safe_name() {
  echo "$1" | sed 's#[^a-zA-Z0-9._-]#_#g' | cut -c1-80
}

human() {
  awk -v b="$1" 'BEGIN{
    split("B KB MB GB TB",u);
    i=1;
    while(b>=1024 && i<5){b/=1024;i++}
    printf "%.1f%s",b,u[i]
  }'
}

run_goaccess() {
  local input="$1"
  local output="$2"
  local title="$3"

  echo "生成 GoAccess：$title"

  goaccess "$input" \
    --log-format=COMBINED \
    --ignore-crawlers \
    --no-global-config \
    --html-report-title="$title" \
    -o "$output" >/dev/null 2>&1 || return 1
}

json_get_file() {
  python3 - "$1" "$2" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print(d.get(sys.argv[2], ""))
except Exception:
    print("")
PY
}

json_list_file() {
  python3 - "$1" "$2" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    for item, c in d.get(sys.argv[2], []):
        print(f"<li><b>{c}</b> × {item}</li>")
except Exception:
    pass
PY
}

make_section() {
  local domain="$1"
  local safed="$2"
  local label="$3"
  local days="$4"
  local filtered="$5"
  local range_text="$6"

  local report="${safed}_${days}.html"
  local jsonfile="$TMP/${safed}_${days}.json"

  [[ -s "$filtered" ]] || {
    echo "$label 无数据，跳过"
    return
  }

  python3 "$TMP/tool.py" summary "$filtered" > "$jsonfile" 2>/dev/null || echo '{"pv":0}' > "$jsonfile"

  local pv real real_uv uv bot scan s2 s3 s4 s5 bytes real_rate scan_rate bot_rate advice reason first last size_h go_link

  pv="$(json_get_file "$jsonfile" pv)"
  real="$(json_get_file "$jsonfile" real)"
  real_uv="$(json_get_file "$jsonfile" real_uv)"
  uv="$(json_get_file "$jsonfile" uv)"
  bot="$(json_get_file "$jsonfile" bot)"
  scan="$(json_get_file "$jsonfile" scan)"
  s2="$(json_get_file "$jsonfile" s2)"
  s3="$(json_get_file "$jsonfile" s3)"
  s4="$(json_get_file "$jsonfile" s4)"
  s5="$(json_get_file "$jsonfile" s5)"
  bytes="$(json_get_file "$jsonfile" bytes)"
  real_rate="$(json_get_file "$jsonfile" real_rate)"
  scan_rate="$(json_get_file "$jsonfile" scan_rate)"
  bot_rate="$(json_get_file "$jsonfile" bot_rate)"
  advice="$(json_get_file "$jsonfile" advice)"
  reason="$(json_get_file "$jsonfile" reason)"
  first="$(json_get_file "$jsonfile" first)"
  last="$(json_get_file "$jsonfile" last)"

  size_h="$(human "${bytes:-0}")"

  if run_goaccess "$filtered" "$OUT/$report" "$domain｜$label｜$range_text"; then
    go_link="<a class='btn' href='$report'>打开 $label GoAccess 原始报告</a>"
  else
    go_link="<div class='badge'>GoAccess 原始报告生成失败，但中文概览已生成</div>"
  fi

  cat >> "$INDEX" <<HTML
<hr>
<details open class='time-group'>
<summary><div><h3>$label <small>($range_text)</small></h3></div></summary>
<div class='advice'>续费建议：${advice:-无数据}</div>
<p>${reason:-}</p>
<p><small>实际日志覆盖：${first:-} ~ ${last:-}</small></p>

<div class='grid'>
  <div><b>${real_uv:-0}</b><span>真实UV</span></div>
  <div><b>${real:-0}</b><span>真实PV</span></div>
  <div><b>${pv:-0}</b><span>总请求</span></div>
  <div><b>${uv:-0}</b><span>全部IP数</span></div>
  <div><b>${real_rate:-0%}</b><span>真实占比</span></div>
  <div><b>${scan_rate:-0%}</b><span>扫描/4xx占比</span></div>
  <div><b>${bot_rate:-0%}</b><span>机器人占比</span></div>
  <div><b>$size_h</b><span>流量</span></div>
  <div><b>${scan:-0}</b><span>扫描请求</span></div>
  <div><b>${bot:-0}</b><span>机器人请求</span></div>
  <div><b>${s2:-0}/${s3:-0}/${s4:-0}/${s5:-0}</b><span>2xx/3xx/4xx/5xx</span></div>
</div>

<div class='risk'>
HTML

  python3 - "$jsonfile" <<'PY' >> "$INDEX"
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    for x in d.get("risk", []):
        print(f"<span>{x}</span>")
except Exception:
    pass
PY

  cat >> "$INDEX" <<HTML
</div>

$go_link

<details>
<summary><div>展开中文明细</div></summary>

<h4>访问最多 URL</h4>
<ul>
HTML

  json_list_file "$jsonfile" urls >> "$INDEX"

  echo "</ul><h4>访问最多 IP</h4><ul>" >> "$INDEX"
  json_list_file "$jsonfile" ips >> "$INDEX"

  echo "</ul><h4>疑似扫描路径</h4><ul>" >> "$INDEX"
  json_list_file "$jsonfile" bad >> "$INDEX"

  echo "</ul><h4>User-Agent 排行</h4><ul>" >> "$INDEX"
  json_list_file "$jsonfile" ua >> "$INDEX"

  echo "</ul><h4>来源 Referrer</h4><ul>" >> "$INDEX"
  json_list_file "$jsonfile" ref >> "$INDEX"

  echo "</ul><h4>状态码分布</h4><ul>" >> "$INDEX"
  json_list_file "$jsonfile" status >> "$INDEX"

  echo "</ul></details>" >> "$INDEX"
  echo "</details>" >> "$INDEX"
}

mapfile -t LOGS < <(detect_logs)

if [[ ${#LOGS[@]} -eq 0 ]]; then
  echo "没找到访问日志"
  exit 1
fi

INDEX="$OUT/index.html"

cat > "$INDEX" <<HTML
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>域名访问详细报告</title>
<style>
body{margin:0;background:#0f172a;color:#e5e7eb;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial;padding:16px}
h1{font-size:25px}
h2{font-size:22px;margin:bottom:6px}
h3{margin-top:0px}
.card{background:#111827;border:1px solid #334155;border-radius:18px;padding:16px;margin:16px 0}
.btn{display:block;background:#1e293b;color:#38bdf8;text-decoration:none;padding:13px;border-radius:12px;margin:10px 0;font-size:17px}
small{color:#94a3b8;word-break:break-all}
.badge{display:inline-block;background:#172554;color:#bfdbfe;padding:5px 10px;border-radius:999px;margin:5px 5px 8px 0}
.advice{display:inline-block;background:#422006;color:#fde68a;padding:6px 12px;border-radius:999px;margin:8px 0}
.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin:12px 0}
.grid div{background:#020617;border-radius:12px;padding:12px;min-width:0;overflow-wrap:break-word;}
.grid b{display:block;color:#38bdf8;font-size:clamp(16px,4.5vw,23px);line-height:1.2;margin-bottom:4px;word-break:break-all;}
.grid span{color:#94a3b8}
.risk span{display:inline-block;background:#3f1d1d;color:#fecaca;padding:5px 10px;border-radius:999px;margin:4px}
li{line-height:1.75;word-break:break-all}
hr{border:0;border-top:1px solid #334155;margin:18px 0}

/* 全局可折叠面板样式优化，带状态指示器 */
details > summary { cursor:pointer; list-style:none; outline:none; display:flex; align-items:flex-start; gap:8px; user-select:none; padding:4px 0; margin-bottom:8px;}
details > summary::-webkit-details-marker { display:none; }
details > summary::before { content:'▶'; color:#38bdf8; transition:transform 0.2s ease; font-size:15px; flex-shrink:0; display:inline-block; margin-top:4px; }
details[open] > summary::before { transform:rotate(90deg); }
details > summary:hover { opacity: 0.8; }
details > summary > div { flex-grow:1; }
details > summary h2, details > summary h3 { margin:0; display:inline-block; vertical-align:middle; }
</style>
</head>
<body>
<h1>域名访问详细报告</h1>
<p>模式：$RANGE_CHOICE。1天/7天/30天都以日志中最新一条时间为基准。默认全部展开，点击标题栏折叠。</p>
HTML

for log in "${LOGS[@]}"; do
  [[ -s "$log" ]] || continue

  domain="$(domain_name "$log")"
  base_safe="$(safe_name "$domain")"
  id="$(printf '%s' "$log" | md5sum | awk '{print substr($1,1,8)}')"
  safed="${base_safe}_${id}"

  echo
  echo "处理：$domain ← $log"

  # 为域名卡片加入带图标的展开层（默认 open）
  echo "<div class='card'><details open class='domain-group'><summary><div><h2>$domain</h2><br><small>$log</small></div></summary>" >> "$INDEX"

  if [[ "$domain" == "shared-access" || "$domain" == *,* ]]; then
    echo "<span class='badge'>共享日志：如果日志格式没有 Host，只能参考，不能精确拆分域名</span>" >> "$INDEX"
  fi

  log1="$TMP/${safed}_1.log"
  log7="$TMP/${safed}_7.log"
  log30="$TMP/${safed}_30.log"
  logall="$TMP/${safed}_all.log"

  range1_text=""
  range7_text=""
  range30_text=""
  rangeall_text=""

  if [[ "$MAX_SOURCE_DAYS" == "30" ]]; then
    echo "筛选：$domain / 30天（只扫原始日志一次）"
    range30="$(python3 "$TMP/tool.py" filter-source "$log" 30 "$log30" > "$TMP/range_${safed}_30.txt")"
    range30_text="$(grep '^RANGE=' "$TMP/range_${safed}_30.txt" | tail -n1 | sed 's/^RANGE=//' | cut -d'|' -f1 || true)"

    if [[ "$NEED_7" == "1" && -s "$log30" ]]; then
      echo "筛选：$domain / 7天（从30天结果筛）"
      python3 "$TMP/tool.py" filter-file "$log30" 7 "$log7" > "$TMP/range_${safed}_7.txt"
      range7_text="$(grep '^RANGE=' "$TMP/range_${safed}_7.txt" | tail -n1 | sed 's/^RANGE=//' | cut -d'|' -f1 || true)"
    fi

    if [[ "$NEED_1" == "1" ]]; then
      if [[ -s "$log7" ]]; then
        echo "筛选：$domain / 1天（从7天结果筛）"
        python3 "$TMP/tool.py" filter-file "$log7" 1 "$log1" > "$TMP/range_${safed}_1.txt"
      elif [[ -s "$log30" ]]; then
        echo "筛选：$domain / 1天（从30天结果筛）"
        python3 "$TMP/tool.py" filter-file "$log30" 1 "$log1" > "$TMP/range_${safed}_1.txt"
      fi
      range1_text="$(grep '^RANGE=' "$TMP/range_${safed}_1.txt" 2>/dev/null | tail -n1 | sed 's/^RANGE=//' | cut -d'|' -f1 || true)"
    fi

  elif [[ "$MAX_SOURCE_DAYS" == "7" ]]; then
    echo "筛选：$domain / 7天（只扫原始日志一次）"
    python3 "$TMP/tool.py" filter-source "$log" 7 "$log7" > "$TMP/range_${safed}_7.txt"
    range7_text="$(grep '^RANGE=' "$TMP/range_${safed}_7.txt" | tail -n1 | sed 's/^RANGE=//' | cut -d'|' -f1 || true)"

    if [[ "$NEED_1" == "1" && -s "$log7" ]]; then
      echo "筛选：$domain / 1天（从7天结果筛）"
      python3 "$TMP/tool.py" filter-file "$log7" 1 "$log1" > "$TMP/range_${safed}_1.txt"
      range1_text="$(grep '^RANGE=' "$TMP/range_${safed}_1.txt" | tail -n1 | sed 's/^RANGE=//' | cut -d'|' -f1 || true)"
    fi

  else
    echo "筛选：$domain / 1天（只扫原始日志一次）"
    python3 "$TMP/tool.py" filter-source "$log" 1 "$log1" > "$TMP/range_${safed}_1.txt"
    range1_text="$(grep '^RANGE=' "$TMP/range_${safed}_1.txt" | tail -n1 | sed 's/^RANGE=//' | cut -d'|' -f1 || true)"
  fi

  if [[ "$NEED_ALL" == "1" ]]; then
    echo "筛选：$domain / 全部"
    python3 "$TMP/tool.py" filter-source "$log" 36500 "$logall" > "$TMP/range_${safed}_all.txt"
    rangeall_text="$(grep '^RANGE=' "$TMP/range_${safed}_all.txt" | tail -n1 | sed 's/^RANGE=//' | cut -d'|' -f1 || true)"
  fi

  [[ "$NEED_1" == "1" ]] && make_section "$domain" "$safed" "1天" "1" "$log1" "$range1_text"
  [[ "$NEED_7" == "1" ]] && make_section "$domain" "$safed" "7天" "7" "$log7" "$range7_text"
  [[ "$NEED_30" == "1" ]] && make_section "$domain" "$safed" "30天" "30" "$log30" "$range30_text"
  [[ "$NEED_ALL" == "1" ]] && make_section "$domain" "$safed" "全部" "36500" "$logall" "$rangeall_text"

  echo "</details></div>" >> "$INDEX"
done

echo "</body></html>" >> "$INDEX"

IP="$(hostname -I | tr ' ' '\n' | grep -E '^[0-9]+\.' | head -n1 || true)"
[[ -z "$IP" ]] && IP="$(curl -4 -s --max-time 3 https://api.ipify.org || true)"
IP="${IP:-127.0.0.1}"

echo
echo "完成"
echo "报告目录: $OUT"
echo "访问地址: http://$IP:$PORT"
echo

cd "$OUT"
python3 -m http.server "$PORT" --bind 0.0.0.0 &
PID=$!

read -rp "按回车停止网页服务并清理..."

kill "$PID" 2>/dev/null || true
rm -rf "$TMP"

if [[ "$NEED_REMOVE" == "1" ]]; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get remove -y goaccess || true
  elif command -v yum >/dev/null 2>&1; then
    yum remove -y goaccess || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf remove -y goaccess || true
  fi
fi
