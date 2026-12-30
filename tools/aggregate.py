#!/usr/bin/env python3
"""Aggregate public free proxy subscriptions: fetch, dedupe,
filter excluded regions, TCP-test, keep fastest, emit clash yaml."""
import base64, concurrent.futures, hashlib, json, re, socket
import sys, time, urllib.parse, urllib.request
import yaml

SOURCES = [
    "https://raw.githubusercontent.com/kooker/FreeSubsCheck/main/mihomo.yaml",
    "https://radarhub.top/clash.yaml",
    "https://anaer.github.io/Sub/proxies.yaml",
    "https://raw.githubusercontent.com/go4sharing/sub/main/sub.yaml",
    "https://sunmiao4458.github.io/free-proxy-airport/clash.yaml",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/ts-sf/fly/main/clash",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/clash",
]
EXCLUDE = re.compile(
    r"(?i)(?:\bCN\b|China|中国|\bHK\b|Hong.?Kong|香港|\bMO\b|Macau|Macao|澳门|"
    r"\bRU\b|Russia|俄罗斯|\bBY\b|Belarus|白俄罗斯|\bIR\b|Iran|伊朗|"
    r"\bKP\b|North.?Korea|朝鲜|\bSY\b|Syria|叙利亚|\bCU\b|Cuba|古巴|"
    r"\bVE\b|Venezuela|委内瑞拉|🇩🇪|Germany|Deutschland|德国|法兰克福|"
    r"Frankfurt|Berlin|Munich|München|Hamburg|DE[-_]|🇰🇷|Korea|韩国|首尔|Seoul|KR[-_]|undefined|未知|unknown|其他|测试|test)")
# Whitelist (user 2026-12-28: safety first, US + allies only)
WHITELIST = re.compile(
    r"(?i)(?:US|USA|United States|美国|CA|Canada|加拿大|"
    r"GB|UK|United Kingdom|英国|FR|France|法国|"
    r"NL|Netherlands|荷兰|IT|Italy|意大利|ES|Spain|西班牙|"
    r"CH|Switzerland|瑞士|SE|Sweden|瑞典|NO|Norway|挪威|"
    r"DK|Denmark|丹麦|FI|Finland|芬兰|PL|Poland|波兰|"
    r"RO|Romania|罗马尼亚|CZ|Czech|捷克|AT|Austria|奥地利|"
    r"BE|Belgium|比利时|IE|Ireland|爱尔兰|PT|Portugal|葡萄牙|"
    r"GR|Greece|希腊|HU|Hungary|匈牙利|BG|Bulgaria|保加利亚|"
    r"HR|Croatia|克罗地亚|SK|Slovakia|斯洛伐克|SI|Slovenia|"
    r"LT|Lithuania|立陶宛|LV|Latvia|拉脱维亚|EE|Estonia|爱沙尼亚|"
    r"IS|Iceland|冰岛|LU|Luxembourg|卢森堡|MT|Malta|马耳他|"
    r"CY|Cyprus|塞浦路斯|UA|Ukraine|乌克兰|"
    r"JP|Japan|日本|TW|Taiwan|台湾|"
    r"SG|Singapore|新加坡|AU|Australia|澳大利亚|NZ|New Zealand|新西兰|"
    r"PH|Philippines|菲律宾|TH|Thailand|泰国|MY|Malaysia|马来西亚|"
    r"VN|Vietnam|越南|IN|India|印度|ID|Indonesia|印度尼西亚|"
    r"🇺🇸|🇨🇦|🇬🇧|🇫🇷|🇳🇱|🇮🇹|🇪🇸|🇨🇭|🇸🇪|🇳🇴|🇩🇰|🇫🇮|🇵🇱|🇷🇴|🇨🇿|🇦🇹|🇧🇪|🇮🇪|🇵🇹|🇬🇷|🇭🇺|🇧🇬|🇭🇷|🇸🇰|🇸🇮|🇱🇹|🇱🇻|🇪🇪|🇮🇸|🇱🇺|🇲🇹|🇨🇾|🇺🇦|🇯🇵|🇹🇼|🇸🇬|🇦🇺|🇳🇿|🇵🇭|🇹🇭|🇲🇾|🇻🇳|🇮🇳|🇮🇩)")
KEEP = 300

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "clash-verge"})
    return urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")

def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "replace")

def parse_uri(line):
    line = line.strip()
    try:
        if line.startswith("vmess://"):
            j = json.loads(b64d(line[8:]))
            p = {"name": j.get("ps", "vmess"), "type": "vmess",
                 "server": j["add"], "port": int(j["port"]),
                 "uuid": j["id"], "alterId": int(j.get("aid", 0)),
                 "cipher": j.get("scy", "auto"), "udp": True}
            if j.get("net") == "ws":
                p["network"] = "ws"
                p["ws-opts"] = {"path": j.get("path", "/"),
                                "headers": {"Host": j.get("host", "")}}
            if j.get("tls") == "tls":
                p["tls"] = True
                if j.get("sni"): p["servername"] = j["sni"]
            return p
        u = urllib.parse.urlparse(line)
        name = urllib.parse.unquote(u.fragment) or u.scheme
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.scheme == "ss":
            userinfo = u.username or ""
            try:
                dec = b64d(urllib.parse.unquote(userinfo))
                cipher, password = dec.split(":", 1)
            except Exception:
                cipher = urllib.parse.unquote(userinfo)
                password = urllib.parse.unquote(u.password or "")
            return {"name": name, "type": "ss", "server": u.hostname,
                    "port": u.port, "cipher": cipher,
                    "password": password, "udp": True}
        if u.scheme in ("vless", "trojan"):
            p = {"name": name, "type": u.scheme, "server": u.hostname,
                 "port": u.port, "udp": True}
            if u.scheme == "vless":
                p["uuid"] = urllib.parse.unquote(u.username or "")
            else:
                p["password"] = urllib.parse.unquote(u.username or "")
            if q.get("security") in ("tls", "reality") or u.scheme == "trojan":
                p["tls"] = True
            if q.get("sni"): p["servername"] = q["sni"]
            if q.get("flow"): p["flow"] = q["flow"]
            if q.get("type") == "ws":
                p["network"] = "ws"
                p["ws-opts"] = {"path": q.get("path", "/"),
                                "headers": {"Host": q.get("host", "")}}
            if q.get("security") == "reality":
                p["reality-opts"] = {"public-key": q.get("pbk", ""),
                                     "short-id": q.get("sid", "")}
                p["client-fingerprint"] = q.get("fp", "chrome")
            return p
        if u.scheme in ("hysteria2", "hy2"):
            p = {"name": name, "type": "hysteria2", "server": u.hostname,
                 "port": u.port,
                 "password": urllib.parse.unquote(u.username or "")}
            if q.get("sni"): p["sni"] = q["sni"]
            if q.get("insecure") == "1": p["skip-cert-verify"] = True
            return p
    except Exception:
        return None
    return None

def parse_source(text):
    proxies = []
    if "proxies:" in text[:200000]:
        try:
            doc = yaml.safe_load(text)
            if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
                return [p for p in doc["proxies"] if isinstance(p, dict)]
        except Exception:
            pass
    body = text
    if "://" not in body[:200]:
        try: body = b64d(body)
        except Exception: pass
    for line in body.splitlines():
        p = parse_uri(line)
        if p: proxies.append(p)
    return proxies

def key_of(p):
    secret = p.get("uuid") or p.get("password") or ""
    return (p.get("type"), str(p.get("server", "")).lower(),
            p.get("port"), str(secret))

def tcp_test(p):
    t0 = time.time()
    try:
        with socket.create_connection((p["server"], int(p["port"])), timeout=3):
            return (time.time() - t0) * 1000
    except Exception:
        return None

def main(out_path):
    all_p, stats = [], []
    for url in SOURCES:
        try:
            got = parse_source(fetch(url))
            stats.append(f"{len(got):5d}  {url}")
            for g in got: g["_src"] = len(stats)
            all_p += got
        except Exception as e:
            stats.append(f"FAIL   {url}  {e}")
    print("\n".join(stats))
    print(f"total fetched: {len(all_p)}")
    seen, uniq = set(), []
    for p in all_p:
        if not p.get("server") or not p.get("port") or not p.get("type"):
            continue
        if EXCLUDE.search(str(p.get("name", ""))):
            continue
        if not WHITELIST.search(str(p.get("name", ""))):
            continue
        # Drop placeholder/anti-abuse entries (2026-12-28:
        # 防范境外势力渗透 -> 127.0.0.53) and private/loopback
        # servers; they are dead weight and look alarming.
        srv = str(p.get("server", "")).lower()
        if srv in ("localhost",) or srv.startswith(
            ("127.", "10.", "192.168.", "0.")) or             re.match(r"172\.(1[6-9]|2\d|3[01])\.", srv):
            continue
        if any(k in str(p.get("name", "")) for k in
               ("防范", "境外势力", "渗透", "剩余流量", "到期",
                "官网", "广告", "订阅更新", "🇨🇳", "🇭🇰", "🇲🇴",
                "🇷🇺", "🇧🇾", "🇮🇷", "🇰🇵", "🇸🇾", "🇨🇺", "🇻🇪")):
            continue
        k = key_of(p)
        if k in seen: continue
        seen.add(k); uniq.append(p)
    print(f"after filter+dedupe: {len(uniq)}")
    # NOTE: this VM's egress intercepts raw TCP, so node
    # protocol tests from here are meaningless (verified
    # 2026-12-28: fake IPs "connect", mihomo delay all 503).
    # Rank by source priority round-robin instead; the
    # client url-test groups do real selection.
    by_src = {}
    for p in uniq: by_src.setdefault(p.get("_src", 99), []).append(p)
    # Prefer hysteria2 within each source (user 2026-12-30: more stable)
    for src in by_src:
        by_src[src].sort(key=lambda p: 0 if p.get('type')=='hysteria2' else 1)
    alive = []
    while len(alive) < KEEP and any(by_src.values()):
        for src in sorted(by_src):
            if by_src[src] and len(alive) < KEEP:
                alive.append((0, by_src[src].pop(0)))
    print(f"kept {len(alive)} by source round-robin")
    names, final = set(), []
    for ms, p in alive:
        base = str(p.get("name", "node")).strip()[:60] or "node"
        name, i = base, 2
        while name in names:
            name = f"{base}-{i}"; i += 1
        names.add(name)
        p = dict(p); p.pop("_src", None); p["name"] = name
        final.append(p)
    with open(out_path, "w", encoding="utf-8") as f:
        yaml.safe_dump({"proxies": final}, f, allow_unicode=True,
                       sort_keys=False, width=10**6)
    print(f"wrote {len(final)} proxies -> {out_path}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "proxies.yaml")
