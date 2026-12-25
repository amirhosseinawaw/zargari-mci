#!/usr/bin/env python3
"""Zargari MCI scanner: find free servers from public Telegram channels
that have the best chance on Hamrah-e Aval (MCI), which filters hardest.

Strategy (no foreign scanning cuts): collect fresh configs from public
Telegram channels, keep only filter-resistant transports first
(REALITY, Hysteria2, TUIC, WebSocket+TLS, gRPC+TLS), dedupe by endpoint,
and publish a wide list. The sing-box core in Hiddify/Karing (AUTO)
tests them on Amir's own MCI connection and picks the fastest.
"""
import base64
import concurrent.futures
import html
import json
import re
import time
import urllib.request
from datetime import datetime, timezone

CHANNELS = [
    "abc_vpn_configs", "PrivateVPNs", "VlessConfig", "FreakConfig",
    "EliV2ray", "V2rayNG3", "Easy_Free_VPN", "v2ray_for_free",
    "FreeV2rays", "CAA_V2ray", "supreme_vpns", "proxystore11",
    "DirectVPN", "VmessProtocol", "yaney_01", "v2ray_outlineir",
    "Outline_Vpn", "v2rayan", "free4allVPN", "vpn_ocean",
    "configV2rayForFree", "iranvpnet", "Daily_Configs", "v2ray_config",
    "vless_vmess", "DailyV2ray", "v2rayfree", "FreeV2rayConfig",
    "v2rayngvpn", "v2box", "SolVPN",
]
PAGES = 5
LINK_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic)://[^\s\"'<>\]]+", re.I)
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"}


def fetch_channel(channel):
    links, before = [], None
    for _ in range(PAGES):
        url = f"https://t.me/s/{channel}"
        if before:
            url += f"?before={before}"
        try:
            req = urllib.request.Request(url, headers=UA)
            page = urllib.request.urlopen(req, timeout=25).read().decode(
                "utf-8", "ignore")
        except Exception:
            break
        text = html.unescape(re.sub(r"<[^>]+>", "\n", page))
        links += LINK_RE.findall(text)
        ids = re.findall(rf"/{channel}/(\d+)", page)
        if not ids:
            break
        before = min(int(i) for i in ids)
    return channel, links


def score(link):
    """Filter resistance on MCI: REALITY and UDP protocols first."""
    low = link.lower()
    s = 0
    if "security=reality" in low or "pbk=" in low:
        s += 100
    if low.startswith(("hysteria2://", "hy2://", "tuic://")):
        s += 80
    if "type=ws" in low and ("security=tls" in low or "security=reality" in low):
        s += 60
    if "type=grpc" in low:
        s += 50
    if "security=tls" in low:
        s += 30
    if ":443" in low.split("#")[0]:
        s += 20
    if low.startswith("vless://"):
        s += 10
    return s


def endpoint(link):
    m = re.search(r"@([^/?#]+)", link)
    return m.group(1).lower() if m else link[:60]


def main():
    t0 = time.time()
    all_links = []
    with concurrent.futures.ThreadPoolExecutor(16) as ex:
        for channel, links in ex.map(fetch_channel, CHANNELS):
            print(channel, len(links))
            all_links += links
    seen, unique = set(), []
    for link in all_links:
        link = link.rstrip(".,;)")
        key = endpoint(link)
        if key in seen:
            continue
        seen.add(key)
        unique.append(link)
    unique.sort(key=lambda l: -score(l))
    top = unique[:400]
    plain = "\n".join(top)
    with open("sub_mci_plain.txt", "w") as f:
        f.write(plain + "\n")
    with open("sub_mci.txt", "w") as f:
        f.write(base64.b64encode(plain.encode()).decode() + "\n")
    stats = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "channels": len(CHANNELS),
        "links_found": len(all_links),
        "unique_endpoints": len(unique),
        "published": len(top),
        "runtime_sec": int(time.time() - t0),
    }
    with open("stats.json", "w") as f:
        json.dump(stats, f, indent=1)
    print(json.dumps(stats))


if __name__ == "__main__":
    main()
