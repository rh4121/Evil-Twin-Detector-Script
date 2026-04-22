#!/usr/bin/env python3
"""
Evil Twin Detector 

Scoring:
  S = V · W
  V = (Vbssid, Vchannel, Vsecurity, Vrate, Vvar, Vrssi)

Static V terms:
  - Vbssid    = 0 if BSSID in allowed_bssids else 1
  - Vchannel  = 0 if channel in allowed_channels else 1
  - Vsecurity = 0 if security in allowed_securities else 1

Dynamic V terms (0..1, graded by distance from baseline band):
  For a measured value x and baseline band [L, U] with scale H:
    D = max(0, L-x, x-U)
    V = min(1, D/H)
  (If H missing, we use H = (U-L)/2; if that is 0, then inside-band=0 else 1.)

Baseline input:
  --baseline manual_baseline_TestEvil.json

Requires:
  pip install scapy

Run:
  sudo python3 evil_twin_detector_option1_SW.py \
    --iface wlan1 \
    --ssid "TestEVIL" \
    --baseline manual_baseline_TestEvil.json \
    --scan_time 25 --scan_dwell 0.35 \
    --measure_time 20 --settle_s 0.10 \
    --out results_TestEVIL.json
"""

import argparse, json, os, re, time, subprocess, statistics as stats
from collections import defaultdict
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple

from scapy.all import sniff, Dot11, Dot11Beacon, Dot11Elt, RadioTap  # type: ignore

MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")


# ----------------------------
# small helpers
# ----------------------------
def norm_mac(s: str) -> str:
    return (s or "").strip().lower()

def load_json(path: str) -> Any:
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    with open(path, "r") as f:
        return json.load(f)

def set_channel(iface: str, ch: int, settle: float) -> None:
    subprocess.run(["iw", "dev", iface, "set", "channel", str(ch)],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    time.sleep(settle)

def median(vals: List[float]) -> Optional[float]:
    return float(stats.median(vals)) if vals else None

def iqr(vals: List[float]) -> Optional[float]:
    if len(vals) < 4:
        return None
    s = sorted(vals)
    mid = len(s) // 2
    lo = s[:mid]
    hi = s[mid:] if len(s) % 2 == 0 else s[mid+1:]
    return float(stats.median(hi) - stats.median(lo))

def pvariance(vals: List[float]) -> Optional[float]:
    return float(stats.pvariance(vals)) if len(vals) >= 2 else None

def safe_float(x) -> Optional[float]:
    try:
        return None if x is None else float(x)
    except Exception:
        return None

def clamp01(x: float) -> float:
    return 0.0 if x < 0.0 else 1.0 if x > 1.0 else x


# ----------------------------
# 802.11 parsing
# ----------------------------
def iter_elts(pkt) -> List[Dot11Elt]:
    out = []
    e = pkt.getlayer(Dot11Elt)
    while isinstance(e, Dot11Elt):
        out.append(e)
        e = e.payload.getlayer(Dot11Elt)
    return out

def ssid_of(pkt) -> str:
    for e in iter_elts(pkt):
        if getattr(e, "ID", None) == 0:
            try:
                return (e.info or b"").decode(errors="ignore")
            except Exception:
                return ""
    return ""

def chan_of(pkt) -> Optional[int]:
    # DS Parameter Set (ID=3)
    try:
        for e in iter_elts(pkt):
            if getattr(e, "ID", None) == 3 and getattr(e, "info", None):
                ch = int(e.info[0])
                if 1 <= ch <= 196:
                    return ch
    except Exception:
        pass
    # radiotap fallback (sometimes absent)
    try:
        rt = pkt.getlayer(RadioTap)
        if rt is not None and hasattr(rt, "ChannelFrequency") and rt.ChannelFrequency:
            f = int(rt.ChannelFrequency)
            if 2412 <= f <= 2472:
                return int((f - 2407) / 5)
            if f == 2484:
                return 14
    except Exception:
        pass
    return None

def rssi_of(pkt) -> Optional[int]:
    try:
        rt = pkt.getlayer(RadioTap)
        if rt is not None and hasattr(rt, "dBm_AntSignal") and rt.dBm_AntSignal is not None:
            v = int(rt.dBm_AntSignal)
            if -127 <= v <= 0:
                return v
    except Exception:
        pass
    return None

def beacon_int_tu(pkt) -> Optional[int]:
    try:
        b = pkt.getlayer(Dot11Beacon)
        if b is None:
            return None
        bi = int(getattr(b, "beacon_interval", 0))
        return bi if bi > 0 else None
    except Exception:
        return None

def security_of(pkt) -> str:
    """
    Robust-ish for your test cases:
    - OPN if no privacy + no RSN
    - WPA2 if RSN present
    - else WEP if privacy bit set
    """
    try:
        b = pkt.getlayer(Dot11Beacon)
        if b is None:
            return "UNKNOWN"
        cap = int(getattr(b, "cap", 0))
        privacy = bool(cap & 0x0010)
        has_rsn = any(getattr(e, "ID", None) == 48 for e in iter_elts(pkt))
        if not privacy and not has_rsn:
            return "OPN"
        if has_rsn:
            return "WPA2"
        return "WEP" if privacy else "UNKNOWN"
    except Exception:
        return "UNKNOWN"


# ----------------------------
# baseline model
# ----------------------------
@dataclass
class Baseline:
    ssid: str
    allowed_bssids: List[str]
    allowed_channels: List[int]
    allowed_securities: List[str]
    allowed_bi_tu: List[int]
    rate_band: Dict[str, float]         # expects L/U/H (H optional)
    var_band: Dict[str, float]          # expects L/U/H (H optional)
    rssi_band: Dict[str, float]   # expects L/U (H derived)

def parse_baseline(obj: Any) -> Baseline:
    if not isinstance(obj, dict):
        raise ValueError("Baseline must be a JSON object")

    ssid = str(obj.get("ssid", "")).strip()

    st = obj.get("static", {})
    if not isinstance(st, dict):
        st = {}

    allowed_bssids = [norm_mac(x) for x in st.get("allowed_bssids", []) if isinstance(x, str)]
    allowed_bssids = [b for b in allowed_bssids if MAC_RE.match(b)]
    allowed_channels = [int(x) for x in st.get("allowed_channels", []) if str(x).isdigit()]
    allowed_securities = [str(x).upper() for x in st.get("allowed_securities", []) if isinstance(x, str)]
    allowed_bi_tu = [int(x) for x in st.get("allowed_beacon_intervals_tu", []) if str(x).isdigit()]

    rate_band = obj.get("beacon_rate_band", {}) if isinstance(obj.get("beacon_rate_band"), dict) else {}
    var_band  = obj.get("iat_variance_band", {}) if isinstance(obj.get("iat_variance_band"), dict) else {}
    rssi_band = (
    obj.get("rssi_legit_band_dbm") if isinstance(obj.get("rssi_legit_band_dbm"), dict) else
    obj.get("rssi_union_band_dbm") if isinstance(obj.get("rssi_union_band_dbm"), dict) else
    {}
)

    # normalize numeric fields
    def pick_band(b: Dict[str, Any], keys=("L", "U", "H")) -> Dict[str, float]:
        out = {}
        for k in keys:
            v = b.get(k)
            if v is not None:
                out[k] = float(v)
        return out

    return Baseline(
        ssid=ssid,
        allowed_bssids=sorted(set(allowed_bssids)),
        allowed_channels=sorted(set(allowed_channels)),
        allowed_securities=sorted(set(allowed_securities)),
        allowed_bi_tu=sorted(set(allowed_bi_tu)),
        rate_band=pick_band(rate_band, ("L", "U", "H")),
        var_band=pick_band(var_band, ("L", "U", "H")),
        rssi_band=pick_band(rssi_band, ("L", "U")),
    )


# ----------------------------
# graded deviation (0..1)
# ----------------------------
def graded_band_deviation(x: Optional[float], band: Dict[str, float], *, derive_H: bool = True) -> Tuple[float, Dict[str, Any]]:
    """
    band must have L and U. H optional.
    D = max(0, L-x, x-U)
    V = min(1, D/H)
    If H missing and derive_H, use H=(U-L)/2.
    """
    L = band.get("L", None)
    U = band.get("U", None)
    H = band.get("H", None)

    meta = {"x": x, "L": L, "U": U, "H": H, "D": None, "note": None}

    if x is None or L is None or U is None:
        meta["note"] = "missing_x_or_band"
        return 0.0, meta

    if H is None and derive_H:
        H = (U - L) / 2.0
        meta["H"] = H
        meta["note"] = "H_derived_from_LU"

    D = max(0.0, L - x, x - U)
    meta["D"] = D

    if H is None or H <= 0.0:
        # if no scale, make it binary
        return (0.0 if D == 0.0 else 1.0), {**meta, "note": meta["note"] or "H_missing_or_zero"}

    return clamp01(D / H), meta


# ----------------------------
# option 1: discover + measure
# ----------------------------
@dataclass
class Discovered:
    bssid: str
    channels: List[int]
    security: str
    first_seen: float
    last_seen: float

def discover_ssid_all_channels(iface: str, ssid: str, scan_time: float, dwell: float, settle: float) -> Dict[str, Discovered]:
    discovered: Dict[str, Discovered] = {}
    channels = list(range(1, 14))
    end = time.time() + scan_time

    def handle(pkt):
        if not pkt.haslayer(Dot11Beacon):
            return
        if ssid_of(pkt) != ssid:
            return
        d11 = pkt.getlayer(Dot11)
        bssid = norm_mac(getattr(d11, "addr3", "") or "")
        if not bssid:
            return
        ch = chan_of(pkt)
        sec = security_of(pkt)
        now = time.time()

        if bssid not in discovered:
            discovered[bssid] = Discovered(
                bssid=bssid,
                channels=([ch] if ch else []),
                security=sec,
                first_seen=now,
                last_seen=now,
            )
        else:
            d = discovered[bssid]
            d.last_seen = now
            d.security = sec or d.security
            if ch and ch not in d.channels:
                d.channels.append(ch)

    print(f"[+] Discovery: scanning channels 1–13 for SSID='{ssid}' ...")
    while time.time() < end:
        for ch in channels:
            if time.time() >= end:
                break
            set_channel(iface, ch, settle)
            sniff(iface=iface, timeout=dwell, store=False, prn=handle, monitor=True)
        print(f"[+] Discovery progress: found={len(discovered)}", end="\r", flush=True)
    print()

    for d in discovered.values():
        d.channels = sorted(set(d.channels))
    return discovered

def measure_on_channel(iface: str, ssid: str, ch: int, duration: float, settle: float) -> Dict[str, Dict[str, Any]]:
    set_channel(iface, ch, settle)

    beacon_count = defaultdict(int)
    rssi_samples: Dict[str, List[float]] = defaultdict(list)
    sec_seen: Dict[str, str] = {}
    bi_seen: Dict[str, int] = {}
    ch_seen: Dict[str, int] = {}

    last_t: Dict[str, float] = {}
    iats: Dict[str, List[float]] = defaultdict(list)

    t0 = time.time()

    def handle(pkt):
        if not pkt.haslayer(Dot11Beacon):
            return
        if ssid_of(pkt) != ssid:
            return
        d11 = pkt.getlayer(Dot11)
        bssid = norm_mac(getattr(d11, "addr3", "") or "")
        if not bssid:
            return

        now = time.time()
        beacon_count[bssid] += 1
        sec_seen[bssid] = security_of(pkt)

        bi = beacon_int_tu(pkt)
        if bi is not None:
            bi_seen[bssid] = bi

        c = chan_of(pkt)
        if c is not None:
            ch_seen[bssid] = c

        r = rssi_of(pkt)
        if r is not None:
            rssi_samples[bssid].append(float(r))

        if bssid in last_t:
            dt = now - last_t[bssid]
            if 0.0 < dt < 5.0:
                iats[bssid].append(dt)
        last_t[bssid] = now

    sniff(iface=iface, timeout=duration, store=False, prn=handle, monitor=True)
    elapsed = max(0.001, time.time() - t0)

    out: Dict[str, Dict[str, Any]] = {}
    for bssid, n in beacon_count.items():
        ia = iats.get(bssid, [])
        rv = rssi_samples.get(bssid, [])
        out[bssid] = {
            "ssid": ssid,
            "bssid": bssid,
            "channel": ch_seen.get(bssid, ch),
            "security": sec_seen.get(bssid, "UNKNOWN"),
            "beacon_interval_tu": bi_seen.get(bssid),

            "beacon_count": int(n),
            "beacon_rate_hz": float(n) / elapsed,
            "measured_elapsed_s": round(elapsed, 3),
            "measured_channel_locked": ch,

            "rssi_count": len(rv),
            "rssi_median": median(rv),
            "rssi_iqr": iqr(rv),

            "iat_count": len(ia),
            "iat_median_s": median(ia),
            "iat_iqr_s": iqr(ia),
            "iat_variance_s2": pvariance(ia),
        }
    return out


# ----------------------------
# scoring + friendly display
# ----------------------------
def compute_V_and_S(obs: Dict[str, Any], baseline: Baseline, W: Dict[str, float]) -> Dict[str, Any]:
    bssid = norm_mac(obs["bssid"])
    ch = obs.get("channel")
    sec = str(obs.get("security", "UNKNOWN")).upper()

    # static (0/1)
    Vbssid = 0.0 if bssid in baseline.allowed_bssids else 1.0
    Vchannel = 0.0 if (ch is not None and int(ch) in baseline.allowed_channels) else 1.0
    Vsecurity = 0.0 if sec in baseline.allowed_securities else 1.0

    # dynamic (0..1)
    Vrate, rate_meta = graded_band_deviation(safe_float(obs.get("beacon_rate_hz")), baseline.rate_band, derive_H=True)
    Vvar,  var_meta  = graded_band_deviation(safe_float(obs.get("iat_variance_s2")), baseline.var_band, derive_H=True)
    Vrssi, rssi_meta = graded_band_deviation(safe_float(obs.get("rssi_median")), baseline.rssi_band, derive_H=True)

    V = {
        "Vbssid": round(Vbssid, 4),
        "Vchannel": round(Vchannel, 4),
        "Vsecurity": round(Vsecurity, 4),
        "Vrate": round(Vrate, 4),
        "Vvar": round(Vvar, 4),
        "Vrssi": round(Vrssi, 4),
    }

    S = (
        W["wbssid"] * Vbssid +
        W["wch"] * Vchannel +
        W["wsec"] * Vsecurity +
        W["wrate"] * Vrate +
        W["wvar"] * Vvar +
        W["wrssi"] * Vrssi
    )

    flags = []
    if Vbssid: flags.append("BSSID_MISMATCH")
    if Vchannel: flags.append("CHANNEL_MISMATCH")
    if Vsecurity: flags.append("SECURITY_MISMATCH")
    if Vrate > 0: flags.append("BEACON_RATE_DEVIATES")
    if Vvar > 0: flags.append("BEACON_VARIANCE_DEVIATES")
    if Vrssi > 0: flags.append("RSSI_DEVIATES")

    return {
        "V": V,
        "S": round(S, 4),
        "flags": flags,
        "details": {
            "rate": rate_meta,
            "var": var_meta,
            "rssi": rssi_meta,
        }
    }

def fmt(x, nd=4):
    if x is None:
        return "-"
    try:
        return f"{float(x):.{nd}f}"
    except Exception:
        return str(x)

def print_friendly_summary(per_bssid: Dict[str, Dict[str, Any]], threshold: float):
    print("\n======================== RESULTS ========================")
    header = (
        "BSSID               CH  SEC   "
        "rate(Hz)   var(s^2)      rssi(dBm)   "
        "Vb  Vch Vse Vrt Vva Vrs   S     FLAG?"
    )
    print(header)
    print("-" * len(header))

    # Sort by score descending for readability
    items = sorted(per_bssid.items(), key=lambda kv: kv[1]["comparison"]["S"], reverse=True)

    for bssid, row in items:
        obs = row["observed"]
        cmp = row["comparison"]
        V = cmp["V"]
        S = cmp["S"]
        flag = "YES" if S >= threshold else "no"

        print(
            f"{bssid:<18} "
            f"{str(obs.get('channel', '-')):<3} "
            f"{str(obs.get('security', '-')):<5} "
            f"{fmt(obs.get('beacon_rate_hz'), 4):<9} "
            f"{fmt(obs.get('iat_variance_s2'), 6):<12} "
            f"{fmt(obs.get('rssi_median'), 1):<10} "
            f"{V['Vbssid']:<3} {V['Vchannel']:<3} {V['Vsecurity']:<3} {V['Vrate']:<3} {V['Vvar']:<3} {V['Vrssi']:<3} "
            f"{S:<5}  {flag}"
        )

    print("\nLegend:")
    print("  Vb=Vbssid, Vch=Vchannel, Vse=Vsecurity, Vrt=Vrate, Vva=Vvar, Vrs=Vrssi")
    print("  FLAG? is YES if S >= threshold\n")


# ----------------------------
# main
# ----------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", required=True)
    ap.add_argument("--ssid", required=True)
    ap.add_argument("--baseline", required=True, help="manual baseline JSON file")
    ap.add_argument("--scan_time", type=float, default=25.0)
    ap.add_argument("--scan_dwell", type=float, default=0.35)
    ap.add_argument("--measure_time", type=float, default=20.0)
    ap.add_argument("--settle_s", type=float, default=0.10)

    # weights W
    ap.add_argument("--wbssid", type=float, default=2.0)
    ap.add_argument("--wch", type=float, default=1.0)
    ap.add_argument("--wsec", type=float, default=2.0)
    ap.add_argument("--wrate", type=float, default=1.0)
    ap.add_argument("--wvar", type=float, default=1.0)
    ap.add_argument("--wrssi", type=float, default=0.5)

    ap.add_argument("--threshold", type=float, default=1.0)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    baseline = parse_baseline(load_json(args.baseline))

    if baseline.ssid and baseline.ssid != args.ssid:
        print(f"[!] Warning: baseline ssid='{baseline.ssid}' but you asked for ssid='{args.ssid}'")

    W = {"wbssid": args.wbssid, "wch": args.wch, "wsec": args.wsec, "wrate": args.wrate, "wvar": args.wvar, "wrssi": args.wrssi}

    # 1) discover
    disc = discover_ssid_all_channels(args.iface, args.ssid, args.scan_time, args.scan_dwell, args.settle_s)

    print(f"[+] Discovery complete: found {len(disc)} BSSID(s).")
    for b, d in sorted(disc.items()):
        print(f"    - {b}  ch={d.channels if d.channels else 'unknown'}  sec={d.security}")

    # measure channels observed (fallback 1–13 if channel unknown)
    measure_channels = sorted({c for d in disc.values() for c in d.channels} or set(range(1, 14)))
    print(f"[+] Measuring channels: {measure_channels}")

    # 2) measure: lock per channel, keep best sample per BSSID (highest beacon_count)
    best_obs: Dict[str, Dict[str, Any]] = {}
    obs_by_channel: Dict[int, Dict[str, Dict[str, Any]]] = {}

    for ch in measure_channels:
        print(f"[+] Measuring ch={ch} for {args.measure_time}s ...")
        obs = measure_on_channel(args.iface, args.ssid, ch, args.measure_time, args.settle_s)
        obs_by_channel[ch] = obs
        for bssid, rec in obs.items():
            prev = best_obs.get(bssid)
            if prev is None or rec.get("beacon_count", 0) > prev.get("beacon_count", 0):
                best_obs[bssid] = rec

    # 3) score per BSSID
    per_bssid: Dict[str, Dict[str, Any]] = {}
    suspicious = []

    for bssid, obs in sorted(best_obs.items()):
        comp = compute_V_and_S(obs, baseline, W)
        per_bssid[bssid] = {"observed": obs, "comparison": comp}
        if comp["S"] >= args.threshold:
            suspicious.append(bssid)

    # friendly table
    print_friendly_summary(per_bssid, args.threshold)

    # write JSON
    out = {
        "ssid": args.ssid,
        "iface": args.iface,
        "weights": W,
        "threshold": args.threshold,
        "baseline_used": asdict(baseline),
        "discovery": {b: asdict(d) for b, d in disc.items()},
        "measurement_channels": measure_channels,
        "observations_best": best_obs,
        "observations_by_channel": obs_by_channel,
        "results_by_bssid": per_bssid,
        "suspicious_bssids": suspicious
    }

    with open(args.out, "w") as f:
        json.dump(out, f, indent=2)

    print(f"[+] Saved: {args.out}")
    if suspicious:
        print(f"[!] Suspicious (S >= {args.threshold}): {', '.join(suspicious)}")

if __name__ == "__main__":
    main()
