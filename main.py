#!/usr/bin/env python3
"""特来电「打卡领好礼」每日自动签到.

协议参考并移植自 ZenmoFeiShi/Qx 的 teld.js (2026-12-24):
https://github.com/ZenmoFeiShi/Qx/blob/main/teld.js

仅使用 GitHub Secrets 传入登录态，不落盘、不回显任何 token。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import sys
import time
from datetime import datetime
from urllib.parse import quote, urlencode
from zoneinfo import ZoneInfo

import requests
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad

TELD_API = "https://sgi.teld.cc/api/invoke"
TELD_REFRESH_APIS = [TELD_API, "https://sgi.teld.cn/api/invoke"]
TELD_ORIGIN = "https://c2.teld.cc"
TELD_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 "
    "MicroMessenger/8.0.81(0x1800512c) NetType/WIFI Language/zh_CN "
    "miniProgram/wx8d32c1a71ecd965d"
)
TELD_SALT = "rWoT8TDpIhHTqNG8mPtM1CDU7FCdqg3puZhVbo51JBg"
TELD_AES_KEY = "7fb498553e3c462988c3b9573692bd5f"
TELD_AES_IV = "98d71fe589499967"
TELD_RSA_N_HEX = (
    "C2D84A72668932EBE5CC2BADB5DE288E59AD587775C1E45F33F6CC9DAB376C793A"
    "FF12050C0648D5C3016F685B9F4FA2460A59B6B07793808B4E68A883CA2830FD78"
    "95C66F68F64A829DB99DEDE978EC2E04711184A872C1F43956B1B72CFA803C1D67"
    "7BAE386209368B3F3ED7A8CB06BEC64B0D0369EE62A49E6B417FC55959"
)
TELD_RSA_E = 65537
TELD_RSA_KEY = RSA.construct((int(TELD_RSA_N_HEX, 16), TELD_RSA_E))

HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Content-Type": "application/x-www-form-urlencoded",
    "Origin": TELD_ORIGIN,
    "Referer": TELD_ORIGIN + "/",
    "User-Agent": TELD_UA,
}

AUTH_ERROR_RE = re.compile(
    r"BIZ-User-0043|TTP-SG-2003|token|登录|登陆|过期|失效|未授权|unauth", re.I
)
ALREADY_SIGNED_RE = re.compile(r"已签到|已打卡|已完成")


# 公开仓库日志脱敏规则：任何输出都不得包含凭证、令牌、手机号或客户端 IP
SENSITIVE_PATTERNS = [
    (re.compile(
        r"(?i)\b(telda|teldb|teldz|X-Token|Cookie|Authorization|Bearer|refreshToken|SERVERCHAN_KEY|BARK_URL)"
        r"\s*[=:]\s*[^\s;&\"']+"),
     r"\1=***"),
    (re.compile(r"\b(?:[ABW]\d{2})?[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"), "***"),
    (re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "1xx****xxxx"),
    (re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)"), "***.***.***.***"),
    (re.compile(r"\b[A-Fa-f0-9]{32,}\b"), "***"),
]


def sanitize(text: str) -> str:
    """抹除日志/摘要/通知中可能出现的凭证与个人信息。"""
    out = str(text)
    for pattern, repl in SENSITIVE_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def log(msg: str) -> None:
    print(f"[特来电] {sanitize(msg)}", flush=True)


def summary(title: str, body: str = "") -> None:
    """写入 GitHub Step Summary（本地运行时仅打印），内容强制脱敏。"""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    text = f"## {sanitize(title)}\n\n{sanitize(body)}\n" if body else f"## {sanitize(title)}\n"
    if path:
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(text)
        except OSError as exc:
            log(f"Step Summary 写入失败: {exc}")
    print(text.strip(), flush=True)


def notify(title: str, content: str) -> None:
    """可选通知：Server酱 SendKey / Bark，未配置则跳过；失败不影响签到主流程。

    - 仅「签到成功」与「签到失败」推送；「今日已签到，跳过」等不重复推送。
    - 修正渠道：改 SERVERCHAN_KEY / BARK_URL；取消通知：删除对应 Secret。
    """
    title, content = sanitize(title), sanitize(content)
    channels: list[tuple[str, str, bytes | None, dict[str, str]]] = []
    serverchan = os.environ.get("SERVERCHAN_KEY", "").strip()
    if serverchan:
        body = urlencode({"title": title, "desp": content}).encode("utf-8")
        channels.append((
            "Server酱",
            f"https://sctapi.ftqq.com/{serverchan}.send",
            body,
            {"Content-Type": "application/x-www-form-urlencoded"},
        ))
    bark = os.environ.get("BARK_URL", "").strip().rstrip("/")
    if bark:
        url = f"{bark}/{quote(title, safe='')}/{quote(content, safe='')}"
        channels.append(("Bark", url, None, {}))
    for name, url, body, headers in channels:
        try:
            requests.post(url, data=body, headers=headers, timeout=10)
        except Exception as exc:  # noqa: BLE001 - 通知失败不阻断签到
            # 只打异常类型，避免 requests 把含 SendKey 的 URL 带进错误文本
            log(f"{name} 通知发送失败（不影响签到）：{type(exc).__name__}")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def b64url_decode(text: str) -> bytes:
    s = text.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def jwt_payload(token: str) -> dict:
    try:
        return json.loads(b64url_decode(token.split(".")[1]))
    except (IndexError, ValueError, KeyError, TypeError):
        return {}


def jwt_exp(token: str) -> int:
    try:
        return int(jwt_payload(token).get("exp") or 0)
    except (ValueError, TypeError):
        return 0


def aes_encrypt_b64(text: str, key: str, iv: str) -> str:
    cipher = AES.new(key.encode("utf-8"), AES.MODE_CBC, iv.encode("utf-8"))
    return base64.b64encode(cipher.encrypt(pad(text.encode("utf-8"), 16))).decode("ascii")


def aes_decrypt_b64(b64: str, key: str, iv: str) -> str:
    raw = base64.b64decode(b64)
    cipher = AES.new(key.encode("utf-8"), AES.MODE_CBC, iv.encode("utf-8"))
    return unpad(cipher.decrypt(raw), 16).decode("utf-8")


def rsa_encrypt_hex(text: str) -> str:
    """RSA PKCS#1 v1.5 加密，返回 256 位小写十六进制串."""
    cipher = PKCS1_v1_5.new(TELD_RSA_KEY)
    return cipher.encrypt(text.encode("utf-8")).hex()


def js_stringify(obj: dict) -> str:
    """等价于 JS JSON.stringify（紧凑分隔符、保留 UTF-8 字符）."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def js_encode(text: str) -> str:
    """等价于 JS encodeURIComponent."""
    return quote(text, safe="!'()*-._~")


def parse_cookie(raw: str) -> dict[str, str]:
    """支持 `;` 分隔的 Cookie，也支持 `&` 分隔的表单 body（自动提取 X-Token 等）."""
    result: dict[str, str] = {}
    parts = raw.split(";") if ";" in raw else raw.split("&")
    for pair in parts:
        pair = pair.strip()
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        k, v = k.strip(), v.strip()
        if k == "X-Token" and "telda" not in result:
            result["telda"] = v
        elif k == "ASDI" and "teldz" not in result:
            result["teldz"] = v
        elif k == "ACOI" and "ta_cityCode" not in result:
            result["ta_cityCode"] = v
        else:
            result[k] = v
    return result


def is_app_capture(raw: str, cookie: dict[str, str]) -> bool:
    """识别 iOS/Android App 抓包（B01 令牌前缀 / ATS+AVER / ARS=APP）. """
    token = cookie.get("telda") or ""
    return (
        token.startswith("B01")
        or "ATS=" in raw
        or "AVER=" in raw
        or "ARS=APP" in raw
        or cookie.get("ARS", "").upper() == "APP"
    )


class TeldClient:
    def __init__(self, telda: str, teldb: str, teldz: str = "", city_code: str = ""):
        self.telda = telda
        self.teldb = teldb
        self.teldz = teldz
        self.city_code = city_code
        self.auth_retried = False

    @property
    def client_id(self) -> str:
        for token in (self.telda, self.teldb):
            cid = jwt_payload(token).get("client_id")
            if cid:
                return str(cid)
        raise RuntimeError("登录凭证格式异常：缺少 client_id，请重新抓取 Cookie")

    @staticmethod
    def _is_auth_error(payload: dict) -> bool:
        text = " ".join(
            str(payload.get(k) or "") for k in ("errcode", "errmsg", "ErrorInfo")
        )
        return bool(AUTH_ERROR_RE.search(text))

    def call(self, sid: str, fields: list[tuple[str, str]], rpc: str,
             base: str | None = None) -> dict:
        base = base or TELD_API
        wts = str(int(time.time()))
        wver = rsa_encrypt_hex(wts)
        token = self.telda
        cid = self.client_id
        sign = "_".join(
            [sha256_hex(token), sha256_hex(cid), sha256_hex(wver), sha256_hex(wts), "2"]
        )
        req_id = f"{cid}_{int(time.time() * 1000)}_WRF"
        all_fields = [(k, str(v)) for k, v in fields] + [
            ("X-Token", token),
            ("WTS", wts),
            ("WVER", wver),
            ("WSDI", self.teldz),
            ("WRS", "WEB"),
            ("WCOI", ""),
            ("WCOL", ""),
            ("Sign", sign),
            ("Teld-RequestID", req_id),
            ("Teld-RpcID", "0." + rpc),
        ]
        obj = dict(all_fields)
        sig = sha256_hex(token + TELD_SALT + "SID=" + sid + js_stringify(obj))
        body = "&".join(f"{js_encode(k)}={js_encode(v)}" for k, v in all_fields)
        body += "&t=" + js_encode(sig)
        url = f"{base}?SID={js_encode(sid)}"

        last_err = None
        for attempt in range(2):
            try:
                resp = requests.post(url, data=body, headers=HEADERS, timeout=20)
                if not (200 <= resp.status_code < 300):
                    raise RuntimeError(f"HTTP {resp.status_code}")
                try:
                    return resp.json()
                except ValueError as exc:
                    raise RuntimeError("返回内容无法解析") from exc
            except Exception as exc:  # noqa: BLE001 - 网络重试
                last_err = exc
                if attempt == 0:
                    time.sleep(1.2)
        raise RuntimeError(str(last_err))

    def refresh(self) -> None:
        if not self.teldb:
            raise RuntimeError("缺少刷新凭证(teldb)，请重新抓取 Cookie")
        # 预先检查 client_id，避免无意义请求
        _ = self.client_id
        uts = str(int(time.time()))
        uver = aes_encrypt_b64(uts, TELD_AES_KEY, TELD_AES_IV)[:16]
        param = js_stringify({
            "DeviceType": "WEB",
            "ReqSource": 100,
            "RefreshToken": ".".join(reversed(self.teldb.split("."))),
            "ClientIP": self.teldz,
        })
        data = aes_encrypt_b64(param, uts + "000000", uver)
        rand = "".join(str(random.randint(0, 9)) for _ in range(10))
        rt = js_stringify({
            "Data": data,
            "UTS": uts,
            "UVER": uver,
            "UUID": str(int(time.time() * 1000)) + rand,
        })

        json_resp = None
        last_msg = ""
        for base in TELD_REFRESH_APIS:
            try:
                json_resp = self.call(
                    "UserAPI-WEBUI-SRefreshToken",
                    [("refreshToken", rt)],
                    "2",
                    base=base,
                )
            except Exception as exc:  # noqa: BLE001
                last_msg = str(exc)
                continue
            if str(json_resp.get("state")) == "1" and json_resp.get("data"):
                break
            last_msg = str(
                json_resp.get("errmsg")
                or json_resp.get("errcode")
                or json_resp.get("ErrorInfo")
                or last_msg
            )
            if str(json_resp.get("state")) == "1":
                break

        if not json_resp or str(json_resp.get("state")) != "1" or not json_resp.get("data"):
            raise RuntimeError(last_msg or "凭证刷新失败")

        outer = json.loads(
            aes_decrypt_b64(str(json_resp["data"]), TELD_AES_KEY, TELD_AES_IV)
        )
        real = json.loads(
            aes_decrypt_b64(
                str(outer["Data"]), str(outer["UTS"]) + "000000", str(outer["UVER"])
            )
        )
        if not real.get("AccessToken"):
            raise RuntimeError("刷新结果缺少访问令牌")
        self.telda = str(real["AccessToken"])
        if real.get("RefreshToken"):
            self.teldb = str(real["RefreshToken"])
        exp = jwt_exp(self.telda)
        if exp:
            expire_at = datetime.fromtimestamp(exp, ZoneInfo("Asia/Shanghai"))
            log("访问令牌已刷新，有效期至 " + expire_at.strftime("%Y-%m-%d %H:%M:%S UTC+8"))
        else:
            log("访问令牌已刷新")

    def ensure_token(self, force: bool = False) -> None:
        exp = jwt_exp(self.telda)
        if force or not exp or exp * 1000 < time.time() * 1000 + 60000:
            log("令牌失效或即将过期，尝试刷新" if force else "令牌将过期，自动刷新")
            self.refresh()

    def pro(self, sid: str, params: dict | None = None) -> dict:
        result = self.call(sid, [("request", js_stringify(params or {}))], "1")
        if str(result.get("state")) != "1" and self._is_auth_error(result) and not self.auth_retried:
            self.auth_retried = True
            self.ensure_token(force=True)
            result = self.call(sid, [("request", js_stringify(params or {}))], "1")
        return result


def reward_name(info: dict) -> str:
    r = info.get("RewardInfo") or {}
    if isinstance(r, dict):
        for key in ("RewardName", "RewardDesc", "RewardRemark", "RewardStandard"):
            if r.get(key):
                return str(r[key]).strip()
    return ""


def activity_name(act: dict) -> str:
    return str(act.get("RewardName") or act.get("ActivityName") or "").strip()


def progress_text(info: dict) -> str:
    days = int(info.get("ContinuousDays") or 0)
    target = int(info.get("TargetDays") or 0)
    return f"连续签到 {days} 天" + (f" / 目标 {target} 天" if target else "")


def main() -> int:
    raw_cookie = os.environ.get("TELD_COOKIE", "").strip()
    if not raw_cookie:
        summary("未配置登录凭证", "请在仓库 Settings → Secrets → Actions 添加 `TELD_COOKIE`，然后手动触发一次工作流。")
        log("未配置 TELD_COOKIE，跳过执行")
        return 0

    cookie = parse_cookie(raw_cookie)
    if is_app_capture(raw_cookie, cookie):
        summary(
            "检测到 App 抓包，需改用小程序 Cookie",
            "iOS/Android App 的 `B01` 令牌与 `ATS/AVER`（DES 加密、10 秒有效）无法用于每日定时任务，"
            "且抓包中不含可续期的 `teldb`。\n\n"
            "请抓微信「特来电」小程序的登录态：打开小程序 →「我的 → 签到/打卡领好礼」，"
            "捕获 `sgi.teld.cn/api/invoke`（或 `sgi.teld.cc/api/invoke`）请求头 Cookie，"
            "取其中 `telda`、`teldb`、`teldz`、`ta_cityCode` 写入 `TELD_COOKIE`。",
        )
        log("检测到 App 抓包，需改用小程序 Cookie")
        return 0

    telda, teldb = cookie.get("telda", ""), cookie.get("teldb", "")
    if not telda or not teldb:
        summary("登录凭证不完整", "Cookie 中缺少 `telda` 或 `teldb`，请重新抓取特来电小程序签到页的完整 Cookie。")
        log("Cookie 缺少 telda/teldb，跳过执行")
        return 0

    city_code = os.environ.get("TELD_CITY_CODE", "").strip() or cookie.get("ta_cityCode", "")
    client = TeldClient(
        telda=telda,
        teldb=teldb,
        teldz=cookie.get("teldz", ""),
        city_code=city_code,
    )

    try:
        client.ensure_token()
        now = datetime.now(ZoneInfo("Asia/Shanghai"))
        ym = now.year * 100 + now.month
        today = now.strftime("%Y-%m-%d")

        status = client.pro("ProSrv-GetCheckInStatus", {"YearMonth": ym})
        no_challenge = (
            str(status.get("state")) != "1" and str(status.get("errcode")) == "12904"
        )
        if str(status.get("state")) != "1" and not no_challenge:
            raise RuntimeError(
                str(status.get("errmsg") or status.get("errcode") or status.get("ErrorInfo") or "签到状态查询失败")
            )
        info = status.get("data") or {}

        if no_challenge or not info.get("ChallengeID"):
            options = ""
            if client.city_code:
                acts = client.pro("ProSrv-GetCheckInActivityList", {"CityCode": client.city_code})
                if str(acts.get("state")) == "1" and isinstance(acts.get("data"), list):
                    options = "\n".join(
                        f"- {activity_name(a) or '活动'}"
                        + (f"（{a.get('TargetDays')} 天）" if a.get("TargetDays") else "")
                        for a in acts["data"][:6] if a and a.get("ActivityId")
                    )
            msg = (
                "当前没有进行中的打卡挑战。请先在特来电小程序「我的 → 签到（打卡领好礼）」"
                "选择一个奖品并开始打卡，之后本任务每天自动签到该奖品。"
            )
            summary("请先在小程序选择打卡奖品", msg + ("\n\n可选奖品：\n" + options if options else ""))
            log("没有进行中的打卡挑战，等待用户在小程序选择奖品")
            return 0

        name = reward_name(info) or str(info.get("ActivityName") or "")
        calendar = info.get("CheckInCalendar") or []
        today_rec = next(
            (item for item in calendar if str(item.get("Date") or "")[:10] == today), None
        )
        signed = bool(today_rec.get("IsSuccess")) if today_rec else info.get("CompleteDailyTask") == 2
        if signed:
            msg = progress_text(info) + (f"\n奖品：{name}" if name else "")
            summary("今日已签到，跳过", msg)
            log("今日已签到，" + progress_text(info))
            return 0

        result = client.pro("ProSrv-CompleteCheckInTask", {})
        if str(result.get("state")) != "1":
            errmsg = str(result.get("errmsg") or "")
            if ALREADY_SIGNED_RE.search(errmsg):
                summary("今日已签到，跳过", errmsg)
                log("今日已签到：" + errmsg)
                return 0
            raise RuntimeError(str(result.get("errmsg") or result.get("errcode") or "签到失败"))

        data = result.get("data") or {}
        if not data.get("IsCheckInSuccess"):
            raise RuntimeError("签到未成功")
        progress = f"连续签到 {data.get('ContinuousDays', 0)} 天 · 累计 {data.get('TotalDays', 0)} 天"
        reward = reward_name(data) or name
        summary("签到成功", progress + (f"\n奖品：{reward}" if reward else ""))
        log("签到成功，" + progress + (f"，奖品：{reward}" if reward else ""))
        # 仅真正签到成功时推送，避免「今日已签到，跳过」重复打扰
        notify(
            "特来电签到成功",
            progress
            + (f"\n奖品：{reward}" if reward else "")
            + f"\n{now.strftime('%Y-%m-%d %H:%M:%S UTC+8')}",
        )
        return 0

    except Exception as exc:  # noqa: BLE001 - 顶层兜底并输出摘要
        msg = sanitize(str(exc))[:200]
        log("任务失败：" + msg)
        if AUTH_ERROR_RE.search(msg) or "刷新凭证" in msg or "client_id" in msg:
            hint = "请重新抓取特来电小程序签到页的 Cookie，并更新 `TELD_COOKIE` Secret。"
            summary("登录态已失效", hint + "\n\n" + msg)
            notify("特来电登录态已失效", hint + "\n" + msg)
        else:
            summary("签到失败", msg)
            notify("特来电签到失败", msg[:300])
        return 1


if __name__ == "__main__":
    sys.exit(main())
