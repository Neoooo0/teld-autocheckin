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
        return self.pro_raw(sid, [("request", js_stringify(params or {}))])

    def pro_raw(self, sid: str, fields: list[tuple[str, str]]) -> dict:
        result = self.call(sid, fields, "1")
        if str(result.get("state")) != "1" and self._is_auth_error(result) and not self.auth_retried:
            self.auth_retried = True
            self.ensure_token(force=True)
            result = self.call(sid, fields, "1")
        return result


def task_is_done(t: dict) -> bool:
    if not t:
        return False
    if t.get("IsCompleted") in (True, 1, "1"):
        return True
    target = int(t.get("TaskTarget") or 0)
    done = int(t.get("TaskComplete") or 0)
    return target > 0 and done >= target


def task_label(t: dict) -> str:
    name = str((t or {}).get("TaskName") or "任务")
    target = int((t or {}).get("TaskTarget") or 0)
    done = int((t or {}).get("TaskComplete") or 0)
    if task_is_done(t):
        return name + "(已完成)"
    return name + (f"({done}/{target})" if target > 1 else "")


def task_kind(t: dict) -> str:
    kind = int((t or {}).get("TaskType") or 0)
    if kind == 6:
        return "video"
    if kind == 5:
        return "comment"
    if kind in (1, 2, 8):
        return "invite"
    return "manual"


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
    surplus_raw = info.get("SurplusDays")
    surplus = int(surplus_raw) if surplus_raw is not None else max(target - days, 0)
    text = f"连续签到 {days} 天"
    if target > 0:
        text += f" / 目标 {target} 天 · 还差 {max(surplus, 0)} 天"
        if info.get("TotalDays") is not None:
            text += f"（累计 {int(info['TotalDays'])} 天）"
    return text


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
        stamp = now.strftime("%Y-%m-%d %H:%M:%S UTC+8")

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
        made_dates: list[str] = []
        run_note = ""
        left_miss_days = 0

        def refresh_status() -> None:
            nonlocal info
            s = client.pro("ProSrv-GetCheckInStatus", {"YearMonth": now.year * 100 + now.month})
            if str(s.get("state")) == "1" and s.get("data"):
                info = s["data"]

        def refresh_tasks(fallback: list[dict]) -> list[dict]:
            t = client.pro("ProSrv-GetCheckInTask", {"MakeUpDate": ""})
            if str(t.get("state")) == "1" and isinstance((t.get("data") or {}).get("DailyTasks"), list):
                return t["data"]["DailyTasks"]
            return fallback

        def today_signed() -> bool:
            calendar = info.get("CheckInCalendar") or []
            rec = next((x for x in calendar if str(x.get("Date") or "")[:10] == today), None)
            return int(info.get("CompleteDailyTask") or 0) == 2 or bool(rec and rec.get("IsSuccess"))

        def progress_line() -> str:
            return progress_text(info)

        def makeup_suffix(extra_note: str) -> str:
            s = ""
            if made_dates:
                s += f"\n补卡记录：已用免费补签卡补 {('、'.join(made_dates))}（剩免费补签 {int(info.get('FreeMakeUpCount') or 0)} 张）"
            if left_miss_days > 0:
                s += f"\n仍有 {left_miss_days} 天漏签未补（免费补签卡不足）"
            if extra_note:
                s += "\n" + extra_note
            return s

        def announce_success(title: str, body: str) -> None:
            summary(title, body)
            log(title + "，" + progress_line())
            notify("特来电" + title, body + f"\n{stamp}")

        def complete_direct() -> bool:
            """直接调用签到接口；成功返回 True，已签到返回 True，其它失败返回 False。"""
            result = client.pro("ProSrv-CompleteCheckInTask", {})
            if str(result.get("state")) != "1":
                errmsg = str(result.get("errmsg") or "")
                if ALREADY_SIGNED_RE.search(errmsg):
                    refresh_status()
                    announce_success("今日已签到，跳过", errmsg + makeup_suffix(""))
                    return True
                return False
            data = result.get("data") or {}
            if not data.get("IsCheckInSuccess"):
                raise RuntimeError("签到未成功")
            refresh_status()
            progress = f"连续签到 {data.get('ContinuousDays', 0)} 天 · 累计 {data.get('TotalDays', 0)} 天"
            reward = reward_name(data) or name
            announce_success("签到成功", progress + (f"\n奖品：{reward}" if reward else "") + makeup_suffix(""))
            return True

        # 1) 漏签优先用免费补签卡补回
        for _ in range(5):
            mk = client.pro("ProSrv-GetCheckInMakeUpData", {"ChallengeID": info.get("ChallengeID", "")})
            md = mk.get("data") or {}
            miss_list = md.get("MissDaysList") or []
            left_miss_days = int(md.get("TotalMissDays") if md.get("TotalMissDays") is not None else len(miss_list)) or 0
            if not miss_list or left_miss_days <= 0:
                left_miss_days = 0
                break
            if int(info.get("FreeMakeUpCount") or 0) <= 0:
                break
            mr = client.pro("ProSrv-MakeUpCheckIn", {"MakeUpType": 1})
            if str(mr.get("state")) == "1" and ((mr.get("data") or {}).get("IsMakeUpSuccess")):
                dstr = str((mr.get("data") or {}).get("MakeUpDate") or miss_list[0] or "")[:10][5:]
                made_dates.append(dstr or "漏签日")
                log("免费补签卡补卡成功：" + dstr)
                refresh_status()
                time.sleep(0.6)
            else:
                log("免费补签未完成：" + str(mr.get("errmsg") or mr.get("errcode") or "未知原因"))
                break
        if made_dates:
            mk_after = client.pro("ProSrv-GetCheckInMakeUpData", {"ChallengeID": info.get("ChallengeID", "")})
            ma = mk_after.get("data") or {}
            left_miss_days = int(ma.get("TotalMissDays") if ma.get("TotalMissDays") is not None else len(ma.get("MissDaysList") or [])) or 0
        refresh_status()

        # 2) 补卡后今日已签到则跳过
        if today_signed():
            msg = progress_line() + (f"\n奖品：{name}" if name else "") + makeup_suffix("")
            summary("今日已签到，跳过", msg)
            log("今日已签到，" + progress_line() + (f"，已补 {('、'.join(made_dates))}" if made_dates else ""))
            return 0

        # 3) 读取每日任务
        tk_res = client.pro("ProSrv-GetCheckInTask", {"MakeUpDate": ""})
        daily = (tk_res.get("data") or {}).get("DailyTasks") or []
        if str(tk_res.get("state")) != "1" or not daily:
            if not complete_direct():
                raise RuntimeError("签到失败")
            return 0

        # 4) 视频广告任务（TaskType=6）：模拟观看并上报
        for _ in range(4):
            pending_video = [t for t in daily if task_kind(t) == "video" and not task_is_done(t)]
            if not pending_video:
                break
            log("开始处理视频广告任务")
            cache = client.pro("ProSrv-SetCheckInTaskTypeCache", {
                "ChallengeID": info.get("ChallengeID", ""), "TaskType": 6, "CheckInType": 4,
            })
            if str(cache.get("state")) != "1":
                run_note = "视频任务缓存失败：" + str(cache.get("errmsg") or "")
                log(run_note)
                break
            time.sleep(15)
            up = client.pro("ProSrv-CheckInTaskUpForApp", {"ChallengeID": info.get("ChallengeID", ""), "TaskType": 6})
            up_msg = str(up.get("errmsg") or "")
            if str(up.get("state")) != "1" and re.search(r"稍后|频繁|时长|时间|过快", up_msg):
                time.sleep(15)
                up = client.pro("ProSrv-CheckInTaskUpForApp", {"ChallengeID": info.get("ChallengeID", ""), "TaskType": 6})
                up_msg = str(up.get("errmsg") or "")
            log(f"视频任务上报结果：state={up.get('state')}" + (f"，{up_msg}" if up_msg else ""))
            daily = refresh_tasks(daily)
            refresh_status()
            if today_signed():
                break
            if str(up.get("state")) != "1":
                run_note = "视频任务上报未通过：" + (up_msg or "请稍后查看")
                break
            time.sleep(1)

        # 5) 电站评论任务（TaskType=5）
        daily = refresh_tasks(daily)
        refresh_status()
        comment_task = next((t for t in daily if task_kind(t) == "comment" and not task_is_done(t)), None)
        if comment_task and not today_signed():
            need = min(max(int(comment_task.get("TaskTarget") or 1) - int(comment_task.get("TaskComplete") or 0), 1), 5)
            cc = client.pro("ProSrv-SetCheckInTaskTypeCache", {
                "ChallengeID": info.get("ChallengeID", ""), "TaskType": 5, "CheckInType": 4,
            })
            if str(cc.get("state")) != "1":
                log("评论任务缓存返回：" + str(cc.get("errmsg") or cc.get("state")))
            tag_ids: list[str] = []
            try:
                tg = client.pro_raw("SMSSG-GetImpressionTagOptions", [("AppId", "")])
                groups = tg.get("data") if isinstance(tg.get("data"), list) else []
                g5 = next((g for g in groups if str(g.get("Score")) == "5"), None)
                tag_ids = [x["TagId"] for x in (g5.get("Tags") or [])[:2] if x.get("TagId")] if g5 else []
            except Exception as exc:  # noqa: BLE001
                log("拉取评论标签异常：" + type(exc).__name__)
            if not tag_ids:
                tag_ids = ["a8e00001-0000-4000-8000-000000000001"]
            ord_filter = js_stringify({
                "isAgentList": "0", "orderNotContainIds": [], "chargeStartTime": "", "chargeEndTime": "",
                "orderStartTime": "", "orderCount": 20, "orderTab": "00", "orderType": "00",
            })
            ord_res = client.pro_raw("OCRSG-GetOrderListForApp", [("filter", ord_filter)])
            charges = ((ord_res.get("data") or {}).get("charges") or [])
            now_ms = time.time() * 1000
            candidates = []
            for o in charges:
                if not o or str(o.get("orderStateCode")) != "04" or o.get("commented"):
                    continue
                if int(o.get("orderType") or 0) == 8 or str(o.get("agentCharge") or "") == "1" or o.get("refundOrder"):
                    continue
                if not o.get("stationID") or not o.get("orderID"):
                    continue
                try:
                    ts = datetime.strptime(str(o.get("chargeDate") or ""), "%Y-%m-%d %H:%M:%S").replace(tzinfo=ZoneInfo("Asia/Shanghai")).timestamp() * 1000
                except ValueError:
                    continue
                if 0 <= now_ms - ts <= 604800000:
                    candidates.append(o)
            log(f"评论任务：候选订单 {len(candidates)} 个，需评论 {need} 条")
            texts = [
                "充电很顺利，设备状态好，体验不错",
                "充电速度快，场地好找，整体很满意",
                "桩很好使，即插即充很顺畅，推荐",
                "充电体验不错，现场环境整洁方便",
                "充电稳定顺利，操作简单，好评",
            ]
            cmt_done = 0
            last_cmt_err = ""
            for i, o in enumerate(candidates[:8]):
                if cmt_done >= need:
                    break
                ic = client.pro_raw("SMS-IsCommented", [("orderId", str(o["orderID"]))])
                if str(ic.get("state")) == "1" and ic.get("data") in (True, "true", 1):
                    continue
                sr = client.pro("SMSSG-AddStationImpression", {
                    "Score": "5", "Content": texts[(cmt_done + i) % len(texts)],
                    "StaID": str(o["stationID"]), "imgbase": [], "Tags": tag_ids,
                    "OrderId": o["orderID"],
                })
                if str(sr.get("state")) == "1" and ((sr.get("data") or {}).get("Id")):
                    cmt_done += 1
                    log(f"电站评论发表成功（{cmt_done}/{need}）")
                    time.sleep(2)
                else:
                    last_cmt_err = str(sr.get("errmsg") or (sr.get("data") or {}).get("Msg") or sr.get("errcode") or "提交失败")
                    log("电站评论提交未通过：" + last_cmt_err)
                    time.sleep(1)
            time.sleep(1.5)
            refresh_status()
            daily = refresh_tasks(daily)
            cmt_still = [t for t in daily if task_kind(t) == "comment" and not task_is_done(t)]
            if cmt_done == 0:
                run_note = (run_note + "；" if run_note else "") + (
                    "评论提交未成功：" + (last_cmt_err or "接口未返回成功") if candidates
                    else "当前没有 7 天内可评价的已完成充电订单，无法自动评论"
                )
            elif cmt_still:
                run_note = (run_note + "；" if run_note else "") + f"已发表 {cmt_done} 条评论，但评论任务进度暂未更新"
            else:
                log(f"评论任务已完成（发表 {cmt_done} 条）")

        # 6) 复查今日是否已自动签成
        refresh_status()
        if today_signed():
            announce_success("签到成功", progress_line() + (f"\n奖品：{name}" if name else "") + makeup_suffix(""))
            return 0

        pending = [t for t in daily if not task_is_done(t)]
        if not pending:
            if not complete_direct():
                summary("任务完成待确认打卡", progress_line() + (f"\n奖品：{name}" if name else "") + "\n任务已上报完成，请在小程序查看今日打卡状态" + makeup_suffix(""))
                notify("特来电任务完成待确认打卡", progress_line() + "\n任务已上报完成，请在小程序查看今日打卡状态")
            return 0

        manual_list = [t for t in pending if task_kind(t) == "manual"]
        invite_list = [t for t in pending if task_kind(t) == "invite"]
        video_left = [t for t in pending if task_kind(t) == "video"]
        comment_left = [t for t in pending if task_kind(t) == "comment"]

        if manual_list or video_left or comment_left:
            parts = [task_label(t) for t in manual_list + video_left + comment_left]
            parts += [task_label(t) for t in invite_list]
            body = (
                progress_line() + (f"\n奖品：{name}" if name else "") +
                "\n需手动完成：" + "；".join(parts) +
                (f"\n原因：{run_note}" if run_note else "") +
                "\n请在小程序手动处理（完成后自动打卡），避免漏签耗补卡" +
                makeup_suffix("")
            )
            log("今日打卡含脚本做不了的任务：" + "、".join(parts))
            summary("今日打卡需你手动处理", body)
            notify("特来电今日打卡需手动处理", body + f"\n{stamp}")
            return 0

        if invite_list:
            # 邀请任务：尝试免费补签卡补今日；当天无漏签日则留待次日自动补签
            mr_now = client.pro("ProSrv-MakeUpCheckIn", {"MakeUpType": 1})
            if str(mr_now.get("state")) == "1" and ((mr_now.get("data") or {}).get("IsMakeUpSuccess")):
                made_dates.append(str((mr_now.get("data") or {}).get("MakeUpDate") or today)[:10][5:])
                refresh_status()
                if today_signed():
                    announce_success("签到成功（免费补签抵扣）", progress_line() + (f"\n奖品：{name}" if name else "") + makeup_suffix(""))
                    return 0
            refresh_status()
            free_left = int(info.get("FreeMakeUpCount") or 0)
            invite_names = "；".join(task_label(t) for t in invite_list)
            if free_left > 0:
                body = (
                    progress_line() + (f"\n奖品：{name}" if name else "") +
                    f"\n今日任务：{invite_names}" +
                    "\n当天未产生漏签日不能预补，已先跳过今日邀请打卡；明日自动用 1 张免费补签卡补上今天" +
                    f"\n当前剩余免费补签卡：{free_left} 张" +
                    "\n若不想耗卡：今日 24 点前让好友点开分享链接助力，助力成功即自动完成今日打卡" +
                    makeup_suffix("")
                )
                log(f"今日邀请任务跳过待明日免费补签，剩余免费补签卡 {free_left}")
                summary("邀请任务先跳过，明日自动补签", body)
                notify("特来电邀请任务先跳过，明日自动补签", body + f"\n{stamp}")
                return 0
            body = (
                progress_line() + (f"\n奖品：{name}" if name else "") +
                f"\n需手动完成：{invite_names}" +
                "\n免费补签卡已用完（剩 0 张），脚本无法替你处理" +
                "\n请今日内让好友点开分享链接助力（助力成功自动打卡），否则明天会漏签" +
                makeup_suffix("")
            )
            log("今日邀请任务且免费补签卡已用完，需用户手动处理")
            summary("脚本做不了：邀请任务（无补签卡）", body)
            notify("特来电邀请任务需手动处理（无补签卡）", body + f"\n{stamp}")
            return 0

        if not complete_direct():
            raise RuntimeError("签到失败")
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
