# 特来电「打卡领好礼」自动签到

基于 GitHub Actions 每日自动完成特来电小程序打卡签到，登录态仅存于 GitHub Secrets，不落盘、不回显。

协议参考自 [ZenmoFeiShi/Qx · teld.js](https://github.com/ZenmoFeiShi/Qx/blob/main/teld.js)（Quantumult X / 青龙签到脚本），移植为 Python 实现。

## 工作原理

1. 读取 `TELD_COOKIE` 中的 `telda`（20 分钟访问令牌）、`teldb`（刷新令牌）、`teldz`（客户端 IP）等字段。
2. 按令牌 `exp` 自动调用 `UserAPI-WEBUI-SRefreshToken` 续期访问令牌（AES + RSA 签名协议）；遇到鉴权错误自动刷新并重试一次。
3. 调用 `ProSrv-GetCheckInStatus` 查询当月打卡状态：
   - 今日已签到 → 跳过并写 Step Summary；
   - 未开始打卡挑战（errcode 12904）→ 提示先在小程序选奖品，不会自动加入挑战。
4. 调用 `ProSrv-CompleteCheckInTask` 完成签到，输出连续天数、累计天数、奖品名称到 Step Summary。

## 配置步骤

### 1. 在小程序里开始打卡挑战

打开微信「特来电」小程序 → **我的 → 签到 / 打卡领好礼** → 选择一个奖品并点击「开始打卡」，再进入签到页一次（用于产生登录态）。

> 本脚本只签你已经开始的挑战，不会替你自动选择奖品。

### 2. 抓取登录 Cookie（必须是微信小程序，不是 App）

> **重要**：iOS / Android **App** 的抓包（特征：`X-Token` 以 `B01` 开头、表单含 `ATS`/`AVER`/`ARS=APP`）**无法用于每日自动签到**——App 的 `AVER` 是 DES 加密、约 10 秒即失效且密钥在 App 二进制内，`X-Token` 约 20 分钟过期且抓包里不含可续期的 `teldb`，服务端也拒绝用 WEB 来源复用 `B01` 令牌。请务必抓**微信小程序**的登录态。

用抓包工具（Charles / Fiddler / Stream / 代理 MITM）捕获**微信「特来电」小程序**对 `sgi.teld.cn/api/invoke` 或 `sgi.teld.cc/api/invoke` 的请求头 `Cookie`，形如：

```
telda=<access_token>; teldb=<refresh_token>; teldc=0; teldz=<client_ip>; ta_cityCode=<城市编码>
```

`telda`、`teldb` 为必需（小程序版 `telda` 可自动用 `teldb` 续期，因此能长期无人值守）；`teldz`、`ta_cityCode` 可选（城市编码用于「未开始挑战」时列出可选奖品）。脚本也支持直接粘贴小程序抓包的 `&` 分隔请求体（会自动提取 `X-Token` 作为 `telda`）。

### 3. 配置 Secrets

仓库 **Settings → Secrets and variables → Actions → New repository secret**：

| Name | 说明 |
| --- | --- |
| `TELD_COOKIE` | 上面抓到的完整 Cookie 字符串（不要包含 `Cookie:` 前缀） |
| `TELD_CITY_CODE` | 可选，城市编码如 `370200`；不填则尝试从 Cookie 的 `ta_cityCode` 读取 |

命令行方式（注意用 `printf '%s'` 去掉尾部换行，否则可能导致鉴权失败；切勿回显 token）：

```bash
printf '%s' "<完整 Cookie 字符串>" | gh secret set TELD_COOKIE --repo Neoooo0/teld-autocheckin
printf '%s' "370200" | gh secret set TELD_CITY_CODE --repo Neoooo0/teld-autocheckin
```

### 4. 手动验证

```bash
gh workflow run AutoCheckin.yml --repo Neoooo0/teld-autocheckin --ref main
```

在 Actions 运行页的 Step Summary 查看结果。默认每日 **08:25（UTC+8）** 自动执行。

## 凭证失效排查

- `telda` 有效期约 20 分钟，脚本每次运行都会自动用 `teldb` 刷新，无需手动处理；`teldb` 有效期约 15 天（JWT 的 `exp` 字段），到期后需重新抓包并更新 `TELD_COOKIE`。旧 `teldb` 可重复刷新，不会因刷新一次就作废。
- Step Summary 显示「登录态已失效」或接口返回鉴权错误：重新抓包获取新的 `telda` / `teldb`，更新 `TELD_COOKIE` 后手动触发验证。
- 显示「请先在小程序选择打卡奖品」：说明当前没有进行中的挑战，需在小程序里选好奖品并开始打卡。
- 显示「今日已签到，跳过」：正常，说明当天已签到成功。

## 本地运行

```bash
pip install -r requirements.txt
TELD_COOKIE="<完整 Cookie>" python3 main.py
```

## 免责声明

仅供个人学习与自用，请遵守特来电用户协议，勿用于商业用途或高频请求。
