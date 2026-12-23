# V2Ray Subscription Manager

外置订阅聚合层，**不修改 v2rayN 本身**。v2rayN 只需订阅一个固定地址：

```
http://127.0.0.1:8765/subscription
```

## 当前状态（2026-12-23，检测引擎 v2 = sing-box）

- ✅ 15 个启用源（05 空文件、11 域名失联、10 与 07 镜像同源，已禁用见 `config/sources.json`）
- ✅ 大池子约 **7643 个唯一节点**（指纹归一化后去重，按 `first_seen` 保留）
- ✅ 全量检测（sing-box 真连）：**57 个存活**（含出口轮换的 `ip_conflict` 节点；免费节点日淘汰率高，数值每日波动）
- ✅ 存活节点按真实出口国家中文命名（见下方命名规则）
- ✅ 出口 IP 双确认（CF trace + ipify）+ 本地三库投票；geo 结果按 `exit_ip` 存入 `exit_geo`，7 天内跨节点/跨进程复用

> v1（Xray 引擎时代）只有 49 个存活、35 个重命名、geo 置信度 52%。v2 引擎对齐 v2rayN
> 实际使用的 sing-box 核心（含 hysteria2/anytls/hysteria/tuic），修复了传输层 `type=`
> 读错导致 780 个 ws/grpc 节点被冤判死的问题。

## 命名规则（国家一律来自实测出口 IP，不采用原始标签）

| 例子 | 含义 |
|---|---|
| `🇹🇼 台湾-01·164ms` | 出口国家经 ≥2 地理库一致确认，组内按延迟升序编号 |
| `🇮🇹 意大利?-01` | IP 观测但未双库确认（CF 单次观测/单库投票），`?` 表示待确认 |
| `⚠台湾-05` | 连续成功 <3 次（新节点/刚恢复），或刚失败但在 24h 宽限期内；稳定后 ⚠ 自动消失 |
| `🌐 未知-01` | 出口国家无法判定（出口轮换且观测失败等） |

在 v2rayN 里按「别名」列排序即得到国家聚合视图；同一国家的节点排在一起，
名字自带延迟，质量一眼可辨。源标签写「台湾」实际出口意大利的节点，会诚实地显示意大利。

## 使用方法

```bash
cd /home/john/opt/v2ray-aggregator

python3 main.py init            # 初始化/迁移数据库（只需一次）
python3 main.py update          # 拉取全部源 → 解析 → 去重 → 写库 → 输出全量订阅
python3 main.py detect          # 增量检测（默认；按 TTL 跳过未到期节点）→ 日计数 → 池清理 → 过滤订阅
python3 main.py detect --full   # 忽略缓存全量重测（约 12 分钟）
python3 main.py daily           # 每日任务：update → detect → 日计数/池清理 → 输出订阅
python3 main.py export-filtered # 仅重新生成过滤订阅
python3 main.py serve           # 启动本地订阅服务（默认 8765）
python3 main.py stats           # 节点统计（含 活/死/待检）
```

服务已在后台运行（`./start.sh` / `./stop.sh`）。

`update` / `detect` / `daily` / `export-filtered` 都会先获取 `logs/run.lock`
（非阻塞 `flock`），已有任务在运行时本次直接跳过，避免并发改库或写订阅。

## 每日定时任务

用户 crontab 中已配置（每天 21:59，错开 22:00 的系统备份）：

```cron
59 21 * * * cd /home/john/opt/v2ray-aggregator && /home/john/miniforge3/bin/python3 main.py daily >> logs/daily.log 2>&1
```

`daily` 的顺序：抓取全部源 → 解析去重写库 → 增量检测 → 记连续不可用天数并清理
达到阈值的死节点 → 重写全量/过滤订阅。任何一步获取不到运行锁则本次跳过。
若本轮所有源都没有可用节点，`daily` 在写库前就退出，不执行检测/日计数/池清理，
也不会用空内容覆盖已有订阅文件。

## 增量检测 TTL（`config/sources.json` → `settings.detect`）

| 类别 | TTL | 说明 |
|---|---|---|
| 活节点 | 30 分钟 | 复测可用性 |
| TCP 失败 | 24 小时 | 端口都不通的死节点不反复重试 |
| 深检失败 | 4 小时 | 代理能启动但无外网/握手失败（可能是临时波动）；**不因失败次数升级到 24h** |
| 不可转换协议 | 24 小时 | xhttp/ssr 等，引擎升级后自动补测 |
| 出口国家 | 7 天 | 按 **exit_ip** 键控（`exit_geo` 表），跨节点共享；仅真实查询结果写入，DB/内存命中不刷新 `checked_ts` |

成功即清零 `fail_count`；连续成功 3 次后过滤订阅去掉 `⚠`。

## 大池子与清理规则（`settings.gc_days`，默认 5）

- 所有抓取到的节点都进入同一个大池子（`nodes` 表）；**不按「本轮源里是否出现」删节点**。
- 每天检测后，`available=0` 的节点累计「连续不可用天数」；同一自然日只累计一次，
  恢复为 `available=1` 时清零。
- 连续不可用达到 `gc_days` 天（默认 5）才从大池子删除（同时删 `node_status`）。
- 活节点永不因天数删除；未检测（`available IS NULL`）、不可检测协议、`badcfg` 节点不累计也不删除。
- 减少 `gc_days` 可加快清理，例如改为 3：`"gc_days": 3`。

## 输出文件

| 文件 | 内容 |
|---|---|
| `output/merged.txt` | Base64 全量订阅（整个大池子，含死节点/不可检测节点） |
| `output/merged_raw.txt` | 全量订阅明文 |
| `output/merged_filtered.txt` | Base64 过滤订阅（活节点 + 宽限期内的刚失败节点，全部按命名规则重命名；不可检测协议/彻底死节点只在全量订阅里） |
| `output/merged_filtered_raw.txt` | 过滤订阅明文（人眼查看） |
| `data/nodes.db` | nodes / node_status / exit_geo 三表 |
| `logs/update.log` | 每次更新/检测的逐源统计 |

## 服务端点

| 地址 | 内容 |
|---|---|
| `/subscription` | 过滤订阅；过滤文件缺失/为空或条目 <100 时自动回退全量 |
| `/subscription/raw` | 始终返回全量订阅 |
| `/subscription/filtered` | 始终返回过滤订阅（缺失/为空 → 503，不回退） |
| `/stats` | JSON 统计（含检测 活/死/待检） |
| `/health` | 健康检查 |

订阅响应带 `ETag` / `Last-Modified`，支持 `If-None-Match` / `If-Modified-Since` 条件请求，
内容未变时返回 304；`Cache-Control: no-cache` 要求客户端每次回源校验。

## 关键设计

- **检测引擎 = sing-box**（复用 v2rayN 自带二进制）：检测结果与「节点在 v2rayN 里真的能用」一致；
  ConfigError（配置无法加载）→ 节点保留不判死；运行期拨号失败 → 判死。
- **传输层参数**：标准链接的传输层在 `type=`（ws/grpc/xhttp/httpupgrade），`network=` 是旧写法，两者都识别。
- **出口 IP 双确认**：隧道内 Cloudflare trace（ip+loc）+ ipify 复核，不一致重试一次，仍不一致记 `ip_conflict`
  （节点算活的，但不覆盖国家标签）。
- **geo 交叉验证**：出口 IP 确认后，本地直查 ipwho.is / ip-api.com / ip.ip.sb 三库 + CF loc 投票，
  ≥2 票一致记 high；出口 IP 双源不一致（ip_conflict，疑似出口轮换）时节点保留但只用 CF 单次观测标 `?`。
- **命名只信实测**：国家一律来自出口 IP 探测结果，绝不解析原始节点名——源标签不可信正是本项目的起点。
- **指纹归一化**：tcp/raw、security 空值、aid 类型、tls 布尔、alpn 大小写、VLESS
  `encryption` 缺省与 `none`、`allowInsecure=false` 等同义参数合并后再哈希；`fp`（uTLS 伪装）
  是纯客户端参数不进指纹；REALITY 的 `pbk`/`sid` 决定服务器密钥，必须保留在指纹里；
  同 IP:端口但凭据不同的节点不合并。
- **指纹迁移**：解析规则升级后 `update` 会把旧指纹的节点/状态/时间戳/来源迁移到新指纹，
  多个旧指纹撞到同一新指纹时合并并优先保留可用状态；迁移幂等，不产生重复节点。
- **抓取容错**：每个源按「主地址 → 显式 fallbacks/mirrors → 直连」尝试；可配置重试
  （指数退避）；响应体上限 8MB；HTTP 4xx（除 408/429）不重试同一地址；ETag/Last-Modified
  缓存命中 304 时复用上次正文。配置见 `settings` 的 `retries`、`retry_backoff`、
  `max_response_bytes`、`direct_fallback`、`fetch_cache`。
- **原子替换**：`os.replace`，不会出现半写入订阅。

## 检测失败的分类（node_status.note）

| note | 含义 | 过滤订阅 | 大池子 |
|---|---|---|---|
| `tcp_failed` | TCP 端口不通 | 排除（宽限期内除外） | 保留，连续不可用满 `gc_days` 天才清理 |
| `tunnel_failed` | 代理能启动但无外网 | 排除（宽限期内除外） | 同上，4h 后复测 |
| `ip_conflict` | 出口 IP 双源不一致 | 保留，标 `?` | 保留 |
| `unsupported:*` / `badcfg:*` | 协议/参数暂不支持 | 排除 | 保留，不累计天数 |
| `start_err:*` / `worker:*` | 环境异常 | 排除（按待检处理） | 保留，下轮补测 |

## 过滤订阅宽限期（`settings.filter_grace_hours` / `filter_grace_fail_limit`）

刚失败但此前可用的节点不会立刻从过滤订阅消失：`available=0` 且最近一次成功在
24 小时内（`filter_grace_hours`）、连续失败次数小于 3（`filter_grace_fail_limit`）的节点
仍会输出，名称带 `⚠`；超过宽限期或连续失败达到阈值才排除。宽限期只影响过滤订阅，
不影响大池子保留和 `gc_days` 清理。

## 回滚

- 本次改造前的数据库备份：`data/nodes.db.bak-pre-gc-20261223-225541`（含完整旧指纹/状态；
  如需回滚，先停服务，再用该文件覆盖 `data/nodes.db`，并删除 `nodes.db-wal`/`-shm`）。
- v1 数据备份：`data/nodes.db.bak-v1-xray`。
- v2rayN 配置备份：`/home/john/opt/v2rayN-linux-64/guiConfigs/guiNDB.db.bak-agg-20261128-125457`。

## v2rayN 侧操作

订阅分组 `00AGG_local_aggregated` 指向 `/subscription`，执行「更新订阅」即可拉到最新
活节点列表（全部带真实国家中文名 + 延迟 + 稳定性标记）；按「别名」列排序即国家聚合。
注意：`/subscription` 在过滤条目少于 100 时会回退成全量大池子（含死节点）；如果希望
始终只拿过滤订阅，把订阅地址改为 `http://127.0.0.1:8765/subscription/filtered`。

**核心类型设置（重要）**：v2rayN → 设置 → 核心类型设置，把 vless / vmess / trojan /
shadowsocks / hysteria2 都设为 **sing_box**（与聚合器检测引擎一致）。
默认的 Xray 核心无法运行两类节点，测速/延迟会显示「运行 Core 失败」：
- `vless ws+reality` 组合（REALITY 不支持 ws 传输，Xray 直接拒绝；sing-box 实测可用）；
- hysteria(v1)（Xray 没有该协议）。
