# V2Ray Subscription Manager

外置订阅聚合层，**不修改 v2rayN 本身**。v2rayN 只需订阅一个固定地址：

```
http://127.0.0.1:8765/subscription
```

## 当前状态（2026-11-28，检测引擎 v2 = sing-box）

- ✅ 15 个源抓取成功（05 空文件、11 域名失联、10 与 07 镜像同源，已合并/禁用见 `config/sources.json`）
- ✅ 7649 个原始节点 → **6395 个唯一节点**（指纹归一化后去重）
- ✅ 全量检测（sing-box 真连）：**170 个存活**，其中 **153 个已按真实出口国家重命名**
- ✅ 国家分布：US 41、NL 19、JP 17、ES 15、TW 11、DE 10、HK 10、SG 8、GB 7、FR 5、FI 4、RU 3、CH/IT/PL 各 1
- ✅ 出口 IP 交叉验证置信度 **100% high**（83 个出口 IP，本地三库投票 + 隧道内 CF 双确认）
- ✅ 标签纠正示例：标注 UK 的 hy2 出口实际 GB；多处 vless 链路出口与订阅标签完全不同

> v1（Xray 引擎时代）只有 49 个存活、35 个重命名、geo 置信度 52%。v2 引擎对齐 v2rayN
> 实际使用的 sing-box 核心（含 hysteria2/anytls/hysteria/tuic），修复了传输层 `type=`
> 读错导致 780 个 ws/grpc 节点被冤判死的问题。

## 使用方法

```bash
cd /home/john/opt/v2ray-aggregator

python3 main.py init            # 初始化/迁移数据库（只需一次）
python3 main.py update          # 拉取全部源 → 解析 → 去重 → 写库 → 输出订阅
python3 main.py detect          # 增量检测（默认；三层 TTL，探测过的不重测）
python3 main.py detect --full   # 忽略缓存全量重测（约 12 分钟）
python3 main.py export-filtered # 仅重新生成过滤订阅
python3 main.py serve           # 启动本地订阅服务（默认 8765）
python3 main.py stats           # 节点统计（含 活/死/待检）
```

服务已在后台运行（`./start.sh` / `./stop.sh`）。

## 增量检测 TTL（`config/sources.json` → `settings.detect`）

| 类别 | TTL | 说明 |
|---|---|---|
| 活节点 | 30 分钟 | 复测可用性 |
| TCP 失败 | 24 小时 | 端口都不通的死节点不反复重试 |
| 深检失败 | 4 小时 | 代理能启动但无外网/握手失败（可能是临时波动） |
| 不可转换协议 | 24 小时 | xhttp/ssr 等，引擎升级后自动补测 |
| 出口国家 | 7 天 | 按 **exit_ip** 键控（`exit_geo` 表），跨节点共享 |

连续失败 3 次视为稳定死节点（按 24 小时节奏复测）；成功即清零。
`update` 会 GC 掉「本轮所有源都没再出现且非活节点」的旧指纹。

## 输出文件

| 文件 | 内容 |
|---|---|
| `output/merged.txt` | Base64 全量订阅 |
| `output/merged_filtered.txt` | Base64 过滤订阅（**301 个** = 153 已重命名 + 17 存活待验证 + 131 已知不支持协议） |
| `output/merged_filtered_raw.txt` | 过滤订阅明文（人眼查看） |
| `data/nodes.db` | nodes / node_status / exit_geo 三表 |
| `logs/update.log` | 每次更新/检测的逐源统计 |

## 服务端点

| 地址 | 内容 |
|---|---|
| `/subscription` | 过滤订阅（<100 个节点时自动回退全量） |
| `/subscription/raw` | 全量订阅 |
| `/subscription/filtered` | 过滤订阅 |
| `/stats` | JSON 统计（含检测 活/死/待检） |
| `/health` | 健康检查 |

## 关键设计

- **检测引擎 = sing-box**（复用 v2rayN 自带二进制）：检测结果与「节点在 v2rayN 里真的能用」一致；
  ConfigError（配置无法加载）→ 节点保留不判死；运行期拨号失败 → 判死。
- **传输层参数**：标准链接的传输层在 `type=`（ws/grpc/xhttp/httpupgrade），`network=` 是旧写法，两者都识别。
- **出口 IP 双确认**：隧道内 Cloudflare trace（ip+loc）+ ipify 复核，不一致重试一次，仍不一致记 `ip_conflict`
  （节点算活的，但不覆盖国家标签）。
- **geo 交叉验证**：出口 IP 确认后，本地直查 ipwho.is / ip-api.com / ip.ip.sb 三库 + CF loc 投票，
  ≥2 票一致才重命名（`XX-01`，组内按延迟升序）——本地直查避开了隧道内限速。
- **指纹归一化**：tcp/raw、security 空值、aid 类型、tls 布尔等同义参数合并后再哈希；
  同 IP:端口但凭据不同的节点不合并。
- **原子替换**：`os.replace`，不会出现半写入订阅。

## 检测失败的分类（node_status.note）

| note | 含义 | 去留 |
|---|---|---|
| `tcp_failed` | TCP 端口不通 | 排除 |
| `tunnel_failed` | 代理能启动但无外网 | 排除（4h 后复测） |
| `ip_conflict` | 出口 IP 双源不一致 | 保留原名 |
| `unsupported:*` / `badcfg:*` | 协议/参数暂不支持 | 保留原名 |
| `start_err:*` / `worker:*` | 环境异常 | 保留，下轮补测 |

## 回滚

v1 数据备份：`data/nodes.db.bak-v1-xray`。
v2rayN 配置备份：`/home/john/opt/v2rayN-linux-64/guiConfigs/guiNDB.db.bak-agg-20261128-125457`。

## v2rayN 侧操作

订阅分组 `00AGG_local_aggregated` 指向 `/subscription`，执行「更新订阅」即可拉到新的
301 节点列表（153 个带真实国家名）。
