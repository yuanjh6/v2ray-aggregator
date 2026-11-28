# V2Ray Subscription Manager（阶段 1：聚合 + 去重 + 统一订阅）

外置订阅聚合层，**不修改 v2rayN 本身**。v2rayN 只需订阅一个固定地址：

```
http://127.0.0.1:8765/subscription
```

## 当前状态

- ✅ 16 个源抓取成功（05 空文件、11 域名失联，已在 `config/sources.json` 中禁用）
- ✅ 7797 个原始节点 → **6241 个唯一节点**（SHA256 指纹去重）
- ✅ SQLite 三表已建（`data/nodes.db`），仅用标准库 sqlite3，无 ORM
- ✅ 本地 HTTP 服务已接入 v2rayN（SubItem Sort=0，备注 `00AGG_local_aggregated`）

## 使用方法

```bash
cd /home/john/opt/v2ray-aggregator

python3 main.py init       # 初始化数据库（只需一次）
python3 main.py update     # 拉取全部源 → 解析 → 去重 → 写库 → 输出订阅
python3 main.py serve      # 启动本地订阅服务（默认 8765）
python3 main.py stats      # 查看节点统计
```

服务已在后台运行；重启服务：

```bash
pkill -f "main.py serve" || true
cd /home/john/opt/v2ray-aggregator && ./start.sh
```

## 输出文件

| 文件 | 内容 |
|---|---|
| `output/merged.txt` | Base64 订阅（v2rayN 消费） |
| `output/merged_raw.txt` | 明文 URI 列表（人眼查看） |
| `data/nodes.db` | 节点持久化（nodes / node_status / node_geo 三表） |
| `logs/update.log` | 每次更新的逐源统计 |

## 关键设计

- **指纹**：protocol + server + port + credential + flow/security/sni/network/host/path/serviceName…
  - 同 IP:端口但凭据不同的节点**不合并**（避免误删有效配置）
  - 去重同时保留 `sources` 与 `aliases` 来源信息
- **抓取**：默认忽略环境变量代理（直连 ghproxy.net）；06 源慢，单独配 `timeout: 120`
- **输出**：原子替换（`os.replace`），不会出现半写入订阅
- **不改节点名**：阶段 1 保留原始名称；阶段 2 才按真实出口国家重命名为 `IT-01` 形式

## 接入 v2rayN 后的操作

1. **重启 v2rayN**（让它重新读库）
2. 订阅分组里找到 `00AGG_local_aggregated`，执行「更新订阅」
3. 更新后节点数约 6200+，UI 会比较重——这是预期的；阶段 2 会过滤掉大量不可用节点

## 回滚 v2rayN 配置

```bash
cp -p /home/john/opt/v2rayN-linux-64/guiConfigs/guiNDB.db.bak-agg-20261128-125457 \
      /home/john/opt/v2rayN-linux-64/guiConfigs/guiNDB.db
```

## 阶段 2：检测 + 真实国家识别（已实现）

```bash
python3 main.py detect --workers 12       # 全量检测（增量，缓存有效则跳过）
python3 main.py detect --limit 20 --force # 试跑/强制重测
python3 main.py export-filtered           # 仅重新生成过滤订阅
```

### 检测链路

1. **TCP 快筛**（2.5s 超时）→ 明显不通直接淘汰
2. **临时代理**：为节点生成 Xray outbound → 启动临时 SOCKS 入站
   - 支持 ss / vmess / vless / trojan
   - hysteria/hy2/anytls/ssr 暂不检测（保留原名，不排除）
   - 注意：Xray 26.5.9 已移除 `allowInsecure`，配置生成时不能再带该字段
3. **出口 IP 交叉验证**（3 个服务并发请求，**必须先 IP 一致、再国家一致**）
   - Cloudflare `cdn-cgi/trace`（ip + loc）
   - `api.ip.sb/geoip`（ip + country_code）
   - `ipwho.is`（ip + country_code）
   - IP 分歧 → 重试一次 → 仍分歧标记 `ip_conflict`，不覆盖原标签
   - 国家分歧 → `disputed`；≥2 源一致且 IP 一致 → `high`
4. **缓存**：`node_status` 10min TTL，`node_geo` 24h TTL；连续失败 3 次排除，成功重置
5. **输出**：按真实国家分组 `IT-01` / `TW-01`（延迟升序），写入 `merged_filtered.txt`

### 服务端点

| 地址 | 内容 |
|---|---|
| `/subscription` | 优先过滤订阅；节点过少（<100）自动回退未过滤版 |
| `/subscription/filtered` | 过滤+重命名后的订阅 |
| `/subscription/raw` | 阶段 1 原始聚合订阅 |
| `/stats` | JSON 统计 |

### 两阶段并行化（重要优化）

原实现把"TCP 快筛"和"深度检测"混在同一 worker 串行执行，导致 90% 只做 TCP 超时的节点也独占 worker，速度约 200 节点/分钟。已改为：

- **阶段 A**：TCP 预筛，`--tcp-workers 96`、`--tcp-timeout 1.5`，约 30–55s 筛完全部待检节点
- **阶段 B**：仅对 TCP 通过者做深度检测，`--workers 16`

```bash
python3 main.py detect --resume --workers 16 --tcp-workers 96 --tcp-timeout 1.5
```

`--resume` 用于断点续跑（跳过所有已有检测记录的节点），避免会话中断后重复劳动。

### 全量检测结果（2026-11-28 完成）

| 指标 | 数值 |
|---|---|
| 检测节点 | **6241 / 6241**（全部完成） |
| 过滤后保留 | **219**（未过滤版 6241） |
| 排除失败 | 6022 |
| 不支持协议保留 | 168（hysteria/hy2/anytls/ssr，保留原名） |
| 真实国家识别 | 49（其中 35 个高置信度已重命名为 `US-01`/`DE-02` 等） |
| 国家分布 | US 9、DE 8、ES 7、HK 4、NL 4、IT 2、CZ 1 |

**标签纠正实例**（正是原始痛点）：

- `🇹🇼_台湾 (8)` → 实际出口 **DE**（31.56.7.121）
- `🇹🇼_台湾 (4)` → 实际 **HK**
- `🇸🇨_塞舌尔` → 实际 **ES**
- `DE德国(mibei77.com)` → 实际 **NL**
- `🇷🇺_俄罗斯 (20)` → 实际 **FI**

只有 `high` 置信度（≥2 服务出口 IP 一致且国家一致）才覆盖原标签；`low`/`disputed` 保留原名。

### 使用方式

v2rayN 里的订阅 `00AGG_local_aggregated` 指向 `/subscription`，**自动获得过滤后的 219 个节点**，无需改配置；只需在 v2rayN 中重新「更新订阅」并重启。需要原始全量时改订阅地址为 `/subscription/raw`。
# v2ray-aggregator
