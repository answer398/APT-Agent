# APT-Agent：基于混合主动调查架构的多源 APT 攻击溯源智能体

<p align="left">
  <img src="https://img.shields.io/badge/Competition-DataCon%202026%20Track%201-blue" alt="DataCon 2026 Track 1" />
  <img src="https://img.shields.io/badge/Rank-47%20%2F%20391%20(Top%2012%25)-brightgreen" alt="Rank 47/391" />
  <img src="https://img.shields.io/badge/Python-3.12-3776AB" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/Graph%20Store-SQLite%20Provenance-003B57" alt="SQLite Provenance" />
  <img src="https://img.shields.io/badge/Framework-Autonomous%20DFIR%20%2B%20LangGraph-FF6F00" alt="Autonomous DFIR + LangGraph" />
  <img src="https://img.shields.io/badge/Taxonomy-MITRE%20ATT%26CK-C8102E" alt="MITRE ATT&CK" />
</p>

## 1. 项目简介

**APT-Agent** 是 **DataCon 2026 大数据安全分析竞赛 · 赛道一（攻击日志溯源智能体）** 的参赛作品（最终排名 **47 / 391**）。

本项目是一套面向企业内网多主机环境的**自动化入侵取证溯源与攻击故事线还原智能体系统（AI-Driven DFIR & Provenance Agent）**。面对跨终端（EDR/ECAR、Windows Sysmon/Security/PowerShell、Linux Auditd/Syslog/Bash）与跨网络（Zeek 全流量、IDS 告警、代理与 Web 访问）的海量异构原始日志（单场景 20 万–40 万+ 条），系统采用 **“确定性溯源图底座 + 规则与图统计混合特征引擎 + 全景驱动的自主调查与独立核验双智能体”** 架构，在单容器离线内网、**21+ 未知盲测场景共享 60 分钟墙钟与 20 元人民币模型额度**的严苛约束下，全自动完成异构日志归一化、跨主机因果追踪、良性运维噪声证伪、攻击物理证据定位及 MITRE ATT&CK 战术阶段归因。

---

## 2. 赛题任务与核心挑战

### 2.1 输入输出与评分机制

系统在只读挂载 `$DATA_PATH/<场景名>/{Label_Index.json, data/}` 的条件下全自动遍历所有待测场景，并为每个场景输出严格符合双字段契约的 `$ANSWER_PATH/<场景名>/predict.json`：

```json
{
  "ta_physical_ids": {
    "TA0002": ["pr-...", "pr-..."],
    "TA0008": ["pr-..."],
    "TA0011": ["pr-...", "pr-..."]
  },
  "physical_id_set": ["pr-...", "pr-...", "pr-..."]
}
```

单场景满分 100 分（盲测榜单取全部未知场景算术平均）：

$$\text{Score} = 30 \times F1_{\text{TA}} + 20 \times F1_{\text{ID}} + 50 \times \text{StepScore}$$

- **`ta_physical_ids`（30%）**：MITRE ATT&CK 战术阶段到核心证据 ID 的映射，每战术仅取前 3 条候选判分，多报或错标战术将受精确率与召回率双重惩罚；
- **`physical_id_set`（20%）**：全量攻击行为对应的物理日志记录 ID 集合，与 `ta_physical_ids` 完全独立判分；
- **`StepScore`（50%）**：攻击故事线步骤覆盖率与物理记录精确率的耦合得分——一旦混入企业日常运维假阳性（FP），50 分的步骤分将断崖式下跌。

### 2.2 核心技术挑战

1. **海量异构日志信噪比极低**：单场景数十万条原始事件中真实攻击记录往往不足 30 条（`< 0.01%`），直接送入长上下文 LLM 或使用文本向量检索（RAG）既超预算又会丢失精确因果身份。
2. **跨源与跨主机溯源消歧难**：终端与流量日志存在 **PID 复用**、**采集前已常驻进程缺失创建事件**、**共享系统宿主（如 `svchost.exe`/`systemd`）依赖爆炸**、以及**动态 DHCP 地址池轮换与无 DHCP 静态服务器跨机断链**等经典难题。
3. **高隐蔽无规则攻击与纯良性场景并存**：盲测既包含 **0 静态规则命中的自定义载荷与预置无落盘后门**，也包含**完全无攻击的纯良性企业运维场景**，要求系统兼具高召回与极高抗误报能力。
4. **严苛的资源天花板**：单容器离线运行，21+ 个规模未知场景共享 **3600 秒总墙钟时间** 与 **20 元模型调用额度**。

---

## 3. 系统整体架构

系统默认启用 **混合主动 DFIR 调查架构（`workflow.mode: investigative`）**，同时在工程内完整保留基于 LangGraph 的 **12 节点队列溯源架构（`workflow.mode: legacy`）** 供消融对比与回退。

```mermaid
flowchart TD
    Entry["runner.py 容器入口"] --> Sched["scheduler.py 全局并发调度\n(6路场景并发 + 3路建库信号量 + 快照单调保护)"]
    Sched --> Budget["budget.py 原子预算管家\n(20元/3600s 软硬限 + 先预留后结算 + 波次时间封顶)"]
    Sched --> S1["Stage 1: 确定性采集、6大家族日志解析、静态命令解码\n三遍实体生命周期对齐 + 四步保守去重与跨层缝合"]
    S1 --> FactDB[("provenance.sqlite\n只读溯源事实图 (19表 + 20索引)")]
    FactDB --> S2["Stage 2 混合特征引擎\nrules_v2 + 1.42MB 3-gram外部威胁库 + 蔓延度 + 语义先验 + 二阶 cluster_score"]
    S2 --> Pan["Stage 2A: PanoramaBriefing\n(<0.5s 纯SQL三通道全景态势简报, <=26K chars)"]
    Pan --> Inv["Stage 2B: AutonomousInvestigator\n(deepseek-v4.1-flash, 多轮假设驱动 × 每轮1-6并行工具取证)"]
    FactDB -. "8-Tool 只读 SQLite DFIR 工具箱 (toolbox.py)" .-> Inv
    Inv --> Dossier["InvestigationDossier\n候选攻击案卷 + seen_edge_ids 可见集过滤"]
    Pan --> Aud["Stage 3: VerifyingAuditor\n(旗舰 glm-5.3, 认知隔离独立复核 + 0-2轮工具补查 + 三步确定性图闭合 + TA网络硬护栏)"]
    Dossier --> Aud
    FactDB -. "物化事实 + 原文切片 + 8-Tool 二次核验" .-> Aud
    Aud --> RunDB[("run.sqlite\n运行态黑板库")]
    RunDB --> Det["Stage 4.1: DeterministicAuditor + RawEvidenceVerifier\n(索引归属 / 路径安全 / 原文非空与SHA-256 Fail-Closed 硬校验)"]
    Det --> Exp["Stage 4.3: StorylineExporter\n(TA Top-3 专属性/亲和度/多样性优选 + 独立 physical_id_set 原子导出)"]
    Exp --> Out["predict.json + done.txt"]
```

### 3.1 Stage 1：多源异构溯源图数据底座（零 LLM）

- **广谱日志解析与静态命令预解码**：支持 **6 大家族 20+ 类日志**——终端 EDR（ECAR 13 类对象行为）、Windows 事件（Sysmon Event 1–26、Security、System 7045、PowerShell 4104、1102 清日志等）、Zeek 网络日志（JSONL 与原生 TSV `.log`，涵盖 `conn/dns/http/ssl/files/x509/ocsp/pe/dhcp/smtp/kerberos/dce_rpc/smb/notice` 等）、Linux 日志（`syslog`/`pam_unix`/`auditd`/`.bash_history`）、IDS/SIEM（`Suricata eve.json`、`Wazuh`、`CEF/LEEF`、ECS JSONL）及代理/Web（`Squid`、`Apache/Nginx`、`IIS W3C`）。内置纯只读静态命令解码器，自动还原 PowerShell UTF-16LE Base64、`FromBase64String`、Unix `base64 -d` 管道与 URL 编码载荷，并识别纯只读运维诊断命令。
- **三层数据模型**：构建 `Raw Evidence`（1:1 绑定 `physical_id` 与原文哈希）$\rightarrow$ `Atomic Edge`（主体 + 动作 + 客体 + 时间 + 上下文的一次真实行为实例）$\rightarrow$ `Behavior Group`（5 分钟时间桶可逆统计聚合组），**Physical ID 保留率 100%**。
- **三遍实体生命周期与 IP 归属对齐**：主机短名与 FQDN 唯一对齐；进程按“收集创建/退出 $\rightarrow$ 2 秒容差保守跨源合并并建立同 PID 下次创建硬上界 $\rightarrow$ 挂接非创建事件与常驻 `PARTIAL` 进程”三遍对齐，彻底隔离 PID 复用；维护带有效期的 DHCP 租约并从主机网络观测反推无 DHCP 静态服务器唯一内网 IP，自动回填 Zeek 网络边 `host_id`。
- **四步保守去重与跨层缝合**：原生键重复折叠 $\rightarrow$ 互为唯一最佳且全簇两两无冲突的跨源同行为合并 $\rightarrow$ 建立 `SAME_FLOW`（主机五元组↔Zeek UID）、`SAME_FILE_TRANSFER`（FUID 串 X509/PE）、`DNS_TO_FLOW`、`FILE_VERSION_CANDIDATE`、`NETWORK_TO_AUTH`（Zeek 横向流↔目标机登录/共享访问）及 `WEB_ACCESS↔ZEEK_HTTP` 缝合边 $\rightarrow$ 批量写入 SQLite 并以 `mode=ro` 强制只读发布。

### 3.2 Stage 2：双层威胁检测与图统计特征引擎（`feature_version=v3`）

- **自研声明式规则 + 局部时序匹配器**：基于 32 种白名单操作符（禁 `eval/exec`）构建 `rules_v2.yaml`，配合 6 类索引化局部序列匹配器（落盘后模块侧载、落盘后启动、爆破后登录成功、登录后拉起异常进程、网络传输落盘、**无 SNI TLS 握手 + 自签名/裸 IP 证书组合**）。
- **1.42MB 预编译外部威胁知识库**：通过 `scripts/compile_external_rules.py` 将原始开源规则集离线清洗编译为 `external_rules_v2.json.gz`，集成 **2,162 条跨 OS Sigma 规则**、**594 个 HijackLibs DLL 侧载路径**、**6,682 条 LOLDrivers 驱动哈希**、**6,990 条 SSLBL 恶意证书/JA3**、**806 条 LOLRMM**、**357 条 OWASP CRS Web 特征**、**4,865 条 Signature-Base IOC** 及 **Tranco Top-100K 良性域名基线**，运行时通过四级倒排索引与 3-gram 集合剪枝单遍高速扫描。
- **蔓延度、语义先验与二阶图聚集分（`cluster_score`）**：统计全网跨主机行为签名蔓延度 `sig_host_spread`（压制多机例行运维/更新）；引入 OS/协议通用语义先验与流量 MAD 数值异常；通过两遍内存并查集在**进程父子树、非背景会话、跨层网络流连通分量、5 分钟主机突增**四类容器内计算二阶异常聚集分 `cluster_score`，使零规则命中的隐蔽多步行为簇自动浮出水面。

### 3.3 Stage 2A → 2B → 3：全景驱动的主动调查与认知隔离核验

1. **全场景确定性全景简报（`panorama.py`，`< 0.5s`，零 LLM 成本）**：纯 SQL 生成 `<= 26,000` 字符的四段式全局态势简报——① 全网主机资产、主导 IP 与日志源清单；② 全库跨主机认证/共享/横向端口矩阵（稀缺低频跨机跳优先）；③ 外网大上行 `[EXFIL_CAND]` 与按协议分桶配额的告警/邮件/TLS/Web 摘要；④ 由**关键持久化/邮件/告警专用通道 + 规则通道 + 零规则高簇 Gems 通道**汇合的每主机去重异常摘要（严格 `hs=1` 单机独有优先，超长时按主机均匀缩行绝不截断末尾主机）。
2. **8-Tool 只读 SQLite DFIR 工具箱（`toolbox.py`）**：提供 `search_events`、`get_host_timeline`、`get_cross_host_activity`、`get_process_tree`、`get_file_history`、`get_flow_context`、`get_session_activity`、`get_raw_record` 8 个毫秒级只读查证工具，内置共享宿主防雪球隔离、时间窗 DHCP 动态反查、系统背景日志沉底、非数字参数容错回退，并实时维护可见边白名单 `seen_edge_ids`。
3. **假设驱动自主调查官（`investigator.py`）**：最多执行 8–10 轮调查、每轮并行发起 1–6 个工具调用追踪跨机前因后果或证伪日常运维线索，支持 65K 字符滑动窗口压缩与 `BENIGN_NO_ATTACK` 零攻击场景交卷。
4. **认知隔离可查证审计官（`auditor.py`）**：**不继承调查官自由推理文本**，仅接收全景简报、候选边结构化事实与原始日志切片，可自主发起 0–2 轮工具补充核查；内置**三步确定性图闭合**（同 `flow_id` Zeek 多协议兄弟边闭合、派生 $\ge 2$ 条攻击命令的交互式 Shell 上行创建与登录链闭合、非共享宿主攻击子进程精确同实例 `TERMINATE` 闭合）与 **`TA0010/TA0011` 网络证据防幻觉硬护栏**。

### 3.4 全局并发调度、多模型分层路由与 Fail-Closed 导出

- **6 路场景并发 + 3 路建库信号量错峰（`scheduler.py`）**：启动先写合法空预测快照保底；6 线程并发重叠 LLM I/O，3 路信号量限制并发建库峰值并将排队耗时自动补偿回该场景 LLM 截止时间；场景结束即时清理临时 `build/` 控制容器 `/tmp` 磁盘占用；二轮补查采用质量单调升级保护。
- **预算感知多模型分层路由（`model_client.py` & `budget.py`）**：采用线程安全“先预留、后结算”账本；高频调查阶段默认路由高性价比 `deepseek-v4.1-flash (low)`（Legacy `seed/trace` 使用 `none` 关闭思考提速），独立审计与战术定标决胜阶段在预算充裕时优先路由旗舰 `glm-5.3 (low)`，预算吃紧或网关报错时平滑降级至 `glm-5.3-flash`，并具备 HTTP 400 JSON Mode/思考参数记忆降级、跨线程共享 429 冷却窗与超短/超长超时防雪崩能力。
- **原文级硬校验导出（`deterministic.py` & `exporter.py`）**：逐条校验 `Label_Index` 归属、路径安全与原文 SHA-256 完整性（硬错误 Fail-Closed 阻断），按单战术专属性、战术-关系亲和度与跨源多样性独立优选每 TA Top-3 证据与 `physical_id_set`，原子替换输出文件。

---

## 4. 关键技术突破与迭代演进（V0 → V7）

在严格禁止针对公开训练集硬编码任何 IOC、主机名或步骤数的前提下，项目经历了从初版队列基线到 V7 混合主动调查架构的系统性迭代：

### 4.1 四大专项优化突破

1. **架构范式转变（局部机械队列 $\rightarrow$ 全景主动 DFIR 调查 + 独立工具核验）**
   - 解决了早期 12 节点 `Seed → Trace` 局部 BFS 队列因静态 Top-K 切片造成的“针孔视野”、跨主机线索断链、碎片化调用以及纯良性场景易凑误报的瓶颈；配合三步确定性图闭合与五层防幻觉硬护栏，公开集盲测隔离端到端均分从初版基线 **15.05 跃升至 98.04 / 100（三场景 0 误报 / 100% 精确率，ATT&CK 战术 F1 拿到 30/30 满分）**。
2. **高噪规则治理与 Top-K 隐蔽威胁召回率提升**
   - 针对编码运维 PowerShell（如 Base64 `Get-HotFix`）、宽泛注册表 `\services\`、只读 `OPEN_PROCESS (0x1010)` 与常规登录拉起默认 Shell 等高噪源，通过静态预解码 + 只读白名单与精细排除条件将**规则误报命中削减 88%**；结合 1.42MB 3-gram 外部威胁库、二阶图 `cluster_score` 与全景三通道 `hs=1` 单机独有保底机制，使**候选层攻击步骤 Top-K 覆盖率从基线 10% 提升至 90%**，攻克零静态规则命中与预置无落盘后门召回难题。
3. **全链路并发改造与建库/推理耗时大幅缩短**
   - **建库提速 84%（162.2s $\rightarrow$ 25.4s）**：通过索引路径校验缓存（12.5s $\rightarrow$ 0.2s）、手写 `expat` 64KB 滚动缓冲单遍流式 XML 解析器（消除二次序列化）、按文件大小降序多进程解析（`raw_text` 走本地分块临时文件零 IPC 阻塞 + 主进程按 `(filepath, record_index)` 稳定重排保证 ID 100% 确定性）及 SQLite 内存日志延迟建索引实现，单跳热查询 `p95 < 0.05ms`；
   - **端到端耗时压缩 89%（均值 1276s $\rightarrow$ 136s）**：通过单场景内/跨场景受控并发、多模型分层动态路由与强制预留 30%（$\ge 120\text{s}$）审计窗口的子阶段时间护栏，将单场景模型成本控制在 **~0.14 元**，稳妥支撑 21+ 盲测场景 60 分钟 / 20 元硬限。
4. **溯源图经典消歧加固**
   - 落地**共享系统宿主（`svchost.exe`/`systemd`/`sshd`）纯网络锚点防雪球隔离**（阻断无关运维子进程与旁路流扩散，仅保留紧邻落盘与远程线程注入），以及 **DHCP 共享池主导 IP 静态绑定（占比 $\ge 80\%$）+ 查询时间窗动态租约反查**，彻底消除跨主机流量张冠李戴。

### 4.2 版本演进里程碑

| 阶段 / 版本 | 核心工程演进 | 关键量化指标 / 里程碑成果 |
|---|---|---|
| **Stage 0–5 基线** | 完成阶段 1 SQLite 事实库、25 条初始规则、7 池排序与 12 节点 LangGraph `Seed-Trace-Audit` 初版闭环；构建离线漏斗诊断器 `diagnose_e2e.py` | 100% Physical ID 保留；定位出未核验种子直通导出、`graphs[:12]` 审计截断、跨层连接误判硬错误等根因（基线均分 `15.05`，耗时 `~1276s`） |
| **C3-0 / C3-1 / C3-2** | 修复 7 项闭环架构缺陷（`DEFER` 门禁、`PROMOTE_TO_ATTACK`、跨层校验、`REQUERY` 直通通道）；上线静态命令解码与 1.42MB 3-gram 外部规则库；引入语义先验与二阶 `cluster_score` 簇折叠 | 规则总噪声命中下降 **86.6%–88.1%**；A2 候选层 Top-16 步骤覆盖跃升至 **80%**、Top-72 达 **90%**；零规则隐蔽盲测集 100% 召回且 0 FP |
| **C1 / C2 / C3-3** | 单遍 `expat` 流式 XML + 多进程确定性建库；3 路受控并发 + `25/50/25` 子阶段时间护栏；新增全网蔓延度 `sig_host_spread`、攻击进程退出自动闭环与后置 `TaTaggerAgent` | 建库耗时压降 **78%–84%**（`25.4s` / `11.7s`）；公开集三场景严格盲测隔离均分达 **98.04 / 100**（0 误报，单场景 `≤ 143s`，总费用 `0.42 元`） |
| **V5（泛化加固）** | 多模型分层路由与网关 400/429/超时自愈；共享宿主进程防雪球隔离；扩展 6 大家族日志解析器与畸形 XML/越界索引容错；6 路场景并发 + 3 路建库错峰与磁盘即时回收 | 全面适配 21–23 盲测场景高密度并发调度与未知异构日志格式 |
| **V6（主动调查重构）** | 顶层范式重构为 **Panorama 全景简报 + 8-Tool SQLite 工具箱 + 自主 DFIR 调查官 + 认知隔离可查证审计官**；新增静态服务器 IP 反推与 `NETWORK_TO_AUTH` 跨主机缝合 | 打破静态 Top-K 针孔限制，实现跨主机自由取证追查与纯良性（0 攻击）场景精准证伪 |
| **V7（深水区收口）** | 全景简报三通道保底与 `hs=1` 排序 + 协议分桶配额；DHCP 共享池时间窗动态消歧；同流 Zeek 兄弟边与失陷交互式 Shell 创建/登录链三步确定性闭合；`TA0010/TA0011` 网络证据防幻觉硬护栏 | 消除大场景低频持久化/钓鱼邮件饥饿、DHCP 串机与无网络幻觉战术，最终定型参赛版本（**DataCon 2026 赛道一 47 / 391**） |

---

## 5. 工程目录结构

```text
APT-Agent/
├── submission_agent/
│   ├── runner.py                        # 容器官方入口：场景发现、全局初始化、predict.json 与 done.txt 契约
│   └── provenance/
│       ├── config.py                    # 全局强类型配置与比赛模型规格目录 (MODEL_CATALOG)
│       ├── budget.py                    # 线程安全时间/费用账本（先预留后结算、波次时间封顶）
│       ├── scheduler.py                 # 多场景并发调度器、建库信号量错峰与快照单调升级保护
│       ├── cli.py                       # 分阶段离线调试 CLI (inspect/ingest/detect-rules/rank/workflow/audit/export)
│       ├── configs/
│       │   ├── default.yaml             # 生产默认运行参数（investigative 模式、并发与预算护栏）
│       │   ├── rules_v2.yaml            # 清洗与扩充后的声明式通用 APT 检测规则集
│       │   └── external_rules_v2.json.gz# 离线预编译的 1.42MB Sigma/HijackLibs/SSLBL/LOLDrivers 知识库
│       ├── ingestion/                   # Label_Index 安全加载、单遍 expat 流式 XML 与多格式流式读取器
│       ├── normalization/               # 字段规范化、静态命令解码、6大家族解析器、三遍实体对齐、四步去重缝合
│       ├── storage/                     # SQLite 19表+20索引 Schema、多进程确定性 Builder、只读 Repository、RunStore
│       ├── detection/                   # 声明式条件求值、6类序列匹配器、3-gram外部规则引擎、蔓延度与 cluster_score
│       ├── investigation/               # [V6/V7 核心] Panorama 全景简报、8-Tool 工具箱、自主调查官、可查证审计官
│       ├── tracing/                     # 强身份约束因果检索引擎 CausalRetriever（含共享宿主防雪球隔离）与状态管理
│       ├── workflow/                    # [Legacy 模式] 12 节点 LangGraph StateGraph、时间护栏与 SqliteSaver 断点恢复
│       ├── agents/                      # 多模型分层路由 ModelClient、Legacy Seed/Trace/Audit Agent 与专职 TaTagger
│       └── audit/                       # RawEvidenceVerifier 原文硬校验、确定性图审计与 StorylineExporter 双字段导出
├── scoring/
│   └── score_predictions_v2.py          # 官方离线评分器（TA F1 + Physical ID F1 + StepScore）
├── scripts/
│   ├── compile_external_rules.py        # 将开源规则包离线清洗编译为 external_rules_v2.json.gz
│   ├── diagnose_e2e.py                  # 零 LLM 成本的分阶段离线召回/精确率漏斗诊断工具
│   ├── e2e_train.py                     # 容器化端到端盲测模拟与宿主机工作目录同步评测脚本
│   └── with_env.sh                      # 本地环境变量安全注入辅助脚本
├── docs/                                # 完整系统设计文档、分阶段开发文档、验收记录与优化改造方案
├── tests/                               # 150+ 项单元测试与脱离公开集的合成盲测端到端集成测试
├── Dockerfile                           # 离线单容器构建定义（ENTRYPOINT: python -m submission_agent.runner）
└── Makefile                             # build / train-test / clean 快捷构建与评测指令
```

---

## 6. 快速开始

### 6.1 本地开发环境与单元测试

需要 **Python 3.12+**。安装锁定依赖并运行全量单元与合成盲测回归测试：

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.in

# 运行全量单元测试与 21 场景并发调度测试（无需外部 LLM 密钥，数秒完成）
pytest tests/unit tests/integration/test_stage0_scheduler.py -q
```

### 6.2 分阶段 CLI 调试

准备符合赛题目录契约的场景目录（包含 `Label_Index.json` 与 `data/`，例如解压至 `data/train/A2/`），可按阶段独立执行与排查：

```bash
# 1. 清点原始日志与索引绑定完整性
python -m submission_agent.provenance.cli inspect \
  --input data/train/A2 --output .local-output/debug/A2_inspect.json

# 2. 多进程确定性构建只读事实库 provenance.sqlite
python -m submission_agent.provenance.cli ingest \
  --input data/train/A2 --work-dir .local-output/builds/A2

# 3. 运行双层规则引擎与 v3 图统计特征（蔓延度 + 语义先验 + cluster_score）
python -m submission_agent.provenance.cli detect-rules --build .local-output/builds/A2
python -m submission_agent.provenance.cli compute-features --build .local-output/builds/A2
```

### 6.3 Docker 容器端到端运行与评分

构建离线提交镜像并按比赛运行契约启动测试：

```bash
# 1. 构建镜像
make build

# 2. 使用 Makefile 对本地训练场景运行容器并在容器外自动评分
make train-test SCENARIO=A2

# 或手动挂载数据目录与模型网关环境变量运行（遍历 DATA_PATH 下全部场景）
docker run --rm \
  -e ANSWER_PATH=/output \
  -e DATA_PATH=/data \
  -e OPENAI_BASE_URL="https://<your-openai-compatible-endpoint>/v1" \
  -e OPENAI_API_KEY="<your-api-key>" \
  -e OPENAI_MODEL='["deepseek-v4.1-flash","glm-5.3","glm-5.3-flash"]' \
  -v "$(pwd)/.local-output/answers:/output" \
  -v "$(pwd)/data/train:/data:ro" \
  contest-participant:local

# 3. 使用官方评分脚本评估预测结果
python3 scoring/score_predictions_v2.py \
  --gold data/train/A2/Label.json \
  --prediction .local-output/answers/A2/predict.json
```

常用可选调优环境变量（默认无需设置，读取 `default.yaml` 最优生产配置）：

| 环境变量 | 说明 |
|---|---|
| `PROVENANCE_WORKFLOW_MODE` | 工作流模式：`investigative`（默认，V6/V7 混合主动调查）或 `legacy`（12 节点 LangGraph） |
| `PROVENANCE_PARALLEL_SCENARIOS` | 场景级并发槽位数（`1`–`6`，默认 `6`） |
| `PROVENANCE_BUDGET_CNY` | 本地调试收紧全局费用上限（只降不升，硬上限 `20.0` 元） |
| `PROVENANCE_DEADLINE_SECONDS` | 本地调试收紧全局墙钟上限（只降不升，硬上限 `3600` 秒） |
| `PROVENANCE_KEEP_WORK_DB` | 设为 `1` 时保留场景工作目录下的 `build/provenance.sqlite` 供离线诊断 |

---

## 7. 设计与演进文档索引

仓库 `docs/` 目录完整记录了从 0 到 V7 的系统设计、验证数据与根因复盘：

- [docs/01_系统设计文档.md](docs/01_系统设计文档.md)：数据模型、SQLite DDL、实体生命周期对齐、去重缝合与工作流架构规范
- [docs/02_分阶段开发文档.md](docs/02_分阶段开发文档.md)：分阶段工程交付物与量化验收门槛
- [docs/03_开发进度与验收记录.md](docs/03_开发进度与验收记录.md)：各阶段单元/盲测集成测试与公开集实测指标记录
- [docs/04_优化改造方案.md](docs/04_优化改造方案.md)：基线根因拆解与 `C3 → C1 → C2` 专项改造方案
- [docs/05_优化前基线参数记录.md](docs/05_优化前基线参数记录.md)：优化前分阶段漏斗对照基准
- [docs/Label_Index_字段说明.md](docs/Label_Index_字段说明.md)：物理证据索引结构与多格式行号计数规则
