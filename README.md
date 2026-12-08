# pfcp-session-state-validator

离线校验 5G PFCP 会话中的 PDR、FAR、QER、association 和重连事件，维护规则状态并生成可执行的恢复顺序。

本工具只处理输入的 JSON 状态和响应记录，**不实现 PFCP 网络协议栈，不连接 SMF、UPF 或任何真实核心网设备**，也不会发送 Session Establishment / Modification 报文。输出中的恢复动作是离线规划结果，`parameters.dry_run` 为 `true`，需要由受控的运维系统或经过授权的 PFCP 客户端执行。

## 适用场景

- Session Establishment 整体返回成功，但部分 PDR/FAR/QER 规则响应失败或没有安装证据。
- 会话路由（PDR/FAR）已经下发，但 QER 仍是旧版本，导致 QoS/限速行为不符合预期。
- PFCP association 发生重连或节点重启，需要区分“状态保留、可幂等重放”和“会话上下文丢失、必须全量重建”。
- 输出缺失规则、黑名单会话和带依赖顺序的恢复计划，避免把部分成功误判为整个会话成功。

## 核心语义：控制面成功 ≠ 用户面完整可用

工具对每个会话给出**两个互相独立的结论**：

- `control_plane_accepted`（报告中为 `establishment_accepted`）：仅表示 Session Establishment 消息整体被接受（`overall_cause=REQUEST_ACCEPTED`）。
- `user_plane_ready` / `traffic_gate.traffic_allowed`：只有当 association 为 UP、所有期望 PDR/FAR/QER 都以不低于期望的版本安装、PDR→FAR/QER 引用全部可解析、没有活动的过期路由规则、没有待完成的重建、会话未被黑名单时才为 `true`。

由此派生**流量闸门**（报告 `traffic_gates` 与 `traffic_control`）：

- 任何 `PARTIAL` / `FAILED` / `REBUILD_REQUIRED` / `BLACKLISTED` 会话的闸门都是 `CLOSED`，决策为 `DROP_ALL` 或 `QUARANTINE`，`business_traffic="ZERO"`。闸门位于 UPF 入口、PDR 匹配之前，因此即使旧 PDR/FAR/QER 仍在设备上，不完整会话也不会承载任何业务流量，更不会继续走旧隧道。
- 只有 `VERIFY_RULES` 通过后才允许 `OPEN_GATE`；黑名单会话只输出 `QUARANTINE_OR_DRAIN`，不自动恢复。
- 健康兄弟会话的闸门不受影响，保证闸门是会话级而非节点级一刀切。

## 重复 session 与幂等恢复

- 同一 `node_id/session_id` 的多条记录（重复 Session Establishment、重复响应、重复规则结果）在归一化阶段合并为**一个**规范会话：规则按 `(kind, rule_id)` 去重合并（版本取高），响应/事件并集保留证据，重复结果计数并按“最新结果生效”折叠。报告 `duplicate_sessions` 给出合并来源与数量。
- 恢复动作使用稳定的 `action_id` 与 `idempotency_key`（含会话、规则、期望版本），规划器按 `action_id` 去重；重复执行同一计划只会 upsert 同一规则实例，不会产生重复 PDR/FAR/QER 或重复动作。
- 模拟器用 `DataPlane` 的唯一键表验证：多次重复投递/重放后规则实例数恒等于期望规则数，且转发计数与单次投递基线一致（吞吐比 ≥ 0.99）。

## 2 秒首包 SLA

`recovery_sla` 基于动作依赖图的最长关键路径和建模步长（association、批量重建、分层 QER→FAR→PDR 重放、VERIFY、开闸）计算每个会话的 `estimated_first_packet_ms`，合同上限 `2000 ms`（可用 `policy.recovery_sla_limit_ms` 与 `policy.step_durations_ms` 覆盖）。验收模拟器用虚拟时钟测量真实执行到开闸后首个可转发报文的 `measured_first_packet_ms`：需要恢复的两个场景实测为 520 ms（部分响应 + 保留状态重连）和 675 ms（节点重启全量重建），重复 session 场景会话本就健康（0 ms），均满足 ≤ 2000 ms。

## 验收模拟

内置确定性、纯离线的验收模拟器，完整复现题目中的三类模拟并逐条校验不变量：

```bash
# 运行三个验收场景（部分响应 / 重复 session / 节点重启），输出不变量报告
python3 -m pfcp_state --simulate
python3 -m pfcp_state.simulator            # 同上，紧凑输出加 --compact

# 对自定义场景 JSON 执行计划模拟器（读取 dataplane.initial_rules）
python3 -m pfcp_state.simulator --input examples/pfcp_acceptance_scenario.json
```

每个场景输出 `invariants`（id、描述、是否通过、明细）与 `metrics`，覆盖：

- 部分响应：整体接受但会话 `PARTIAL`；故障窗口内不完整会话转发数为 0 且全部在闸口丢弃；健康兄弟会话正常转发；恢复后首包 ≤ 2 s；两条 PDR 流分别走 `tun-partial-ok` / `tun-partial-bad`；规则数精确为 5 且无重复；计划重放幂等。
- 重复 session：两条同身份记录合并为 1 个会话；报告规则/动作 ID 唯一；两次重复投递的 6 次安装调用收敛为 3 个规则实例；30 个报文全部经 `tun-dup-core` 转发；吞吐比 1.0；重复对账不改变规则 inventory。
- 节点重启：计数器变化 + `state_preserved=false` + `PFCP_NODE_RESTART` 判定 `REBUILD_REQUIRED`；重启清空数据面；故障窗口 40 个报文全部闸口丢弃、无任何旧隧道出口；恢复顺序严格为 `ENSURE_ASSOCIATION → REBUILD_SESSION → VERIFY_RULES`；重建后 40 个报文全部走期望隧道 `tun-bj-correct`，禁用的旧/错误隧道 `tun-stale-wrong`、`tun-old-restored` 从未被使用；首包 ≤ 2 s；重建重放无重复规则；吞吐比 ≥ 0.95。

全部 32 条不变量通过时命令退出码为 0，否则为 1（可直接用于验收流水线）。

## 环境要求

- Python 3.8.2 或更高版本
- 仅使用 Python 标准库，无第三方依赖

## 快速运行

```bash
python3 -m pfcp_state --input examples/pfcp_scenario.json --output report.json

# 也可以输出到标准输出
python3 -m pfcp_state --input examples/pfcp_scenario.json

# 从标准输入读取紧凑 JSON
cat examples/pfcp_scenario.json | python3 -m pfcp_state --input - --compact

# 运行单元测试
python3 -m unittest discover -s tests -v
```

在 Python 3.8.2 环境中可将 `python3` 替换为 `python3.8`。

## 输入格式

示例文件：[`examples/pfcp_scenario.json`](examples/pfcp_scenario.json)。
由该示例生成的报告保存在 [`examples/pfcp_report.example.json`](examples/pfcp_report.example.json)。

工具支持两种根结构：

1. 多会话结构：顶层包含 `associations` 和 `sessions`，事件放在顶层 `events`。
2. 单会话扁平结构：顶层直接包含 `node_id`、`session_id`、`pdr`、`far`、`qer`、`association` 和 `events`。

### 主要字段

| 字段 | 说明 |
| --- | --- |
| `node_id` | PFCP 节点 ID，通常为 UPF 节点；每个会话也可单独指定 `node_id`。 |
| `association` / `associations` | PFCP association 信息，包括 `association_id`、`node_id`、`state`、`restart_counter`、`previous_restart_counter`、`state_preserved`。 |
| `sessions[].session_id` | PFCP 会话 ID；报告使用 `node_id/session_id` 作为稳定键。 |
| `sessions[].pdr` | 期望安装的 PDR，包含 `rule_id`、`version`、`precedence`、`far_id`、`qer_id`/`qer_ids` 和 PDI 信息。 |
| `sessions[].far` | 期望安装的 FAR，包含 `rule_id`、`version`、`apply_action`、目的接口和报文封装参数。 |
| `sessions[].qer` | 期望安装的 QER，包含 `rule_id`、`version`、`gate_status`、QFI 和上下行速率参数。 |
| `sessions[].responses` | 已收到的 PFCP 响应记录，支持 `overall_cause` 与 `rule_results`；也兼容 `created_pdr`、`failed_qer` 等 PFCP 风格列表。 |
| `sessions[].observed` | 从设备或状态库观察到的当前规则，可给出 `version`、`active` 和实际参数。 |
| `events` / `sessions[].events` | 重连、association up/down、节点/PFCP restart 事件。 |
| `policy.max_recovery_attempts` | 自动恢复次数阈值；达到阈值且仍有未解决问题时将会话加入黑名单。 |

### 部分响应判定

顶层 `overall_cause` 为 `REQUEST_ACCEPTED` 只表示会话建立消息被接受。工具会继续检查每条规则的响应结果和观察状态：

- `INSTALLED`：存在成功响应，或观察到的版本满足期望版本。
- `FAILED`：该规则的最新结果明确失败或拒绝。
- `MISSING`：没有成功结果，也没有有效安装观察。
- `STALE_VERSION`：规则仍存在，但当前版本低于期望版本；例如新 QER 安装失败后 UPF 仍运行旧 QER。
- `LOST_AFTER_RESTART`：节点重启判定为必须重建后，原有规则状态视为丢失。
- `OBSOLETE_ACTIVE`：设备上存在期望集合之外的活动规则，计划清理。

只要会话存在未安装/失败/过期规则或 PDR 引用未就绪，会话状态就是 `PARTIAL`、`FAILED`、`REBUILD_REQUIRED` 或 `BLACKLISTED`，不会输出为 `HEALTHY`。

## 输出内容

CLI 输出 JSON 报告，核心键如下：

- `summary`：节点、association、会话、缺失规则和重启分类计数。
- `associations`：每个 association 的当前状态、重启分类、是否可重放/必须重建。
- `sessions`：每个会话的状态、规则明细、依赖问题、黑名单原因和告警。
- `missing_rules`：缺失、失败、版本过期或重启丢失的规则，包含原因、版本和建议动作。
- `blacklist_sessions`：黑名单会话、原因、已尝试恢复次数和缺失规则 ID。
- `recovery_order`：带序号、动作类型、目标节点/会话/规则、依赖 ID 和参数的恢复计划。
- `traffic_gates` / `traffic_control`：每个会话独立的流量闸门决策（`ALLOW`/`DROP_ALL`/`QUARANTINE`、原因码、`business_traffic`）以及按“先关闭/隔离、后确认开放”排序的闸门动作。
- `recovery_sla`：每个会话的恢复模式、关键路径、估算首包毫秒数与 2000 ms 合同判定。
- `duplicate_sessions`：重复 `node_id/session_id` 记录的合并结果与去重统计。
- `control_plane_vs_user_plane` / `traffic_policy`：控制面与用户面分离原则、零流量策略与闸门执行点。

示例场景的当前报告包含 3 个会话、7 条规则异常、1 个黑名单会话和 10 个排序动作。

## 恢复顺序规则

1. 先处理不可用或发生重连/重启的 association：`ENSURE_ASSOCIATION`。
2. 对重启事件分类：
   - `REPLAYABLE`：普通 association 重连、重启计数器未变化，或明确 `state_preserved=true`；使用幂等方式重放缺失/过期规则。
   - `REBUILD_REQUIRED`：节点/PFCP 重启、重启计数器变化、`state_preserved=false`，或重启范围信息不足时按安全保守策略处理；生成 `REBUILD_SESSION`，通过完整 Session Establishment 重建 PDR/FAR/QER，再执行 `VERIFY_RULES`。
3. 普通部分失败按引用依赖排序：`QER` → `FAR` → `PDR`。
   - 旧版本 QER/FAR/PDR 分别生成 `UPDATE_QER`、`UPDATE_FAR`、`UPDATE_PDR`。
   - 未安装规则生成对应的 `INSTALL_*`。
   - 失败 PDR 的动作显式依赖其 QER/FAR 修复动作。
4. 清理期望集合之外的活动旧规则：`DELETE_OBSOLETE_RULE`。
5. 最后执行 `VERIFY_RULES`，核对版本、引用关系和旧 QER 是否消失。
6. 显式黑名单、恢复次数耗尽或规则图引用非法的会话生成 `QUARANTINE_SESSION`，要求人工介入，不自动重放规则。

重启分类支持事件或 association 中的 `restart_classification` / `recovery_mode` 显式覆盖：`replay`、`replayable`、`rebuild`、`rebuild_required` 等。

## 测试

测试使用标准库 `unittest`，覆盖：

- Session Establishment 整体成功但 PDR/FAR/QER 部分失败。
- 旧 QER 版本被识别为 `STALE_VERSION`，且 QER/FAR/PDR 恢复顺序满足依赖。
- 多次恢复失败的会话进入 `blacklist_sessions`。
- PFCP/节点重启生成 `REBUILD_SESSION`，不生成零散 `INSTALL_*`。
- 状态保留的重连被分类为 `REPLAYABLE` 并生成幂等重放计划。
- 信息不足的重启事件保守判定为必须重建。
- CLI 文件输出和 stdin JSON 输入。
- 重复 session 记录合并、规则/动作 ID 去重、输入不被修改且可重复分析。
- 流量闸门决策（PARTIAL/REBUILD/BLACKLIST 关闭、HEALTHY 开放）与 PDR/FAR/QER 转发流水线。
- 2 秒 SLA 关键路径计算、自定义时限/步长、黑名单不自动恢复。
- 三个验收场景的 32 条不变量与模拟器 CLI（`python3 -m pfcp_state.simulator`、`pfcp_state --simulate`）。

## 项目结构

```text
pfcp_state/
  __init__.py
  __main__.py
  models.py      # 状态常量和数据对象
  engine.py      # JSON 归一化、规则状态评估、重启分类、报告
  planner.py     # 依赖感知恢复顺序规划
  cli.py         # 命令行入口
  traffic.py     # 流量闸门决策、幂等 DataPlane、PDR/FAR/QER 转发模型
  sla.py          # 恢复关键路径与 2 秒首包 SLA 计算
  simulator.py    # 离线验收模拟器（部分响应/重复 session/节点重启）与 CLI
examples/
  pfcp_scenario.json
  pfcp_report.example.json
  pfcp_acceptance_scenario.json
tests/
  test_partial_response.py
  test_node_restart.py
  test_cli.py
  test_duplicate_session.py
  test_traffic_gate.py
  test_recovery_sla.py
  test_acceptance_sim.py
  test_simulator_cli.py
README.md
```

## 安全边界

该仓库是离线状态分析与计划生成工具，不包含 PFCP 编解码、网络连接、重试发送或设备控制逻辑。若后续需要对接真实核心网，应另行实现经过授权的 PFCP 客户端，并加入报文校验、幂等键、速率限制、回滚和人工审批机制。

`pfcp_state/simulator.py` 同样是纯本地的虚拟时钟模型：它在内存 `DataPlane`/`PacketPipeline` 上执行报告中的恢复动作并统计报文与时间，不打开任何 socket，也不向 UPF/SMF 发送报文。报告中的 `parameters.dry_run=true` 与 `network_access=false` 贯穿分析与模拟输出；流量闸门动作是应被受控运维系统执行的策略决策，而非本工具直接下发的设备命令。
