# cupslens — macOS 打印任务考古镜

零依赖 / 只读 / 单文件 CLI。回答一个问题：**这台 Mac 的打印后台，到底干过什么、留下了什么、还会留下什么。**

## 为什么需要它

- `cupsd` 在每一台 Mac 上常驻运行，但「打印服务活着」和「你打过印」是两回事
- `/var/log/cups` 的审计日志可能整卷不存在、可能空白、可能锁在 root 后面——三种状态三种含义
- `cupsd.conf` 谁改过？CUPS 自带出厂默认副本（`cupsd.conf.default`），逐条对一遍就知道
- `PreserveJobHistory` 走内建默认 Yes：只要打过印，任务历史默认留在机器上

## 快速开始

```sh
python3 cupslens.py report      # 全量体检（12 项裁决 + 退出码）
python3 cupslens.py selftest    # 离线不变量自测（30 项，不碰真机状态）
python3 cupslens.py demo        # 偏态数据演示（阈值逻辑）
```

退出码语义：`0` 后台干净 / `2` 有痕迹需处置 / `1` 探测异常。

## 子命令

| 命令 | 看什么 |
|------|--------|
| `queue` | 打印队列：目的地 / 默认打印机 / 活动+已完成任务（lpstat 双语解析） |
| `spool` | `/var/spool/cups` 任务卷宗考古（d/c/x 条目分类；无权限时给 sudo 口令） |
| `logs` | `/var/log/cups` 审计纸盘点（error/access/page log + 体积分档） |
| `conf` | `cupsd.conf` 关键指令核对 + **与出厂默认逐条 diff**（added/removed/changed） |
| `net` | cupsd 进程 / 631 端口 / 版本指纹 / Web UI 暴露面 |
| `browser` | PrintCenter 等浏览器侧最近打印痕迹 |
| `report` | 全量体检报告（裁决表 C-01~C-12） |
| `selftest` | 30 项不变量自测（合成数据离线跑） |
| `demo` | 阈值逻辑偏态演示 |

所有子命令支持 `--json`（report）输出机器可读格式。

## 12 项裁决

| 编号 | 内容 |
|------|------|
| C-01 | cupsd 进程活性（launchd 按需模式识别） |
| C-02 | CUPS 版本指纹 |
| C-03 | 打印机配置状态（「活着但空」是一等状态，不是错误） |
| C-04 | 调度器任务痕迹（活动/已完成队列） |
| C-05 | 审计日志三态：整卷缺失 / 空白 / 成堆（体积分档） |
| C-06 | spool 任务卷宗残留（d 条目=打印内容本身） |
| C-07 | PreserveJobHistory 生效值（默认 Yes=历史默认留下） |
| C-08 | MaxLogSize 轮转策略（默认 1MiB，深史天然被截断） |
| C-09 | cupsd.conf 可读性 |
| C-10 | 631 端口 / Web 管理界面暴露面 |
| C-11 | 浏览器侧打印痕迹 |
| C-12 | **cupsd.conf vs 出厂默认 diff**（安全指令差异升 ACT） |

## 不变量

1. **I1** cupsd 活着 ≠ 有打印机：「活着但空」是一等状态
2. **I2** 空日志目录 + 活着守护进程 =「历史冷」（NOTICE），与「坏了」两种裁决
3. **I3** 读到 ≠ 不存在：目录缺失与权限拒绝分别裁决
4. **I4** lpstat 输出 zh/en 双语解析
5. **I5** 裁决带稳定编号 C-xx；退出码 0/2/1 语义固定
6. **I6** 全部 subprocess 用固定 argv 列表，永不 sudo，永不 shell=True
7. **I7** 路径全部走 os.path，任何缺失/拒绝都不抛异常

## 设计边界

- **只读**：不删日志、不改配置、不杀进程——所有处置动作只给命令建议
- **不猜**：sudo 才能看的（spool 卷宗、root 日志）明说「锁在保险柜」，不假装看过
- **零依赖**：纯 Python 标准库，macOS 自带 python3 直接跑

## License

MIT
