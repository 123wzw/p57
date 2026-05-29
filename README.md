# Modbus TCP 日志分析后端系统

一个用于分析 Modbus TCP 设备日志的完整后端系统，支持二进制日志流解析、异常检测、时序数据存储、REST API 查询和可视化看板。

## 功能特性

### 核心功能
- **Modbus TCP 协议解析**: 解析功能码、寄存器地址、数据值，支持所有标准 Modbus 功能码
- **异常检测引擎**:
  - 连续3次读取超限寄存器 → 故障前兆
  - 写入只读寄存器 → 非法操作
  - 寄存器地址超出范围 → 异常
- **时序数据存储**: 使用 InfluxDB 存储所有事件数据
- **REST API**: 提供设备列表查询、事件按时间范围检索接口
- **可视化看板**: Grafana 实时监控面板
- **CLI 工具**: 批量导入历史 pcap 抓包文件

### 支持的 Modbus 功能码

| 功能码 | 名称 | 说明 |
|--------|------|------|
| 0x01 | READ_COILS | 读线圈 |
| 0x02 | READ_DISCRETE_INPUTS | 读离散输入 |
| 0x03 | READ_HOLDING_REGISTERS | 读保持寄存器 |
| 0x04 | READ_INPUT_REGISTERS | 读输入寄存器 |
| 0x05 | WRITE_SINGLE_COIL | 写单个线圈 |
| 0x06 | WRITE_SINGLE_REGISTER | 写单个寄存器 |
| 0x0F | WRITE_MULTIPLE_COILS | 写多个线圈 |
| 0x10 | WRITE_MULTIPLE_REGISTERS | 写多个寄存器 |
| 0x16 | MASK_WRITE_REGISTER | 掩码写寄存器 |
| 0x17 | READ_WRITE_MULTIPLE_REGISTERS | 读写多个寄存器 |
| 0x18 | READ_FIFO_QUEUE | 读 FIFO 队列 |

## 项目结构

```
p57/
├── modbus_analyzer/          # 核心分析模块
│   ├── __init__.py
│   ├── config.py             # 配置管理
│   ├── models.py             # 数据模型
│   ├── modbus_parser.py      # Modbus TCP 解析器
│   ├── anomaly_detector.py   # 异常检测引擎
│   └── influxdb_client.py    # InfluxDB 存储客户端
├── grafana/                   # Grafana 配置
│   ├── provisioning/
│   │   ├── datasources/
│   │   │   └── influxdb.yml
│   │   └── dashboards/
│   │       └── dashboard.yml
│   └── dashboards/
│       └── modbus-overview.json
├── main.py                    # REST API 服务 (FastAPI)
├── cli.py                     # 命令行工具
├── test_data_generator.py     # 测试数据生成器
├── requirements.txt           # Python 依赖
├── docker-compose.yml         # Docker 服务编排
├── .env                       # 环境变量
├── .env.example               # 环境变量示例
└── README.md                  # 本文件
```

## 快速开始

### 1. 启动基础设施 (InfluxDB + Grafana)

```bash
docker-compose up -d
```

这将启动：
- **InfluxDB**: http://localhost:8086 (admin/password123)
- **Grafana**: http://localhost:3000 (admin/admin)

### 2. 安装 Python 依赖

```bash
pip install -r requirements.txt
```

### 3. 启动 REST API 服务

```bash
python main.py
```

服务将在 http://localhost:8000 启动

API 文档: http://localhost:8000/docs

### 4. 生成测试数据 (可选)

```bash
python test_data_generator.py
```

这将模拟发送各种 Modbus TCP 数据包，包括正常操作和异常操作。

### 5. 查看 Grafana 看板

打开 http://localhost:3000，默认已经配置好 InfluxDB 数据源和 Modbus 监控看板。

## REST API 接口

### 健康检查
```bash
GET /health
GET /
```

### 设备管理
```bash
GET /api/devices          # 获取所有设备列表
```

### 事件查询
```bash
GET /api/events?start_time=2024-01-01T00:00:00&end_time=2024-12-31T23:59:59
    &device_id=PLC-001        # 可选: 设备ID过滤
    &anomaly_only=true        # 可选: 仅显示异常事件
    &function_code=3          # 可选: 功能码过滤
    &limit=100                # 可选: 返回数量限制
    &offset=0                 # 可选: 偏移量
```

### 数据接收

#### 接收二进制数据
```bash
POST /api/ingest?device_id=PLC-001
Content-Type: application/octet-stream

<原始二进制Modbus TCP数据>
```

#### 接收 Base64 编码数据
```bash
POST /api/ingest/base64?device_id=PLC-001

<Base64编码的Modbus TCP数据>
```

#### 批量接收
```bash
POST /api/ingest/batch?device_id=PLC-001
Content-Type: application/octet-stream

<多个拼接的二进制Modbus TCP数据包>
```

### 元数据查询
```bash
GET /api/anomaly-types     # 获取所有异常类型
GET /api/function-codes    # 获取所有Modbus功能码
```

## CLI 工具使用

### 导入 pcap 文件

```bash
# 导入单个文件
python cli.py import-pcap -i /path/to/capture.pcap -d PLC-001

# 导入目录下所有文件（递归）
python cli.py import-pcap -i /path/to/captures/ -d PLC-001 -r

# 仅解析不写入数据库
python cli.py import-pcap -i /path/to/capture.pcap -d PLC-001 --dry-run

# 显示详细信息
python cli.py import-pcap -i /path/to/capture.pcap -d PLC-001 -v
```

### 查询事件

```bash
# 表格格式
python cli.py query -s 2024-01-01T00:00:00 -e 2024-12-31T23:59:59

# 仅显示异常，JSON格式
python cli.py query -s 2024-01-01T00:00:00 -e 2024-12-31T23:59:59 -a -f json

# 按设备过滤，CSV格式
python cli.py query -s 2024-01-01T00:00:00 -e 2024-12-31T23:59:59 -d PLC-001 -f csv
```

### 查看设备列表

```bash
python cli.py devices
```

### 测试解析器

```bash
python cli.py test-parser
```

## 配置说明

环境变量 (`.env` 文件):

| 变量 | 默认值 | 说明 |
|------|--------|------|
| INFLUXDB_URL | http://localhost:8086 | InfluxDB 地址 |
| INFLUXDB_TOKEN | modbus-token-12345 | InfluxDB 访问令牌 |
| INFLUXDB_ORG | modbus-org | InfluxDB 组织名称 |
| INFLUXDB_BUCKET | modbus-data | InfluxDB 存储桶名称 |
| MAX_REGISTER_ADDRESS | 65535 | 最大有效寄存器地址 |
| CONSECUTIVE_READ_THRESHOLD | 3 | 连续读取超限寄存器触发异常的次数 |
| READ_ONLY_REGISTERS_START | 0 | 只读寄存器起始地址 |
| READ_ONLY_REGISTERS_END | 9999 | 只读寄存器结束地址 |
| API_HOST | 0.0.0.0 | API 服务监听地址 |
| API_PORT | 8000 | API 服务监听端口 |

## 异常检测规则

### 1. 写入只读寄存器 (WRITE_TO_READ_ONLY)
- **触发条件**: 写操作（功能码 0x05, 0x06, 0x0F, 0x10, 0x16, 0x17）的目标寄存器地址在只读范围内（默认 0-9999）
- **严重级别**: 高 - 非法操作

### 2. 连续读取超限寄存器 (CONSECUTIVE_READS_FAULT_PRECURSOR)
- **触发条件**: 连续3次（可配置）读取超过最大地址（默认 >65535）的同一个寄存器
- **严重级别**: 中 - 故障前兆，可能预示设备故障或网络攻击

### 3. 寄存器地址越界 (OUT_OF_RANGE_REGISTER)
- **触发条件**: 访问的寄存器地址超出有效范围（<0 或 >65535）
- **严重级别**: 低 - 单次异常

## Modbus TCP 数据格式

Modbus TCP 数据包由 MBAP 头 + PDU 组成:

```
|------------------- MBAP Header --------------------|--------- PDU ---------|
| Transaction ID | Protocol ID | Length | Unit ID | FC |     Data            |
|    2 bytes     |   2 bytes   | 2 bytes| 1 byte  |1B |     Variable        |
```

**示例 - 读取保持寄存器 (FC=03)**:
```
00 01 00 00 00 06 01 03 00 00 00 0A
|    |    |    |    |    |  |  |  |  |
|    |    |    |    |    |  |  |  +-- 读取10个寄存器
|    |    |    |    |    |  |  +----- 起始地址 0x0000
|    |    |    |    |    |  +-------- 功能码 0x03 (读保持寄存器)
|    |    |    |    |    +----------- 单元ID 0x01
|    |    |    |    +---------------- 长度 6 bytes
|    |    |    +--------------------- 协议ID 0x0000 (Modbus TCP)
|    +------------------------------ 事务ID 0x0001
+----------------------------------- 事务ID 0x0001
```

## 代码引用

- 配置模块: [config.py](file:///d:/标注项目/0524/p57/modbus_analyzer/config.py)
- 数据模型: [models.py](file:///d:/标注项目/0524/p57/modbus_analyzer/models.py)
- Modbus 解析器: [modbus_parser.py](file:///d:/标注项目/0524/p57/modbus_analyzer/modbus_parser.py#L1-L179)
- 异常检测器: [anomaly_detector.py](file:///d:/标注项目/0524/p57/modbus_analyzer/anomaly_detector.py#L1-L110)
- InfluxDB 客户端: [influxdb_client.py](file:///d:/标注项目/0524/p57/modbus_analyzer/influxdb_client.py#L1-L234)
- REST API: [main.py](file:///d:/标注项目/0524/p57/main.py#L1-L262)
- CLI 工具: [cli.py](file:///d:/标注项目/0524/p57/cli.py#L1-L367)
- Docker 编排: [docker-compose.yml](file:///d:/标注项目/0524/p57/docker-compose.yml)
- Grafana 看板: [modbus-overview.json](file:///d:/标注项目/0524/p57/grafana/dashboards/modbus-overview.json)

## License

MIT
