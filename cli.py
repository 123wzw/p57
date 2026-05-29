import click
import os
import glob
from datetime import datetime, timezone
from typing import List, Optional
from modbus_analyzer.config import settings
from modbus_analyzer.modbus_parser import ModbusParser
from modbus_analyzer.anomaly_detector import AnomalyDetector
from modbus_analyzer.influxdb_client import InfluxDBStorage
from modbus_analyzer.models import ModbusEvent, AnomalyType

try:
    from scapy.all import rdpcap, TCP, IP, Raw
except ImportError:
    click.echo("Error: scapy is not installed. Please install it with: pip install scapy")
    exit(1)


@click.group()
def cli():
    """Modbus TCP日志分析工具 - CLI"""
    pass


@cli.command()
@click.option("--input", "-i", "input_path", required=True, type=click.Path(exists=True), help="pcap文件或目录路径")
@click.option("--device-id", "-d", default="pcap-import", help="设备ID")
@click.option("--port", "-p", default=502, type=int, help="Modbus TCP端口 (默认: 502)")
@click.option("--recursive", "-r", is_flag=True, help="递归搜索子目录")
@click.option("--dry-run", "-n", is_flag=True, help="仅解析不写入数据库")
@click.option("--verbose", "-v", is_flag=True, help="显示详细信息")
def import_pcap(input_path, device_id, port, recursive, dry_run, verbose):
    """批量导入pcap抓包文件"""
    parser = ModbusParser()
    detector = AnomalyDetector()
    storage = None if dry_run else InfluxDBStorage()

    pcap_files = _find_pcap_files(input_path, recursive)

    if not pcap_files:
        click.echo(f"No pcap files found in: {input_path}")
        return

    click.echo(f"Found {len(pcap_files)} pcap file(s)")

    total_events = 0
    total_anomalies = 0
    failed_files = []

    with click.progressbar(pcap_files, label="Processing pcap files") as files:
        for pcap_file in files:
            try:
                events, anomalies = _process_pcap_file(
                    pcap_file, parser, detector, device_id, port, verbose
                )
                total_events += len(events)
                total_anomalies += anomalies

                if events and not dry_run:
                    storage.write_events(events)

                if verbose:
                    click.echo(f"  {pcap_file}: {len(events)} events, {anomalies} anomalies")

            except Exception as e:
                failed_files.append((pcap_file, str(e)))
                if verbose:
                    click.echo(f"  {pcap_file}: FAILED - {str(e)}", err=True)

    click.echo("\n" + "=" * 50)
    click.echo(f"Total files processed: {len(pcap_files)}")
    click.echo(f"Total events imported: {total_events}")
    click.echo(f"Total anomalies detected: {total_anomalies}")

    if failed_files:
        click.echo(f"\nFailed files ({len(failed_files)}):", err=True)
        for pcap_file, error in failed_files:
            click.echo(f"  - {pcap_file}: {error}", err=True)

    if not dry_run and storage:
        storage.close()


def _find_pcap_files(input_path: str, recursive: bool) -> List[str]:
    if os.path.isfile(input_path):
        return [input_path]

    if os.path.isdir(input_path):
        pattern = "**/*.pcap" if recursive else "*.pcap"
        files = glob.glob(os.path.join(input_path, pattern), recursive=recursive)
        files += glob.glob(os.path.join(input_path, pattern + "ng"), recursive=recursive)
        return sorted(files)

    return []


def _process_pcap_file(
    pcap_file: str,
    parser: ModbusParser,
    detector: AnomalyDetector,
    device_id: str,
    modbus_port: int,
    verbose: bool,
) -> tuple[List[ModbusEvent], int]:
    packets = rdpcap(pcap_file)
    events: List[ModbusEvent] = []
    anomalies = 0

    for packet in packets:
        try:
            if not packet.haslayer(TCP):
                continue

            tcp = packet[TCP]
            if tcp.dport != modbus_port and tcp.sport != modbus_port:
                continue

            if not packet.haslayer(Raw):
                continue

            raw_data = bytes(packet[Raw].load)
            if len(raw_data) < 8:
                continue

            source_ip = packet[IP].src if packet.haslayer(IP) else None
            dest_ip = packet[IP].dst if packet.haslayer(IP) else None
            source_port = tcp.sport
            dest_port = tcp.dport

            timestamp = datetime.fromtimestamp(float(packet.time), tz=timezone.utc)

            offset = 0
            total_len = len(raw_data)

            while offset < total_len:
                if total_len - offset < ModbusParser.MBAP_HEADER_LENGTH + 1:
                    break

                try:
                    mbap = parser.parse_mbap_header(raw_data[offset:])
                    if mbap is None:
                        break

                    transaction_id, protocol_id, length, unit_id = mbap
                    packet_len = ModbusParser.MBAP_HEADER_LENGTH + length

                    if offset + packet_len > total_len:
                        break

                    packet_data = raw_data[offset:offset + packet_len]

                    event = parser.parse(
                        data=packet_data,
                        device_id=device_id,
                        source_ip=source_ip,
                        source_port=source_port,
                        dest_ip=dest_ip,
                        dest_port=dest_port,
                        timestamp=timestamp,
                    )

                    if event:
                        event = detector.detect(event, packet_data)
                        events.append(event)
                        if event.anomaly_type != AnomalyType.NONE:
                            anomalies += 1

                    offset += packet_len
                except Exception:
                    offset += 1

        except Exception:
            continue

    return events, anomalies


@cli.command()
@click.option("--start", "-s", "start_time", required=True, help="开始时间 (ISO格式)")
@click.option("--end", "-e", "end_time", required=True, help="结束时间 (ISO格式)")
@click.option("--device-id", "-d", default=None, help="设备ID过滤")
@click.option("--anomaly-only", "-a", is_flag=True, help="仅显示异常事件")
@click.option("--limit", "-l", default=100, type=int, help="返回数量限制")
@click.option("--format", "-f", "output_format", default="table", type=click.Choice(["table", "json", "csv"]), help="输出格式")
def query(start_time, end_time, device_id, anomaly_only, limit, output_format):
    """按时间范围查询事件"""
    from modbus_analyzer.models import EventQuery

    try:
        start_dt = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
        end_dt = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
    except ValueError as e:
        click.echo(f"Error: Invalid datetime format - {e}", err=True)
        return

    storage = InfluxDBStorage()

    query_obj = EventQuery(
        device_id=device_id,
        start_time=start_dt,
        end_time=end_dt,
        anomaly_only=anomaly_only,
        limit=limit,
    )

    try:
        result = storage.query_events(query_obj)
        _display_events(result, output_format)
    except Exception as e:
        click.echo(f"Error querying events: {e}", err=True)
    finally:
        storage.close()


def _display_events(result, output_format: str):
    if output_format == "json":
        import json
        data = {
            "total": result.total,
            "events": [
                {
                    "timestamp": e.timestamp.isoformat(),
                    "device_id": e.device_id,
                    "function_code": e.function_code,
                    "function_name": e.function_name,
                    "register_address": e.register_address,
                    "anomaly_type": e.anomaly_type.value,
                    "anomaly_details": e.anomaly_details,
                }
                for e in result.events
            ]
        }
        click.echo(json.dumps(data, indent=2, ensure_ascii=False))

    elif output_format == "csv":
        import csv
        import sys
        writer = csv.writer(sys.stdout)
        writer.writerow([
            "Timestamp", "Device ID", "Function Code", "Function Name",
            "Register Address", "Anomaly Type", "Anomaly Details"
        ])
        for e in result.events:
            writer.writerow([
                e.timestamp.isoformat(),
                e.device_id,
                e.function_code,
                e.function_name,
                e.register_address or "",
                e.anomaly_type.value,
                e.anomaly_details or "",
            ])

    else:
        click.echo(f"\nTotal events: {result.total}")
        click.echo(f"Showing: {len(result.events)} events\n")
        click.echo("-" * 100)
        click.echo(f"{'Timestamp':<25} {'Device':<15} {'FC':<4} {'Function':<30} {'Reg':<8} {'Anomaly'}")
        click.echo("-" * 100)
        for e in result.events:
            anomaly_str = e.anomaly_type.value if e.anomaly_type != AnomalyType.NONE else ""
            click.echo(
                f"{e.timestamp.strftime('%Y-%m-%d %H:%M:%S'):<25} "
                f"{e.device_id:<15} "
                f"{e.function_code:<4} "
                f"{e.function_name:<30} "
                f"{str(e.register_address or '-'):<8} "
                f"{anomaly_str}"
            )
        click.echo("-" * 100)


@cli.command()
def devices():
    """列出所有设备"""
    storage = InfluxDBStorage()

    try:
        result = storage.get_devices()
        if not result.devices:
            click.echo("No devices found.")
            return

        click.echo(f"\nFound {len(result.devices)} device(s):\n")
        click.echo("-" * 120)
        click.echo(f"{'Device ID':<20} {'First Seen':<25} {'Last Seen':<25} {'Events':<10} {'Anomalies':<10} {'Source IP'}")
        click.echo("-" * 120)
        for d in result.devices:
            click.echo(
                f"{d.device_id:<20} "
                f"{d.first_seen.strftime('%Y-%m-%d %H:%M:%S'):<25} "
                f"{d.last_seen.strftime('%Y-%m-%d %H:%M:%S'):<25} "
                f"{d.event_count:<10} "
                f"{d.anomaly_count:<10} "
                f"{d.source_ip or '-'}"
            )
        click.echo("-" * 120)

    except Exception as e:
        click.echo(f"Error: {e}", err=True)
    finally:
        storage.close()


@cli.command()
def test_parser():
    """测试Modbus TCP解析器"""
    parser = ModbusParser()

    test_cases = [
        {
            "name": "Read Holding Registers (FC=03)",
            "data": bytes.fromhex("00010000000601030000000A"),
            "expected": {"function_code": 3, "register_address": 0, "register_count": 10},
        },
        {
            "name": "Write Single Register (FC=06)",
            "data": bytes.fromhex("000200000006010600641388"),
            "expected": {"function_code": 6, "register_address": 100, "data_values": [5000]},
        },
        {
            "name": "Write Multiple Registers (FC=16)",
            "data": bytes.fromhex("00030000000B0110000A00020400C801F4"),
            "expected": {"function_code": 0x10, "register_address": 10, "register_count": 2, "data_values": [200, 500]},
        },
    ]

    click.echo("Testing Modbus TCP Parser...\n")

    passed = 0
    failed = 0

    for tc in test_cases:
        click.echo(f"Test: {tc['name']}")
        click.echo(f"  Data: {tc['data'].hex()}")

        event = parser.parse(tc["data"], "test-device")
        if event is None:
            click.echo("  Result: FAILED - could not parse")
            failed += 1
            continue

        ok = True
        for key, expected in tc["expected"].items():
            actual = getattr(event, key)
            if actual != expected:
                click.echo(f"  Result: FAILED - {key}: expected {expected}, got {actual}")
                ok = False
                break

        if ok:
            click.echo(f"  Result: PASSED")
            click.echo(f"    Function: {event.function_name}")
            click.echo(f"    Register: {event.register_address}")
            click.echo(f"    Values: {event.data_values}")
            passed += 1
        else:
            failed += 1

        click.echo()

    click.echo(f"Results: {passed} passed, {failed} failed")


@cli.command()
@click.option("--device-id", "-d", required=True, help="设备ID")
@click.option("--date", default=None, help="日期 (YYYY-MM-DD), 默认为昨天")
@click.option("--verbose", "-v", is_flag=True, help="显示详细信息")
def health_calculate(device_id, date, verbose):
    """计算指定设备的每日健康度评分"""
    from modbus_analyzer.health_scorer import HealthScorer

    storage = InfluxDBStorage()
    scorer = HealthScorer()

    try:
        if date is None:
            from datetime import timedelta
            yesterday = datetime.now() - timedelta(days=1)
            date = yesterday.strftime("%Y-%m-%d")

        click.echo(f"Calculating health score for device: {device_id}")
        click.echo(f"Date: {date}")

        events = storage.get_device_events_for_date(device_id, date)
        if not events:
            click.echo(f"No events found for device {device_id} on {date}")
            return

        click.echo(f"Found {len(events)} events")

        score = scorer.calculate_daily_score(device_id, date, events)

        previous_score = storage.get_latest_health_score(device_id)
        alerts = scorer.check_alerts(score, previous_score)

        storage.write_health_score(score)
        if alerts:
            storage.write_health_alerts(alerts)

        click.echo(f"\nHealth Score: {score.overall_score:.1f} ({score.health_level.value})")
        if verbose:
            click.echo(f"  Communication Success Rate: {score.communication_success_rate:.1f}% (score: {score.communication_score:.1f})")
            click.echo(f"  Response Time Score: {score.response_time_score:.1f}")
            click.echo(f"  Anomaly Rate: {score.anomaly_rate:.1f}% (score: {score.anomaly_score:.1f})")
            click.echo(f"  Total Requests: {score.total_requests}")
            click.echo(f"  Total Responses: {score.total_responses}")
            click.echo(f"  Anomaly Count: {score.anomaly_count}")

        if alerts:
            click.echo(f"\nGenerated {len(alerts)} alert(s):")
            for alert in alerts:
                click.echo(f"  [{alert.severity.upper()}] {alert.alert_type.value}: {alert.message}")
        else:
            click.echo("\nNo alerts generated")

    except Exception as e:
        click.echo(f"Error: {e}", err=True)
    finally:
        storage.close()


@cli.command()
@click.option("--date", default=None, help="日期 (YYYY-MM-DD), 默认为昨天")
@click.option("--verbose", "-v", is_flag=True, help="显示详细信息")
def health_calculate_all(date, verbose):
    """批量计算所有设备的每日健康度评分"""
    from modbus_analyzer.health_scorer import HealthScorer

    storage = InfluxDBStorage()
    scorer = HealthScorer()

    try:
        if date is None:
            from datetime import timedelta
            yesterday = datetime.now() - timedelta(days=1)
            date = yesterday.strftime("%Y-%m-%d")

        click.echo(f"Calculating health scores for all devices on {date}")

        devices_response = storage.get_devices()
        if not devices_response.devices:
            click.echo("No devices found")
            return

        click.echo(f"Found {len(devices_response.devices)} devices")

        results = []
        for device in devices_response.devices:
            try:
                events = storage.get_device_events_for_date(device.device_id, date)
                if events:
                    score = scorer.calculate_daily_score(device.device_id, date, events)
                    previous_score = storage.get_latest_health_score(device.device_id)
                    alerts = scorer.check_alerts(score, previous_score)
                    storage.write_health_score(score)
                    if alerts:
                        storage.write_health_alerts(alerts)
                    results.append({
                        "device_id": device.device_id,
                        "score": score.overall_score,
                        "level": score.health_level.value,
                        "alerts": len(alerts),
                    })
                    if verbose:
                        click.echo(f"  {device.device_id}: {score.overall_score:.1f} ({score.health_level.value}) - {len(alerts)} alerts")
                else:
                    if verbose:
                        click.echo(f"  {device.device_id}: No events found")
            except Exception as e:
                if verbose:
                    click.echo(f"  {device.device_id}: Error - {e}")

        click.echo(f"\nResults: {len(results)} device(s) calculated")
        if results:
            click.echo("\nSummary:")
            for r in results:
                emoji = {
                    "excellent": "🟢",
                    "good": "🟢",
                    "fair": "🟡",
                    "poor": "🟠",
                    "critical": "🔴",
                }.get(r["level"], "⚪")
                click.echo(f"  {emoji} {r['device_id']}: {r['score']:.1f} ({r['level']}) - {r['alerts']} alerts")

    except Exception as e:
        click.echo(f"Error: {e}", err=True)
    finally:
        storage.close()


@cli.command()
@click.option("--device-id", "-d", default=None, help="设备ID过滤")
@click.option("--start-date", default=None, help="开始日期 (YYYY-MM-DD)")
@click.option("--end-date", default=None, help="结束日期 (YYYY-MM-DD)")
@click.option("--limit", "-l", default=30, type=int, help="返回数量限制")
def health_scores(device_id, start_date, end_date, limit):
    """查询设备健康度评分历史"""
    from modbus_analyzer.models import HealthQuery

    storage = InfluxDBStorage()

    try:
        query = HealthQuery(
            device_id=device_id,
            start_date=start_date,
            end_date=end_date,
            limit=limit,
        )
        response = storage.query_health_scores(query)

        if not response.scores:
            click.echo("No health scores found")
            return

        click.echo(f"Found {response.total} health score(s):")
        click.echo(f"{'Date':<12} {'Device':<20} {'Score':<8} {'Level':<12} {'Comm%':<8} {'Anom%':<8}")
        click.echo("-" * 80)

        for score in response.scores:
            click.echo(
                f"{score.date:<12} {score.device_id:<20} "
                f"{score.overall_score:<8.1f} {score.health_level.value:<12} "
                f"{score.communication_success_rate:<8.1f} {score.anomaly_rate:<8.1f}"
            )

    except Exception as e:
        click.echo(f"Error: {e}", err=True)
    finally:
        storage.close()


@cli.command()
@click.option("--device-id", "-d", required=True, help="设备ID")
def health_latest(device_id):
    """获取指定设备最新健康度评分"""
    storage = InfluxDBStorage()

    try:
        score = storage.get_latest_health_score(device_id)
        if score is None:
            click.echo(f"No health score found for device {device_id}")
            return

        emoji = {
            "excellent": "🟢",
            "good": "🟢",
            "fair": "🟡",
            "poor": "🟠",
            "critical": "🔴",
        }.get(score.health_level.value, "⚪")

        click.echo(f"\n{emoji} Device: {score.device_id}")
        click.echo(f"Date: {score.date}")
        click.echo(f"Health Score: {score.overall_score:.1f} ({score.health_level.value})")
        click.echo(f"Communication Success Rate: {score.communication_success_rate:.1f}%")
        click.echo(f"Response Time Score: {score.response_time_score:.1f}")
        click.echo(f"Anomaly Rate: {score.anomaly_rate:.1f}% ({score.anomaly_count} anomalies)")
        click.echo(f"Total Requests: {score.total_requests}")
        click.echo(f"Total Responses: {score.total_responses}")

    except Exception as e:
        click.echo(f"Error: {e}", err=True)
    finally:
        storage.close()


@cli.command()
def health_status():
    """获取所有设备的当前健康状态"""
    storage = InfluxDBStorage()

    try:
        statuses = storage.get_device_health_statuses()

        if not statuses:
            click.echo("No devices found")
            return

        click.echo(f"{'Device':<20} {'Score':<8} {'Level':<12} {'Trend':<12} {'Alerts':<8} {'Last Updated'}")
        click.echo("-" * 90)

        for status in statuses:
            emoji = {
                "excellent": "🟢",
                "good": "🟢",
                "fair": "🟡",
                "poor": "🟠",
                "critical": "🔴",
            }.get(status.current_health_level.value, "⚪")

            trend_emoji = {
                "improving": "📈",
                "stable": "➡️",
                "declining": "📉",
            }.get(status.trend, "➡️")

            click.echo(
                f"{emoji} {status.device_id:<18} {status.current_health_score:<8.1f} "
                f"{status.current_health_level.value:<12} {trend_emoji} {status.trend:<10} "
                f"{status.active_alerts:<8} {status.last_updated.strftime('%Y-%m-%d %H:%M:%S')}"
            )

    except Exception as e:
        click.echo(f"Error: {e}", err=True)
    finally:
        storage.close()


@cli.command()
@click.option("--device-id", "-d", default=None, help="设备ID过滤")
@click.option("--limit", "-l", default=50, type=int, help="返回数量限制")
@click.option("--acknowledged", default=None, help="是否已确认 (true/false)")
def health_alerts(device_id, limit, acknowledged):
    """查询健康度告警"""
    from modbus_analyzer.models import AlertQuery

    storage = InfluxDBStorage()

    try:
        ack = None
        if acknowledged is not None:
            ack = acknowledged.lower() == "true"

        query = AlertQuery(
            device_id=device_id,
            acknowledged=ack,
            limit=limit,
        )
        response = storage.query_alerts(query)

        if not response.alerts:
            click.echo("No alerts found")
            return

        click.echo(f"Found {response.total} alert(s):")
        click.echo(f"{'Time':<20} {'Device':<20} {'Type':<20} {'Severity':<10} {'Message'}")
        click.echo("-" * 100)

        for alert in response.alerts:
            severity_color = {
                "critical": "🔴",
                "high": "🟠",
                "warning": "🟡",
                "info": "🔵",
            }.get(alert.severity, "⚪")

            click.echo(
                f"{alert.timestamp.strftime('%Y-%m-%d %H:%M:%S'):<20} "
                f"{alert.device_id:<20} {alert.alert_type.value:<20} "
                f"{severity_color} {alert.severity:<8} {alert.message}"
            )

    except Exception as e:
        click.echo(f"Error: {e}", err=True)
    finally:
        storage.close()


if __name__ == "__main__":
    cli()
