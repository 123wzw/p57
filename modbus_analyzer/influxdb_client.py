from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Tuple
from collections import defaultdict
from influxdb_client import InfluxDBClient, Point, WriteOptions
from influxdb_client.client.write_api import SYNCHRONOUS
from influxdb_client.client.query_api import QueryApi
from .config import settings
from .models import (
    ModbusEvent,
    Device,
    EventQuery,
    EventResponse,
    DeviceResponse,
    AnomalyType,
    HealthScore,
    HealthAlert,
    HealthLevel,
    AlertType,
    HealthQuery,
    HealthResponse,
    AlertQuery,
    AlertResponse,
    DeviceHealthStatus,
)


class InfluxDBStorage:
    def __init__(self):
        self.client = InfluxDBClient(
            url=settings.INFLUXDB_URL,
            token=settings.INFLUXDB_TOKEN,
            org=settings.INFLUXDB_ORG,
        )
        self.bucket = settings.INFLUXDB_BUCKET
        self.org = settings.INFLUXDB_ORG
        self.write_api = self.client.write_api(write_options=SYNCHRONOUS)
        self.query_api = self.client.query_api()
        self._ensure_bucket_exists()

    def _ensure_bucket_exists(self):
        try:
            buckets_api = self.client.buckets_api()
            bucket = buckets_api.find_bucket_by_name(self.bucket)
            if bucket is None:
                buckets_api.create_bucket(bucket_name=self.bucket, org=self.org)
        except Exception:
            pass

    def _event_to_point(self, event: ModbusEvent) -> Point:
        point = (
            Point("modbus_event")
            .tag("device_id", event.device_id)
            .tag("unit_id", str(event.unit_id))
            .tag("function_code", str(event.function_code))
            .tag("function_name", event.function_name)
            .tag("anomaly_type", event.anomaly_type.value)
            .field("transaction_id", event.transaction_id)
            .field("protocol_id", event.protocol_id)
            .field("raw_data", event.raw_data)
            .time(event.timestamp.replace(tzinfo=timezone.utc))
        )

        if event.source_ip:
            point = point.tag("source_ip", event.source_ip)
        if event.source_port:
            point = point.tag("source_port", str(event.source_port))
        if event.dest_ip:
            point = point.tag("dest_ip", event.dest_ip)
        if event.dest_port:
            point = point.tag("dest_port", str(event.dest_port))

        if event.register_address is not None:
            point = point.field("register_address", event.register_address)
        if event.register_count is not None:
            point = point.field("register_count", event.register_count)
        if event.data_values:
            point = point.field("data_values", ",".join(map(str, event.data_values)))
            if len(event.data_values) > 0:
                point = point.field("data_value_0", event.data_values[0])
            if len(event.data_values) > 1:
                point = point.field("data_value_1", event.data_values[1])
        if event.anomaly_details:
            point = point.field("anomaly_details", event.anomaly_details)

        return point

    def write_event(self, event: ModbusEvent) -> None:
        point = self._event_to_point(event)
        self.write_api.write(bucket=self.bucket, org=self.org, record=point)

    def write_events(self, events: List[ModbusEvent]) -> None:
        points = [self._event_to_point(event) for event in events]
        if points:
            self.write_api.write(bucket=self.bucket, org=self.org, record=points)

    def _parse_record_to_event(self, record) -> ModbusEvent:
        values = record.values
        data_values_str = values.get("data_values")
        data_values = None
        if data_values_str:
            try:
                data_values = [int(v) for v in data_values_str.split(",") if v]
            except (ValueError, AttributeError):
                data_values = None

        return ModbusEvent(
            timestamp=record.get_time(),
            device_id=values.get("device_id", ""),
            source_ip=values.get("source_ip"),
            source_port=int(values.get("source_port")) if values.get("source_port") else None,
            dest_ip=values.get("dest_ip"),
            dest_port=int(values.get("dest_port")) if values.get("dest_port") else None,
            transaction_id=int(values.get("transaction_id", 0)),
            protocol_id=int(values.get("protocol_id", 0)),
            unit_id=int(values.get("unit_id", 0)),
            function_code=int(values.get("function_code", 0)),
            function_name=values.get("function_name", ""),
            register_address=int(values.get("register_address")) if values.get("register_address") is not None else None,
            register_count=int(values.get("register_count")) if values.get("register_count") is not None else None,
            data_values=data_values,
            raw_data=values.get("raw_data", ""),
            anomaly_type=AnomalyType(values.get("anomaly_type", "none")),
            anomaly_details=values.get("anomaly_details"),
        )

    def query_events(self, query: EventQuery) -> EventResponse:
        start_time = query.start_time.strftime("%Y-%m-%dT%H:%M:%SZ")
        end_time = query.end_time.strftime("%Y-%m-%dT%H:%M:%SZ")

        flux_query = f'''
        from(bucket: "{self.bucket}")
          |> range(start: {start_time}, stop: {end_time})
          |> filter(fn: (r) => r._measurement == "modbus_event")
        '''

        if query.device_id:
            flux_query += f'  |> filter(fn: (r) => r.device_id == "{query.device_id}")\n'

        if query.anomaly_only:
            flux_query += '  |> filter(fn: (r) => r.anomaly_type != "none")\n'

        if query.function_code is not None:
            flux_query += f'  |> filter(fn: (r) => r.function_code == "{query.function_code}")\n'

        count_query = flux_query + '  |> count()\n'
        flux_query += f'''
          |> pivot(rowKey: ["_time"], columnKey: ["_field"], valueColumn: "_value")
          |> sort(columns: ["_time"], desc: true)
          |> limit(n: {query.limit}, offset: {query.offset})
        '''

        total = 0
        try:
            count_result = self.query_api.query(count_query, org=self.org)
            for table in count_result:
                for record in table.records:
                    if record.get_field() == "transaction_id":
                        total = int(record.get_value())
                        break
        except Exception:
            pass

        events: List[ModbusEvent] = []
        try:
            result = self.query_api.query(flux_query, org=self.org)
            for table in result:
                for record in table.records:
                    event = self._parse_record_to_event(record)
                    events.append(event)
        except Exception:
            pass

        return EventResponse(total=total, events=events)

    def get_devices(self) -> DeviceResponse:
        flux_query = f'''
        from(bucket: "{self.bucket}")
          |> range(start: -365d)
          |> filter(fn: (r) => r._measurement == "modbus_event")
          |> keep(columns: ["_time", "device_id", "source_ip", "anomaly_type", "transaction_id"])
          |> pivot(rowKey: ["_time"], columnKey: ["_field"], valueColumn: "_value")
          |> group(columns: ["device_id"])
          |> sort(columns: ["_time"], desc: false)
        '''

        devices: List[Device] = []
        try:
            result = self.query_api.query(flux_query, org=self.org)
            device_data: dict[str, dict] = {}

            for table in result:
                for record in table.records:
                    values = record.values
                    device_id = values.get("device_id")
                    if not device_id:
                        continue

                    if device_id not in device_data:
                        device_data[device_id] = {
                            "first_seen": record.get_time(),
                            "last_seen": record.get_time(),
                            "event_count": 0,
                            "anomaly_count": 0,
                            "source_ip": values.get("source_ip"),
                        }

                    dd = device_data[device_id]
                    dd["last_seen"] = record.get_time()
                    dd["event_count"] += 1
                    if values.get("anomaly_type") != "none":
                        dd["anomaly_count"] += 1
                    if not dd["source_ip"] and values.get("source_ip"):
                        dd["source_ip"] = values.get("source_ip")

            for device_id, dd in device_data.items():
                devices.append(Device(
                    device_id=device_id,
                    first_seen=dd["first_seen"],
                    last_seen=dd["last_seen"],
                    event_count=dd["event_count"],
                    anomaly_count=dd["anomaly_count"],
                    source_ip=dd["source_ip"],
                ))

        except Exception:
            pass

        return DeviceResponse(devices=devices)

    def delete_events(self, device_id: Optional[str] = None,
                      start_time: Optional[datetime] = None,
                      end_time: Optional[datetime] = None) -> None:
        delete_api = self.client.delete_api()
        start = start_time or datetime(1970, 1, 1, tzinfo=timezone.utc)
        stop = end_time or datetime(2100, 1, 1, tzinfo=timezone.utc)

        predicate = '_measurement="modbus_event"'
        if device_id:
            predicate += f' AND device_id="{device_id}"'

        delete_api.delete(
            start=start,
            stop=stop,
            predicate=predicate,
            bucket=self.bucket,
            org=self.org,
        )

    def write_health_score(self, score: HealthScore) -> None:
        point = (
            Point("health_score")
            .tag("device_id", score.device_id)
            .tag("date", score.date)
            .tag("health_level", score.health_level.value)
            .field("overall_score", score.overall_score)
            .field("communication_success_rate", score.communication_success_rate)
            .field("communication_score", score.communication_score)
            .field("response_time_score", score.response_time_score)
            .field("anomaly_count", score.anomaly_count)
            .field("anomaly_rate", score.anomaly_rate)
            .field("anomaly_score", score.anomaly_score)
            .field("total_requests", score.total_requests)
            .field("total_responses", score.total_responses)
            .time(score.timestamp)
        )
        if score.avg_response_time_ms is not None:
            point = point.field("avg_response_time_ms", score.avg_response_time_ms)
        self.write_api.write(bucket=self.bucket, org=self.org, record=point)

    def write_health_scores(self, scores: List[HealthScore]) -> None:
        points = []
        for score in scores:
            point = (
                Point("health_score")
                .tag("device_id", score.device_id)
                .tag("date", score.date)
                .tag("health_level", score.health_level.value)
                .field("overall_score", score.overall_score)
                .field("communication_success_rate", score.communication_success_rate)
                .field("communication_score", score.communication_score)
                .field("response_time_score", score.response_time_score)
                .field("anomaly_count", score.anomaly_count)
                .field("anomaly_rate", score.anomaly_rate)
                .field("anomaly_score", score.anomaly_score)
                .field("total_requests", score.total_requests)
                .field("total_responses", score.total_responses)
                .time(score.timestamp)
            )
            if score.avg_response_time_ms is not None:
                point = point.field("avg_response_time_ms", score.avg_response_time_ms)
            points.append(point)
        if points:
            self.write_api.write(bucket=self.bucket, org=self.org, record=points)

    def query_health_scores(self, query: HealthQuery) -> HealthResponse:
        start_date = query.start_date or "1970-01-01"
        end_date = query.end_date or "2100-12-31"

        flux_query = f'''
        from(bucket: "{self.bucket}")
          |> range(start: {start_date}T00:00:00Z, stop: {end_date}T23:59:59Z)
          |> filter(fn: (r) => r._measurement == "health_score")
        '''

        if query.device_id:
            flux_query += f'  |> filter(fn: (r) => r.device_id == "{query.device_id}")\n'

        flux_query += f'''
          |> pivot(rowKey: ["_time"], columnKey: ["_field"], valueColumn: "_value")
          |> sort(columns: ["_time"], desc: true)
          |> limit(n: {query.limit})
        '''

        scores: List[HealthScore] = []
        try:
            result = self.query_api.query(flux_query, org=self.org)
            for table in result:
                for record in table.records:
                    values = record.values
                    score = HealthScore(
                        timestamp=record.get_time(),
                        device_id=values.get("device_id", ""),
                        date=values.get("date", ""),
                        overall_score=float(values.get("overall_score", 0)),
                        health_level=HealthLevel(values.get("health_level", "fair")),
                        communication_success_rate=float(values.get("communication_success_rate", 0)),
                        communication_score=float(values.get("communication_score", 0)),
                        avg_response_time_ms=float(values.get("avg_response_time_ms")) if values.get("avg_response_time_ms") else None,
                        response_time_score=float(values.get("response_time_score", 0)),
                        anomaly_count=int(values.get("anomaly_count", 0)),
                        anomaly_rate=float(values.get("anomaly_rate", 0)),
                        anomaly_score=float(values.get("anomaly_score", 0)),
                        total_requests=int(values.get("total_requests", 0)),
                        total_responses=int(values.get("total_responses", 0)),
                    )
                    scores.append(score)
        except Exception:
            pass

        return HealthResponse(scores=scores, total=len(scores))

    def get_latest_health_score(self, device_id: str) -> Optional[HealthScore]:
        query = HealthQuery(device_id=device_id, limit=1)
        response = self.query_health_scores(query)
        if response.scores:
            return response.scores[0]
        return None

    def get_device_health_statuses(self) -> List[DeviceHealthStatus]:
        from .health_scorer import HealthScorer

        flux_query = f'''
        from(bucket: "{self.bucket}")
          |> range(start: -30d)
          |> filter(fn: (r) => r._measurement == "health_score")
          |> pivot(rowKey: ["_time"], columnKey: ["_field"], valueColumn: "_value")
          |> group(columns: ["device_id"])
          |> sort(columns: ["_time"], desc: true)
        '''

        scorer = HealthScorer()
        statuses: List[DeviceHealthStatus] = []
        device_scores: Dict[str, List[HealthScore]] = defaultdict(list)

        try:
            result = self.query_api.query(flux_query, org=self.org)
            for table in result:
                for record in table.records:
                    values = record.values
                    device_id = values.get("device_id", "")
                    if not device_id:
                        continue
                    score = HealthScore(
                        timestamp=record.get_time(),
                        device_id=device_id,
                        date=values.get("date", ""),
                        overall_score=float(values.get("overall_score", 0)),
                        health_level=HealthLevel(values.get("health_level", "fair")),
                        communication_success_rate=float(values.get("communication_success_rate", 0)),
                        communication_score=float(values.get("communication_score", 0)),
                        response_time_score=float(values.get("response_time_score", 0)),
                        anomaly_count=int(values.get("anomaly_count", 0)),
                        anomaly_rate=float(values.get("anomaly_rate", 0)),
                        anomaly_score=float(values.get("anomaly_score", 0)),
                        total_requests=int(values.get("total_requests", 0)),
                        total_responses=int(values.get("total_responses", 0)),
                    )
                    device_scores[device_id].append(score)
        except Exception:
            pass

        for device_id, scores in device_scores.items():
            if scores:
                latest = scores[0]
                trend = scorer.calculate_health_trend(scores)
                active_alerts = self.get_active_alert_count(device_id)
                statuses.append(
                    DeviceHealthStatus(
                        device_id=device_id,
                        current_health_score=latest.overall_score,
                        current_health_level=latest.health_level,
                        last_updated=latest.timestamp,
                        trend=trend,
                        active_alerts=active_alerts,
                    )
                )

        return statuses

    def write_health_alert(self, alert: HealthAlert) -> None:
        point = (
            Point("health_alert")
            .tag("device_id", alert.device_id)
            .tag("alert_type", alert.alert_type.value)
            .tag("severity", alert.severity)
            .tag("acknowledged", str(alert.acknowledged).lower())
            .field("message", alert.message)
            .field("health_score", alert.health_score)
            .field("threshold", alert.threshold)
            .time(alert.timestamp)
        )
        if alert.previous_score is not None:
            point = point.field("previous_score", alert.previous_score)
        self.write_api.write(bucket=self.bucket, org=self.org, record=point)

    def write_health_alerts(self, alerts: List[HealthAlert]) -> None:
        points = []
        for alert in alerts:
            point = (
                Point("health_alert")
                .tag("device_id", alert.device_id)
                .tag("alert_type", alert.alert_type.value)
                .tag("severity", alert.severity)
                .tag("acknowledged", str(alert.acknowledged).lower())
                .field("message", alert.message)
                .field("health_score", alert.health_score)
                .field("threshold", alert.threshold)
                .time(alert.timestamp)
            )
            if alert.previous_score is not None:
                point = point.field("previous_score", alert.previous_score)
            points.append(point)
        if points:
            self.write_api.write(bucket=self.bucket, org=self.org, record=points)

    def query_alerts(self, query: AlertQuery) -> AlertResponse:
        start_time = query.start_time or datetime(1970, 1, 1, tzinfo=timezone.utc)
        end_time = query.end_time or datetime(2100, 1, 1, tzinfo=timezone.utc)

        start_str = start_time.strftime("%Y-%m-%dT%H:%M:%SZ")
        end_str = end_time.strftime("%Y-%m-%dT%H:%M:%SZ")

        flux_query = f'''
        from(bucket: "{self.bucket}")
          |> range(start: {start_str}, stop: {end_str})
          |> filter(fn: (r) => r._measurement == "health_alert")
        '''

        if query.device_id:
            flux_query += f'  |> filter(fn: (r) => r.device_id == "{query.device_id}")\n'

        if query.acknowledged is not None:
            ack_str = "true" if query.acknowledged else "false"
            flux_query += f'  |> filter(fn: (r) => r.acknowledged == "{ack_str}")\n'

        flux_query += f'''
          |> pivot(rowKey: ["_time"], columnKey: ["_field"], valueColumn: "_value")
          |> sort(columns: ["_time"], desc: true)
          |> limit(n: {query.limit})
        '''

        alerts: List[HealthAlert] = []
        try:
            result = self.query_api.query(flux_query, org=self.org)
            for table in result:
                for record in table.records:
                    values = record.values
                    alert = HealthAlert(
                        timestamp=record.get_time(),
                        device_id=values.get("device_id", ""),
                        alert_type=AlertType(values.get("alert_type", "health_degraded")),
                        severity=values.get("severity", "warning"),
                        message=values.get("message", ""),
                        health_score=float(values.get("health_score", 0)),
                        previous_score=float(values.get("previous_score")) if values.get("previous_score") else None,
                        threshold=float(values.get("threshold", 0)),
                        acknowledged=values.get("acknowledged", "false") == "true",
                    )
                    alerts.append(alert)
        except Exception:
            pass

        return AlertResponse(alerts=alerts, total=len(alerts))

    def get_active_alert_count(self, device_id: str) -> int:
        query = AlertQuery(device_id=device_id, acknowledged=False, limit=1)
        response = self.query_alerts(query)
        return response.total

    def get_device_events_for_date(
        self, device_id: str, date: str
    ) -> List[ModbusEvent]:
        start_date = f"{date}T00:00:00Z"
        end_date = f"{date}T23:59:59Z"

        flux_query = f'''
        from(bucket: "{self.bucket}")
          |> range(start: {start_date}, stop: {end_date})
          |> filter(fn: (r) => r._measurement == "modbus_event")
          |> filter(fn: (r) => r.device_id == "{device_id}")
          |> pivot(rowKey: ["_time"], columnKey: ["_field"], valueColumn: "_value")
          |> sort(columns: ["_time"], desc: false)
        '''

        events: List[ModbusEvent] = []
        try:
            result = self.query_api.query(flux_query, org=self.org)
            for table in result:
                for record in table.records:
                    event = self._parse_record_to_event(record)
                    events.append(event)
        except Exception:
            pass

        return events

    def close(self) -> None:
        self.client.close()
