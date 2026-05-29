from fastapi import FastAPI, HTTPException, Request, Query, UploadFile, File
from fastapi.responses import JSONResponse
from datetime import datetime, timezone, timedelta
from typing import Optional, List
import base64
from modbus_analyzer.config import settings
from modbus_analyzer.modbus_parser import ModbusParser
from modbus_analyzer.anomaly_detector import AnomalyDetector
from modbus_analyzer.influxdb_client import InfluxDBStorage
from modbus_analyzer.health_scorer import HealthScorer
from modbus_analyzer.models import (
    EventQuery,
    EventResponse,
    DeviceResponse,
    ModbusEvent,
    AnomalyType,
    HealthQuery,
    HealthResponse,
    HealthScore,
    AlertQuery,
    AlertResponse,
    HealthAlert,
    DeviceHealthStatus,
)

app = FastAPI(
    title="Modbus TCP Log Analyzer API",
    description="Modbus TCP日志分析后端 - 解析二进制日志流，检测异常模式，提供REST API查询",
    version="1.1.0",
)

storage = InfluxDBStorage()
detector = AnomalyDetector()
parser = ModbusParser()
scorer = HealthScorer()

health_scheduler = None


@app.on_event("startup")
async def startup_event():
    global health_scheduler
    try:
        from health_scheduler import HealthScoreScheduler
        health_scheduler = HealthScoreScheduler()
        health_scheduler.start()
    except Exception as e:
        import logging
        logging.getLogger(__name__).error(f"Failed to start health scheduler: {e}")


@app.on_event("shutdown")
async def shutdown_event():
    global health_scheduler
    if health_scheduler is not None:
        health_scheduler.stop()
    storage.close()


@app.get("/", tags=["Health"])
async def root():
    return {"status": "running", "service": "Modbus TCP Log Analyzer", "version": "1.0.0"}


@app.get("/health", tags=["Health"])
async def health_check():
    return {"status": "healthy", "timestamp": datetime.utcnow().isoformat()}


@app.get("/api/devices", response_model=DeviceResponse, tags=["Devices"])
async def get_devices():
    """获取所有设备列表"""
    try:
        return storage.get_devices()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/events", response_model=EventResponse, tags=["Events"])
async def get_events(
    device_id: Optional[str] = Query(None, description="设备ID过滤"),
    start_time: datetime = Query(..., description="开始时间 (ISO格式, 如: 2024-01-01T00:00:00)"),
    end_time: datetime = Query(..., description="结束时间 (ISO格式, 如: 2024-12-31T23:59:59)"),
    anomaly_only: bool = Query(False, description="仅显示异常事件"),
    function_code: Optional[int] = Query(None, description="功能码过滤"),
    limit: int = Query(100, ge=1, le=10000, description="返回数量限制"),
    offset: int = Query(0, ge=0, description="偏移量"),
):
    """按时间范围检索事件"""
    try:
        if start_time >= end_time:
            raise HTTPException(status_code=400, detail="start_time must be before end_time")

        query = EventQuery(
            device_id=device_id,
            start_time=start_time,
            end_time=end_time,
            anomaly_only=anomaly_only,
            function_code=function_code,
            limit=limit,
            offset=offset,
        )
        return storage.query_events(query)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/ingest", response_model=ModbusEvent, tags=["Ingestion"])
async def ingest_event(
    device_id: str = Query(..., description="设备ID"),
    source_ip: Optional[str] = Query(None, description="源IP地址"),
    source_port: Optional[int] = Query(None, description="源端口"),
    dest_ip: Optional[str] = Query(None, description="目标IP地址"),
    dest_port: Optional[int] = Query(None, description="目标端口"),
    request: Request = None,
):
    """
    接收设备上报的二进制Modbus TCP日志流
    请求体为原始二进制数据
    """
    try:
        raw_data = await request.body()
        if not raw_data:
            raise HTTPException(status_code=400, detail="Empty request body")

        event = parser.parse(
            data=raw_data,
            device_id=device_id,
            source_ip=source_ip,
            source_port=source_port,
            dest_ip=dest_ip,
            dest_port=dest_port,
            timestamp=datetime.utcnow(),
        )

        if event is None:
            raise HTTPException(status_code=400, detail="Failed to parse Modbus TCP data")

        event = detector.detect(event, raw_data)
        storage.write_event(event)

        return event
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/ingest/base64", response_model=ModbusEvent, tags=["Ingestion"])
async def ingest_event_base64(
    device_id: str = Query(..., description="设备ID"),
    source_ip: Optional[str] = Query(None, description="源IP地址"),
    source_port: Optional[int] = Query(None, description="源端口"),
    dest_ip: Optional[str] = Query(None, description="目标IP地址"),
    dest_port: Optional[int] = Query(None, description="目标端口"),
    request: Request = None,
):
    """
    接收Base64编码的Modbus TCP日志流
    """
    try:
        body = await request.body()
        if not body:
            raise HTTPException(status_code=400, detail="Empty request body")

        try:
            raw_data = base64.b64decode(body.decode("utf-8"))
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid Base64 encoding")

        event = parser.parse(
            data=raw_data,
            device_id=device_id,
            source_ip=source_ip,
            source_port=source_port,
            dest_ip=dest_ip,
            dest_port=dest_port,
            timestamp=datetime.utcnow(),
        )

        if event is None:
            raise HTTPException(status_code=400, detail="Failed to parse Modbus TCP data")

        event = detector.detect(event, raw_data)
        storage.write_event(event)

        return event
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/ingest/batch", response_model=dict, tags=["Ingestion"])
async def ingest_batch(
    device_id: str = Query(..., description="设备ID"),
    source_ip: Optional[str] = Query(None, description="源IP地址"),
    source_port: Optional[int] = Query(None, description="源端口"),
    dest_ip: Optional[str] = Query(None, description="目标IP地址"),
    dest_port: Optional[int] = Query(None, description="目标端口"),
    request: Request = None,
):
    """
    批量接收多个二进制Modbus TCP日志流
    请求体为多个二进制数据包拼接，按Modbus TCP长度字段自动分割
    """
    try:
        raw_data = await request.body()
        if not raw_data:
            raise HTTPException(status_code=400, detail="Empty request body")

        events: List[ModbusEvent] = []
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
                    timestamp=datetime.utcnow(),
                )

                if event:
                    event = detector.detect(event, packet_data)
                    events.append(event)

                offset += packet_len
            except Exception:
                offset += 1

        if events:
            storage.write_events(events)

        return {
            "status": "success",
            "count": len(events),
            "anomalies": sum(1 for e in events if e.anomaly_type != AnomalyType.NONE),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/anomaly-types", tags=["Metadata"])
async def get_anomaly_types():
    """获取所有异常类型"""
    return {
        anomaly_type.name: anomaly_type.value
        for anomaly_type in AnomalyType
    }


@app.get("/api/function-codes", tags=["Metadata"])
async def get_function_codes():
    """获取所有Modbus功能码"""
    from modbus_analyzer.models import FunctionCode
    return {
        fc.name: f"0x{fc.value:02X}"
        for fc in FunctionCode
    }


@app.get("/api/health/scores", response_model=HealthResponse, tags=["Health"])
async def get_health_scores(
    device_id: Optional[str] = Query(None, description="设备ID过滤"),
    start_date: Optional[str] = Query(None, description="开始日期 (YYYY-MM-DD)"),
    end_date: Optional[str] = Query(None, description="结束日期 (YYYY-MM-DD)"),
    limit: int = Query(30, ge=1, le=365, description="返回数量限制"),
):
    """获取设备健康度评分历史"""
    try:
        query = HealthQuery(
            device_id=device_id,
            start_date=start_date,
            end_date=end_date,
            limit=limit,
        )
        return storage.query_health_scores(query)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/health/latest/{device_id}", response_model=Optional[HealthScore], tags=["Health"])
async def get_latest_health_score(device_id: str):
    """获取指定设备最新健康度评分"""
    try:
        score = storage.get_latest_health_score(device_id)
        if score is None:
            raise HTTPException(status_code=404, detail=f"No health score found for device {device_id}")
        return score
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/health/status", response_model=List[DeviceHealthStatus], tags=["Health"])
async def get_device_health_statuses():
    """获取所有设备的当前健康状态"""
    try:
        return storage.get_device_health_statuses()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/health/calculate", response_model=HealthScore, tags=["Health"])
async def calculate_health_score(
    device_id: str = Query(..., description="设备ID"),
    date: Optional[str] = Query(None, description="日期 (YYYY-MM-DD), 默认为昨天"),
):
    """手动计算指定设备的每日健康度评分"""
    try:
        if date is None:
            yesterday = datetime.now() - timedelta(days=1)
            date = yesterday.strftime("%Y-%m-%d")

        events = storage.get_device_events_for_date(device_id, date)
        if not events:
            raise HTTPException(
                status_code=404,
                detail=f"No events found for device {device_id} on {date}"
            )

        score = scorer.calculate_daily_score(device_id, date, events)

        previous_date = (datetime.strptime(date, "%Y-%m-%d") - timedelta(days=1)).strftime("%Y-%m-%d")
        previous_score = storage.get_latest_health_score(device_id)

        alerts = scorer.check_alerts(score, previous_score)

        storage.write_health_score(score)
        if alerts:
            storage.write_health_alerts(alerts)

        return score
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/health/calculate-all", response_model=dict, tags=["Health"])
async def calculate_all_health_scores(
    date: Optional[str] = Query(None, description="日期 (YYYY-MM-DD), 默认为昨天"),
):
    """批量计算所有设备的每日健康度评分"""
    try:
        if date is None:
            yesterday = datetime.now() - timedelta(days=1)
            date = yesterday.strftime("%Y-%m-%d")

        devices_response = storage.get_devices()
        if not devices_response.devices:
            return {"status": "no_devices", "message": "No devices found"}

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
            except Exception:
                pass

        return {
            "status": "success",
            "date": date,
            "total_devices": len(devices_response.devices),
            "calculated": len(results),
            "results": results,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/health/alerts", response_model=AlertResponse, tags=["Health"])
async def get_health_alerts(
    device_id: Optional[str] = Query(None, description="设备ID过滤"),
    start_time: Optional[datetime] = Query(None, description="开始时间"),
    end_time: Optional[datetime] = Query(None, description="结束时间"),
    acknowledged: Optional[bool] = Query(None, description="是否已确认"),
    limit: int = Query(100, ge=1, le=1000, description="返回数量限制"),
):
    """获取健康度告警"""
    try:
        query = AlertQuery(
            device_id=device_id,
            start_time=start_time,
            end_time=end_time,
            acknowledged=acknowledged,
            limit=limit,
        )
        return storage.query_alerts(query)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/health/alerts/{alert_id}/acknowledge", tags=["Health"])
async def acknowledge_alert(alert_id: str):
    """确认健康度告警（标记为已处理）"""
    return {
        "status": "not_implemented",
        "message": "Alert acknowledgement requires direct InfluxDB update which will be available in future version",
        "alert_id": alert_id,
    }


@app.get("/api/health/levels", tags=["Health"])
async def get_health_levels():
    """获取所有健康度等级"""
    from modbus_analyzer.models import HealthLevel
    return {
        level.name: level.value
        for level in HealthLevel
    }


@app.get("/api/health/alert-types", tags=["Health"])
async def get_alert_types():
    """获取所有告警类型"""
    from modbus_analyzer.models import AlertType
    return {
        alert_type.name: alert_type.value
        for alert_type in AlertType
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=settings.API_HOST,
        port=settings.API_PORT,
        reload=True,
    )
