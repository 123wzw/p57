from enum import Enum
from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime


class FunctionCode(Enum):
    READ_COILS = 0x01
    READ_DISCRETE_INPUTS = 0x02
    READ_HOLDING_REGISTERS = 0x03
    READ_INPUT_REGISTERS = 0x04
    WRITE_SINGLE_COIL = 0x05
    WRITE_SINGLE_REGISTER = 0x06
    WRITE_MULTIPLE_COILS = 0x0F
    WRITE_MULTIPLE_REGISTERS = 0x10
    READ_FILE_RECORD = 0x14
    WRITE_FILE_RECORD = 0x15
    MASK_WRITE_REGISTER = 0x16
    READ_WRITE_MULTIPLE_REGISTERS = 0x17
    READ_FIFO_QUEUE = 0x18


class AnomalyType(Enum):
    NONE = "none"
    OUT_OF_RANGE_REGISTER = "out_of_range_register"
    CONSECUTIVE_READS_FAULT = "consecutive_reads_fault_precursor"
    WRITE_TO_READ_ONLY = "write_to_read_only"


class ModbusEvent(BaseModel):
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    device_id: str
    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    transaction_id: int
    protocol_id: int = 0
    unit_id: int
    function_code: int
    function_name: str
    register_address: Optional[int] = None
    register_count: Optional[int] = None
    data_values: Optional[List[int]] = None
    raw_data: str
    anomaly_type: AnomalyType = AnomalyType.NONE
    anomaly_details: Optional[str] = None


class Device(BaseModel):
    device_id: str
    last_seen: datetime
    first_seen: datetime
    event_count: int
    anomaly_count: int
    source_ip: Optional[str] = None


class EventQuery(BaseModel):
    device_id: Optional[str] = None
    start_time: datetime
    end_time: datetime
    anomaly_only: bool = False
    function_code: Optional[int] = None
    limit: int = 100
    offset: int = 0


class EventResponse(BaseModel):
    total: int
    events: List[ModbusEvent]


class DeviceResponse(BaseModel):
    devices: List[Device]


class HealthLevel(Enum):
    EXCELLENT = "excellent"
    GOOD = "good"
    FAIR = "fair"
    POOR = "poor"
    CRITICAL = "critical"


class AlertType(Enum):
    HEALTH_DEGRADED = "health_degraded"
    HEALTH_CRITICAL = "health_critical"
    ANOMALY_SPIKE = "anomaly_spike"
    COMMUNICATION_FAILURE = "communication_failure"


class HealthScore(BaseModel):
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    device_id: str
    date: str
    overall_score: float = Field(ge=0, le=100)
    health_level: HealthLevel

    communication_success_rate: float = Field(ge=0, le=100)
    communication_score: float = Field(ge=0, le=100)

    avg_response_time_ms: Optional[float] = None
    response_time_score: float = Field(ge=0, le=100)

    anomaly_count: int = 0
    anomaly_rate: float = Field(ge=0, le=100)
    anomaly_score: float = Field(ge=0, le=100)

    total_requests: int = 0
    total_responses: int = 0

    details: Optional[dict] = None


class HealthAlert(BaseModel):
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    device_id: str
    alert_type: AlertType
    severity: str
    message: str
    health_score: float
    previous_score: Optional[float] = None
    threshold: float
    acknowledged: bool = False
    acknowledged_at: Optional[datetime] = None


class HealthQuery(BaseModel):
    device_id: Optional[str] = None
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    limit: int = 30


class HealthResponse(BaseModel):
    scores: List[HealthScore]
    total: int


class AlertQuery(BaseModel):
    device_id: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    acknowledged: Optional[bool] = None
    limit: int = 100


class AlertResponse(BaseModel):
    alerts: List[HealthAlert]
    total: int


class DeviceHealthStatus(BaseModel):
    device_id: str
    current_health_score: float
    current_health_level: HealthLevel
    last_updated: datetime
    trend: str
    active_alerts: int
