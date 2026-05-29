import struct
from collections import defaultdict, deque
from typing import Optional, Deque
from .config import settings
from .models import ModbusEvent, AnomalyType, FunctionCode
from .modbus_parser import ModbusParser


class AnomalyDetector:
    def __init__(self):
        self.consecutive_reads: dict[str, dict[int, Deque[ModbusEvent]]] = defaultdict(
            lambda: defaultdict(lambda: deque(maxlen=settings.CONSECUTIVE_READ_THRESHOLD))
        )
        self.max_register = settings.MAX_REGISTER_ADDRESS
        self.read_only_start = settings.READ_ONLY_REGISTERS_START
        self.read_only_end = settings.READ_ONLY_REGISTERS_END
        self.threshold = settings.CONSECUTIVE_READ_THRESHOLD

    def _is_register_out_of_range(self, register_address: Optional[int]) -> bool:
        if register_address is None:
            return False
        return register_address > self.max_register or register_address < 0

    def _is_read_only_register(self, register_address: Optional[int]) -> bool:
        if register_address is None:
            return False
        return self.read_only_start <= register_address <= self.read_only_end

    def _check_consecutive_reads(
        self, event: ModbusEvent
    ) -> Optional[AnomalyType]:
        if not ModbusParser.is_read_function(event.function_code):
            return None

        if event.register_address is None:
            return None

        if not self._is_register_out_of_range(event.register_address):
            return None

        device_key = event.device_id
        register = event.register_address

        read_queue = self.consecutive_reads[device_key][register]
        read_queue.append(event)

        if len(read_queue) >= self.threshold:
            recent_events = list(read_queue)
            recent_register_addresses = [
                e.register_address for e in recent_events if e.register_address is not None
            ]
            if (
                len(recent_register_addresses) == self.threshold
                and len(set(recent_register_addresses)) == 1
            ):
                return AnomalyType.CONSECUTIVE_READS_FAULT

        return None

    def _check_write_to_read_only(
        self, event: ModbusEvent
    ) -> Optional[AnomalyType]:
        if not ModbusParser.is_request(event):
            return None

        if ModbusParser.is_exception_response(event.function_code):
            return None

        base_fc = ModbusParser.get_base_function_code(event.function_code)
        if not ModbusParser.is_write_function(base_fc):
            return None

        if base_fc == FunctionCode.READ_WRITE_MULTIPLE_REGISTERS.value:
            return None

        if self._is_read_only_register(event.register_address):
            return AnomalyType.WRITE_TO_READ_ONLY

        return None

    def _check_read_write_multiple_registers(
        self, event: ModbusEvent, raw_data: bytes
    ) -> Optional[AnomalyType]:
        if not ModbusParser.is_request(event):
            return None

        base_fc = ModbusParser.get_base_function_code(event.function_code)
        if base_fc != FunctionCode.READ_WRITE_MULTIPLE_REGISTERS.value:
            return None

        if len(raw_data) >= 15:
            pdu_data = raw_data[ModbusParser.MBAP_HEADER_LENGTH:]
            read_address, read_count, write_address, write_count, byte_count = struct.unpack(
                ">HHHHB", pdu_data[1:10]
            )
            if self._is_read_only_register(write_address):
                return AnomalyType.WRITE_TO_READ_ONLY

        return None

    def detect(self, event: ModbusEvent, raw_data: Optional[bytes] = None) -> ModbusEvent:
        if ModbusParser.is_exception_response(event.function_code):
            return event

        is_req = ModbusParser.is_request(event)
        anomaly = None
        details = None

        if is_req:
            write_anomaly = self._check_write_to_read_only(event)
            if write_anomaly:
                anomaly = write_anomaly
                details = (
                    f"Write operation to read-only register {event.register_address} "
                    f"(range: {self.read_only_start}-{self.read_only_end})"
                )

        if anomaly is None and is_req and raw_data is not None:
            rw_anomaly = self._check_read_write_multiple_registers(event, raw_data)
            if rw_anomaly:
                anomaly = rw_anomaly
                base_fc = ModbusParser.get_base_function_code(event.function_code)
                if base_fc == FunctionCode.READ_WRITE_MULTIPLE_REGISTERS.value and len(raw_data) >= 15:
                    pdu_data = raw_data[ModbusParser.MBAP_HEADER_LENGTH:]
                    _, _, write_address, _, _ = struct.unpack(
                        ">HHHHB", pdu_data[1:10]
                    )
                    details = (
                        f"Write operation to read-only register {write_address} "
                        f"(range: {self.read_only_start}-{self.read_only_end})"
                    )
                    event.register_address = write_address

        if anomaly is None and is_req:
            consecutive_anomaly = self._check_consecutive_reads(event)
            if consecutive_anomaly:
                anomaly = consecutive_anomaly
                details = (
                    f"Consecutive {self.threshold} reads of out-of-range "
                    f"register {event.register_address} (max: {self.max_register})"
                )

        if anomaly is None and is_req and self._is_register_out_of_range(event.register_address):
            anomaly = AnomalyType.OUT_OF_RANGE_REGISTER
            details = (
                f"Register address {event.register_address} out of valid range "
                f"(0-{self.max_register})"
            )

        if anomaly:
            event.anomaly_type = anomaly
            event.anomaly_details = details

        return event

    def reset_device(self, device_id: str) -> None:
        if device_id in self.consecutive_reads:
            del self.consecutive_reads[device_id]

    def reset_all(self) -> None:
        self.consecutive_reads.clear()
