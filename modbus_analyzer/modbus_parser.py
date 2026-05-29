import struct
from typing import Optional, Tuple, List
from datetime import datetime
from .models import FunctionCode, ModbusEvent


class ModbusParser:
    MBAP_HEADER_LENGTH = 7

    @staticmethod
    def _get_function_name(function_code: int) -> str:
        try:
            return FunctionCode(function_code).name
        except ValueError:
            return f"UNKNOWN_{function_code:02X}"

    @staticmethod
    def parse_mbap_header(data: bytes) -> Optional[Tuple[int, int, int, int]]:
        if len(data) < ModbusParser.MBAP_HEADER_LENGTH:
            return None
        transaction_id, protocol_id, length, unit_id = struct.unpack(">HHHB", data[:7])
        return transaction_id, protocol_id, length, unit_id

    @staticmethod
    def parse_pdu(data: bytes, function_code: int) -> dict:
        result = {}
        pdu_data = data[ModbusParser.MBAP_HEADER_LENGTH:]

        read_functions = {
            FunctionCode.READ_COILS.value,
            FunctionCode.READ_DISCRETE_INPUTS.value,
            FunctionCode.READ_HOLDING_REGISTERS.value,
            FunctionCode.READ_INPUT_REGISTERS.value,
        }

        write_single_functions = {
            FunctionCode.WRITE_SINGLE_COIL.value,
            FunctionCode.WRITE_SINGLE_REGISTER.value,
        }

        write_multiple_functions = {
            FunctionCode.WRITE_MULTIPLE_COILS.value,
            FunctionCode.WRITE_MULTIPLE_REGISTERS.value,
        }

        if function_code in read_functions and len(pdu_data) >= 4:
            register_address, register_count = struct.unpack(">HH", pdu_data[1:5])
            result["register_address"] = register_address
            result["register_count"] = register_count
            result["data_values"] = []

        elif function_code in write_single_functions and len(pdu_data) >= 4:
            register_address, value = struct.unpack(">HH", pdu_data[1:5])
            result["register_address"] = register_address
            result["register_count"] = 1
            if function_code == FunctionCode.WRITE_SINGLE_COIL.value:
                result["data_values"] = [1 if value == 0xFF00 else 0]
            else:
                result["data_values"] = [value]

        elif function_code in write_multiple_functions and len(pdu_data) >= 5:
            register_address, register_count, byte_count = struct.unpack(">HHB", pdu_data[1:6])
            result["register_address"] = register_address
            result["register_count"] = register_count
            values = []
            data_start = 6
            if function_code == FunctionCode.WRITE_MULTIPLE_REGISTERS.value:
                for i in range(register_count):
                    if data_start + 2 <= len(pdu_data):
                        val = struct.unpack(">H", pdu_data[data_start:data_start + 2])[0]
                        values.append(val)
                        data_start += 2
            else:
                byte_index = 0
                bit_index = 0
                for i in range(register_count):
                    if byte_index < byte_count and data_start + byte_index < len(pdu_data):
                        byte_val = pdu_data[data_start + byte_index]
                        bit_val = (byte_val >> bit_index) & 0x01
                        values.append(bit_val)
                        bit_index += 1
                        if bit_index >= 8:
                            bit_index = 0
                            byte_index += 1
            result["data_values"] = values

        elif function_code == FunctionCode.MASK_WRITE_REGISTER.value and len(pdu_data) >= 7:
            register_address, and_mask, or_mask = struct.unpack(">HHH", pdu_data[1:7])
            result["register_address"] = register_address
            result["register_count"] = 1
            result["data_values"] = [and_mask, or_mask]

        elif function_code == FunctionCode.READ_WRITE_MULTIPLE_REGISTERS.value and len(pdu_data) >= 9:
            read_address, read_count, write_address, write_count, byte_count = struct.unpack(
                ">HHHHB", pdu_data[1:10]
            )
            result["register_address"] = write_address
            result["register_count"] = write_count
            values = []
            data_start = 10
            for i in range(write_count):
                if data_start + 2 <= len(pdu_data):
                    val = struct.unpack(">H", pdu_data[data_start:data_start + 2])[0]
                    values.append(val)
                    data_start += 2
            result["data_values"] = values
            result["read_register_address"] = read_address
            result["read_register_count"] = read_count

        elif function_code == FunctionCode.READ_FIFO_QUEUE.value and len(pdu_data) >= 3:
            fifo_pointer = struct.unpack(">H", pdu_data[1:3])[0]
            result["register_address"] = fifo_pointer
            result["register_count"] = 0
            result["data_values"] = []

        return result

    @classmethod
    def parse(
        cls,
        data: bytes,
        device_id: str,
        source_ip: Optional[str] = None,
        source_port: Optional[int] = None,
        dest_ip: Optional[str] = None,
        dest_port: Optional[int] = None,
        timestamp: Optional[datetime] = None,
    ) -> Optional[ModbusEvent]:
        if len(data) < cls.MBAP_HEADER_LENGTH + 1:
            return None

        mbap = cls.parse_mbap_header(data)
        if mbap is None:
            return None

        transaction_id, protocol_id, length, unit_id = mbap
        function_code = data[cls.MBAP_HEADER_LENGTH]

        pdu_result = cls.parse_pdu(data, function_code)

        return ModbusEvent(
            timestamp=timestamp or datetime.utcnow(),
            device_id=device_id,
            source_ip=source_ip,
            source_port=source_port,
            dest_ip=dest_ip,
            dest_port=dest_port,
            transaction_id=transaction_id,
            protocol_id=protocol_id,
            unit_id=unit_id,
            function_code=function_code,
            function_name=cls._get_function_name(function_code),
            register_address=pdu_result.get("register_address"),
            register_count=pdu_result.get("register_count"),
            data_values=pdu_result.get("data_values"),
            raw_data=data.hex(),
        )

    @staticmethod
    def is_read_function(function_code: int) -> bool:
        read_codes = {
            FunctionCode.READ_COILS.value,
            FunctionCode.READ_DISCRETE_INPUTS.value,
            FunctionCode.READ_HOLDING_REGISTERS.value,
            FunctionCode.READ_INPUT_REGISTERS.value,
        }
        return function_code in read_codes

    @staticmethod
    def is_write_function(function_code: int) -> bool:
        write_codes = {
            FunctionCode.WRITE_SINGLE_COIL.value,
            FunctionCode.WRITE_SINGLE_REGISTER.value,
            FunctionCode.WRITE_MULTIPLE_COILS.value,
            FunctionCode.WRITE_MULTIPLE_REGISTERS.value,
            FunctionCode.MASK_WRITE_REGISTER.value,
            FunctionCode.READ_WRITE_MULTIPLE_REGISTERS.value,
        }
        return function_code in write_codes

    @staticmethod
    def is_exception_response(function_code: int) -> bool:
        return (function_code & 0x80) != 0

    @staticmethod
    def get_base_function_code(function_code: int) -> int:
        return function_code & 0x7F

    @staticmethod
    def is_request(event: ModbusEvent, default_modbus_port: int = 502) -> bool:
        if event.dest_port == default_modbus_port:
            return True
        if event.source_port == default_modbus_port:
            return False
        if event.dest_port is not None and event.source_port is not None:
            return event.dest_port < event.source_port
        return True
