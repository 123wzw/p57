import struct
from modbus_analyzer.modbus_parser import ModbusParser
from modbus_analyzer.anomaly_detector import AnomalyDetector
from modbus_analyzer.models import AnomalyType


def create_modbus_packet(
    transaction_id: int,
    unit_id: int,
    function_code: int,
    register_address: int,
    register_count: int = None,
    data_values: list = None,
) -> bytes:
    pdu = bytes([function_code])

    read_functions = {0x01, 0x02, 0x03, 0x04}
    write_single = {0x05, 0x06}
    write_multiple = {0x0F, 0x10}

    if function_code in read_functions:
        pdu += struct.pack(">HH", register_address, register_count or 1)
    elif function_code in write_single:
        value = data_values[0] if data_values else 0
        if function_code == 0x05:
            value = 0xFF00 if value else 0x0000
        pdu += struct.pack(">HH", register_address, value)
    elif function_code in write_multiple:
        count = register_count or len(data_values or [])
        pdu += struct.pack(">HHB", register_address, count, count * 2)
        for v in data_values or []:
            pdu += struct.pack(">H", v)

    length = len(pdu)
    mbap = struct.pack(">HHHB", transaction_id, 0, length, unit_id)
    return mbap + pdu


def test_anomaly_detection_fix():
    parser = ModbusParser()
    detector = AnomalyDetector()

    print("=" * 70)
    print("Testing Anomaly Detection Fix - Request vs Response")
    print("=" * 70)

    test_cases = [
        {
            "name": "Request: Write single register to READ-ONLY addr 5000",
            "device_id": "PLC-001",
            "dest_port": 502,
            "source_port": 12345,
            "function_code": 0x06,
            "register_address": 5000,
            "data_values": [1234],
            "expected_anomaly": AnomalyType.WRITE_TO_READ_ONLY,
        },
        {
            "name": "Response: Write single register (echo) to addr 5000",
            "device_id": "PLC-001",
            "dest_port": 12345,
            "source_port": 502,
            "function_code": 0x06,
            "register_address": 5000,
            "data_values": [1234],
            "expected_anomaly": AnomalyType.NONE,
        },
        {
            "name": "Request: Write single register to NORMAL addr 15000",
            "device_id": "PLC-001",
            "dest_port": 502,
            "source_port": 12345,
            "function_code": 0x06,
            "register_address": 15000,
            "data_values": [1234],
            "expected_anomaly": AnomalyType.NONE,
        },
        {
            "name": "Response: Write single register (echo) to addr 15000",
            "device_id": "PLC-001",
            "dest_port": 12345,
            "source_port": 502,
            "function_code": 0x06,
            "register_address": 15000,
            "data_values": [1234],
            "expected_anomaly": AnomalyType.NONE,
        },
        {
            "name": "Request: Write multiple registers to READ-ONLY addr 100",
            "device_id": "PLC-002",
            "dest_port": 502,
            "source_port": 54321,
            "function_code": 0x10,
            "register_address": 100,
            "register_count": 3,
            "data_values": [1, 2, 3],
            "expected_anomaly": AnomalyType.WRITE_TO_READ_ONLY,
        },
        {
            "name": "Response: Write multiple registers (echo) to addr 100",
            "device_id": "PLC-002",
            "dest_port": 54321,
            "source_port": 502,
            "function_code": 0x10,
            "register_address": 100,
            "register_count": 3,
            "data_values": [],
            "expected_anomaly": AnomalyType.NONE,
        },
        {
            "name": "Request: Read holding register from normal addr 10000",
            "device_id": "SENSOR-001",
            "dest_port": 502,
            "source_port": 9999,
            "function_code": 0x03,
            "register_address": 10000,
            "register_count": 10,
            "expected_anomaly": AnomalyType.NONE,
        },
        {
            "name": "Response: Read holding register from normal addr 10000",
            "device_id": "SENSOR-001",
            "dest_port": 9999,
            "source_port": 502,
            "function_code": 0x03,
            "register_address": None,
            "register_count": None,
            "data_values": [1, 2, 3],
            "expected_anomaly": AnomalyType.NONE,
        },
        {
            "name": "Request: Read OUT-OF-RANGE addr 70000 (attempt 1)",
            "device_id": "FAULTY-001",
            "dest_port": 502,
            "source_port": 11111,
            "function_code": 0x04,
            "register_address": 70000,
            "register_count": 1,
            "expected_anomaly": AnomalyType.OUT_OF_RANGE_REGISTER,
        },
        {
            "name": "Request: Read OUT-OF-RANGE addr 70000 (attempt 2)",
            "device_id": "FAULTY-001",
            "dest_port": 502,
            "source_port": 11111,
            "function_code": 0x04,
            "register_address": 70000,
            "register_count": 1,
            "expected_anomaly": AnomalyType.OUT_OF_RANGE_REGISTER,
        },
        {
            "name": "Request: Read OUT-OF-RANGE addr 70000 (attempt 3 - FAULT PRECURSOR)",
            "device_id": "FAULTY-001",
            "dest_port": 502,
            "source_port": 11111,
            "function_code": 0x04,
            "register_address": 70000,
            "register_count": 1,
            "expected_anomaly": AnomalyType.CONSECUTIVE_READS_FAULT,
        },
        {
            "name": "Response: Exception response (FC 0x83)",
            "device_id": "PLC-001",
            "dest_port": 12345,
            "source_port": 502,
            "function_code": 0x83,
            "register_address": None,
            "register_count": None,
            "data_values": [1],
            "expected_anomaly": AnomalyType.NONE,
        },
    ]

    passed = 0
    failed = 0

    for i, tc in enumerate(test_cases):
        print(f"\nTest {i+1}: {tc['name']}")
        print(f"  dest_port={tc['dest_port']}, source_port={tc['source_port']}")

        if tc["data_values"] is not None and tc["function_code"] not in {0x83}:
            pkt = create_modbus_packet(
                transaction_id=i + 1,
                unit_id=1,
                function_code=tc["function_code"] & 0x7F,
                register_address=tc["register_address"] or 0,
                register_count=tc.get("register_count"),
                data_values=tc["data_values"],
            )
        elif tc["function_code"] == 0x83:
            pdu = bytes([0x83, 0x01])
            mbap = struct.pack(">HHHB", i + 1, 0, len(pdu), 1)
            pkt = mbap + pdu
        else:
            pdu = bytes([tc["function_code"] & 0x7F, 0x02, 0x00, 0x01, 0x00, 0x02])
            mbap = struct.pack(">HHHB", i + 1, 0, len(pdu), 1)
            pkt = mbap + pdu

        event = parser.parse(
            data=pkt,
            device_id=tc["device_id"],
            source_port=tc["source_port"],
            dest_port=tc["dest_port"],
        )

        if event is None:
            print("  FAILED: Could not parse packet")
            failed += 1
            continue

        if tc["function_code"] == 0x83:
            event.function_code = 0x83

        event = detector.detect(event, pkt)

        is_request = ModbusParser.is_request(event)
        print(f"  Is request: {is_request}")
        print(f"  Anomaly: {event.anomaly_type.value}")
        if event.anomaly_details:
            print(f"  Details: {event.anomaly_details}")

        if event.anomaly_type == tc["expected_anomaly"]:
            print(f"  ✓ PASSED (expected: {tc['expected_anomaly'].value})")
            passed += 1
        else:
            print(f"  ✗ FAILED: expected {tc['expected_anomaly'].value}, got {event.anomaly_type.value}")
            failed += 1

    print("\n" + "=" * 70)
    print(f"Results: {passed} passed, {failed} failed")
    print("=" * 70)

    if failed > 0:
        print("\n❌ Some tests failed!")
        return False
    else:
        print("\n✅ All tests passed! Response packets are no longer misclassified.")
        return True


if __name__ == "__main__":
    test_anomaly_detection_fix()
