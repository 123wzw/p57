import struct
import requests
import time
from datetime import datetime
import random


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


def send_to_api(data: bytes, device_id: str) -> dict:
    try:
        response = requests.post(
            f"http://localhost:8000/api/ingest?device_id={device_id}",
            data=data,
            headers={"Content-Type": "application/octet-stream"},
        )
        if response.status_code == 200:
            return response.json()
        else:
            print(f"Error: {response.status_code} - {response.text}")
    except Exception as e:
        print(f"Connection error: {e}")
    return {}


def generate_test_data():
    print("Generating test data...\n")

    device_ids = ["PLC-001", "PLC-002", "SENSOR-001"]
    transaction_id = 1

    print("1. Sending normal read operations...")
    for _ in range(10):
        for device_id in device_ids[:2]:
            pkt = create_modbus_packet(
                transaction_id,
                unit_id=1,
                function_code=0x03,
                register_address=random.randint(10000, 20000),
                register_count=random.randint(1, 10),
            )
            result = send_to_api(pkt, device_id)
            if result:
                anomaly = result.get("anomaly_type", "none")
                print(f"  [{device_id}] FC=03, Reg={result['register_address']}, Anomaly={anomaly}")
            transaction_id += 1
            time.sleep(0.05)

    print("\n2. Sending write to read-only register (0-9999) - should detect anomaly...")
    for _ in range(3):
        pkt = create_modbus_packet(
            transaction_id,
            unit_id=1,
            function_code=0x06,
            register_address=random.randint(0, 9999),
            data_values=[random.randint(0, 1000)],
        )
        result = send_to_api(pkt, "PLC-001")
        if result:
            anomaly = result.get("anomaly_type", "none")
            print(f"  [PLC-001] FC=06, Reg={result['register_address']}, Value={result['data_values']}, Anomaly={anomaly}")
        transaction_id += 1
        time.sleep(0.05)

    print("\n3. Sending consecutive reads of out-of-range register (>65535) - should detect fault precursor...")
    for i in range(5):
        pkt = create_modbus_packet(
            transaction_id,
            unit_id=1,
            function_code=0x04,
            register_address=70000,
            register_count=1,
        )
        result = send_to_api(pkt, "SENSOR-001")
        if result:
            anomaly = result.get("anomaly_type", "none")
            print(f"  [SENSOR-001] FC=04, Reg={result['register_address']}, Attempt={i+1}, Anomaly={anomaly}")
        transaction_id += 1
        time.sleep(0.05)

    print("\n4. Sending normal write operations...")
    for _ in range(5):
        pkt = create_modbus_packet(
            transaction_id,
            unit_id=1,
            function_code=0x10,
            register_address=random.randint(10000, 20000),
            register_count=3,
            data_values=[random.randint(0, 1000) for _ in range(3)],
        )
        result = send_to_api(pkt, "PLC-002")
        if result:
            anomaly = result.get("anomaly_type", "none")
            print(f"  [PLC-002] FC=10, Reg={result['register_address']}, Values={result['data_values']}, Anomaly={anomaly}")
        transaction_id += 1
        time.sleep(0.05)

    print("\nTest data generation complete!")
    print("\nNow you can:")
    print("  - Query devices: GET http://localhost:8000/api/devices")
    print("  - Query events: GET http://localhost:8000/api/events")
    print("  - View dashboard: http://localhost:3000")


if __name__ == "__main__":
    generate_test_data()
