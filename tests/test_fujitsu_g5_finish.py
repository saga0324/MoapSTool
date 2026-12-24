import json
from pathlib import Path
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

import function.finish as finish_module
from protocol.makercmd.client import (
    FUJITSU_G5_END_FRAME,
    MakerCmdClient,
)
from protocol.makercmd.errors import ProtocolError, ResponseTimeout, TransportError
from protocol.mcpc.framing import frame, HOST_ROUTE


FIXTURE = Path(__file__).parent / "fixtures" / "f04d_g5_end_observed_sessions.json"


def client(protocol="G5", vendor="fujitsu"):
    value = MakerCmdClient(0x04C5, 0x1285, 5, 120, protocol=protocol, vendor=vendor)
    value._write_raw = Mock()
    value.close = Mock()
    return value


class FujitsuG5FinishTests(unittest.TestCase):
    def test_observed_session_fixture_is_sanitized_and_within_bound(self):
        data = json.loads(FIXTURE.read_text())
        self.assertEqual(data["model"], "Fujitsu F-04D")
        self.assertEqual(data["protocol"], "G5")
        self.assertEqual(len(data["observed_sessions"]), 8)
        self.assertLessEqual(max(row["latency"] for row in data["observed_sessions"]), 25)
        self.assertEqual(data["observed_sessions"][-1]["session"], "sample_8")

    def test_device_route_marker_is_reported_without_calling_it_ack(self):
        value = client()
        value._read_frame = Mock(return_value=FUJITSU_G5_END_FRAME)
        result = value.finish()
        self.assertEqual(value._write_raw.call_count, 1)
        value._read_frame.assert_called_once()
        self.assertTrue(result["end_write_completed"])
        self.assertTrue(result["end_response_marker_observed"])
        self.assertEqual(result["end_response_observation"], "device_route_c10100_observed_after_end")
        self.assertNotIn("acknowledged", " ".join(result).lower())
        value.close.assert_called_once()

    def test_all_observed_latencies_fit_the_default_bounded_window(self):
        data = json.loads(FIXTURE.read_text())
        for row in data["observed_sessions"]:
            with self.subTest(session=row["session"]):
                value = client()
                latency_seconds = row["latency"] / 1000

                def delayed_marker(**_kwargs):
                    time.sleep(latency_seconds)
                    return FUJITSU_G5_END_FRAME

                value._read_frame = Mock(side_effect=delayed_marker)
                started = time.monotonic()
                outcome = value.finish()
                elapsed = time.monotonic() - started
                self.assertEqual(outcome["end_response_observation_timeout_ms"], 5000)
                self.assertTrue(outcome["end_response_marker_observed"])
                self.assertGreaterEqual(elapsed, latency_seconds)
                self.assertLess(elapsed, 5)

    def test_observation_respects_shorter_existing_cli_timeout(self):
        value = client()
        value.timeout_ms = 250
        value._read_frame = Mock(return_value=FUJITSU_G5_END_FRAME)
        result = value.finish()
        self.assertEqual(result["end_response_observation_timeout_ms"], 250)

    def test_host_echo_then_device_marker_is_preserved_and_no_command_is_added(self):
        value = client()
        echo = HOST_ROUTE + b"\x00\x03\xc1\x01\x00"
        value._read_frame = Mock(side_effect=[echo, FUJITSU_G5_END_FRAME])
        result = value.finish()
        self.assertEqual(value._write_raw.call_count, 1)
        self.assertEqual(value._read_frame.call_count, 2)
        self.assertEqual(result["end_response_unexpected_frames"], [echo.hex()])
        self.assertTrue(result["end_response_marker_observed"])

    def test_unexpected_device_frame_does_not_hide_later_marker(self):
        value = client()
        notification = bytes.fromhex("5655420003c10e00")
        value._read_frame = Mock(side_effect=[notification, FUJITSU_G5_END_FRAME])
        result = value.finish()
        self.assertEqual(result["end_response_unexpected_frames"], [notification.hex()])
        self.assertTrue(result["end_response_marker_observed"])
        self.assertEqual(value._write_raw.call_count, 1)

    def test_no_response_times_out_but_finish_returns_for_transition_check(self):
        value = client()
        value._read_frame = Mock(side_effect=ResponseTimeout("timeout"))
        result = value.finish()
        self.assertEqual(result["end_response_observation"], "timeout_no_complete_frame")
        self.assertTrue(result["end_write_completed"])
        value.close.assert_called_once()

    def test_partial_frame_is_retained_in_timeout_result(self):
        value = client()
        value.reader.buffer.extend(b"\xff\x56\x55")
        value._read_frame = Mock(side_effect=ResponseTimeout("timeout"))
        result = value.finish()
        self.assertEqual(result["end_response_observation"], "timeout_with_partial_frame")
        self.assertEqual(result["end_response_partial_frame_hex"], "ff5655")

    def test_malformed_frame_is_recorded_and_timeout_still_returns(self):
        value = client()
        value._read_frame = Mock(side_effect=[ProtocolError("invalid escape"), ResponseTimeout("timeout")])
        result = value.finish()
        self.assertEqual(result["end_response_framing_errors"], ["invalid escape"])
        self.assertEqual(result["end_response_observation"], "timeout_no_complete_frame")
        self.assertEqual(value._write_raw.call_count, 1)

    def test_declared_length_mismatch_is_not_treated_as_marker(self):
        value = client()
        malformed = bytes.fromhex("5655420004c10100")
        value._read_frame = Mock(side_effect=[malformed, ResponseTimeout("timeout")])
        result = value.finish()
        self.assertFalse(result["end_response_marker_observed"])
        self.assertEqual(result["end_response_framing_errors"], [
            "Maker frame length mismatch: declared 4, received 3"
        ])

    def test_fragmented_wire_frame_is_reassembled_by_existing_reader(self):
        class FragmentedDevice:
            def __init__(self, chunks):
                self.chunks = iter(chunks)

            def read(self, endpoint, size, timeout):
                self.assertions.append((endpoint, size, timeout))
                return next(self.chunks)

            assertions = []

        wire = frame(bytes.fromhex("565542"), b"\xc1\x01\x00")
        split = 4
        value = client()
        device = FragmentedDevice([wire[:split], wire[split:]])
        value.dev = device
        decoded = value._read_frame(timeout_ms=250)
        self.assertEqual(decoded, FUJITSU_G5_END_FRAME)
        self.assertEqual(len(device.assertions), 2)
        self.assertTrue(all(row[0] == 0x82 for row in device.assertions))

    def test_transport_disconnect_does_not_block_later_transition_verification(self):
        value = client()
        value._read_frame = Mock(side_effect=TransportError("device disconnected"))
        result = value.finish()
        self.assertEqual(result["end_response_observation"], "transport_error")
        self.assertIn("disconnected", result["end_response_transport_error"])
        self.assertTrue(result["end_write_completed"])
        value.close.assert_called_once()

    def test_write_failure_is_one_attempt_and_still_closes(self):
        value = client()
        value._write_raw.side_effect = TransportError("short USB write")
        value._read_frame = Mock()
        with self.assertRaises(TransportError):
            value.finish()
        value._write_raw.assert_called_once()
        value._read_frame.assert_not_called()
        value.close.assert_called_once()

    def test_successful_finish_disposes_real_client_resources(self):
        value = client()
        device = Mock()
        value.dev = device
        value.usb_util = SimpleNamespace(dispose_resources=Mock())
        value.close = MakerCmdClient.close.__get__(value, MakerCmdClient)
        value.reader.buffer.extend(b"\xff\x56")
        value._read_frame = Mock(return_value=FUJITSU_G5_END_FRAME)
        value.finish()
        value.usb_util.dispose_resources.assert_called_once_with(device)
        self.assertIsNone(value.dev)
        self.assertEqual(value.reader.buffer, bytearray())

    def test_finish_timeout_does_not_skip_existing_usb_transition_verification(self):
        fake_device = SimpleNamespace(bus=1, address=7)
        fake_client = Mock()
        fake_client.finish.return_value = {
            "end_write_completed": True,
            "end_response_observation": "timeout_no_complete_frame",
            "end_response_marker_observed": False,
        }
        args = SimpleNamespace(
            vendor="fujitsu", protocol="G5", vid=0x04C5, pid=0x1285,
            normal_pid=None, timeout=5, reboot_timeout=120, port=0,
            output=None, verbose=False, serial_port=None, baud=115200,
        )
        with tempfile.TemporaryDirectory() as temporary:
            args.output = Path(temporary) / "finish"
            with (
                unittest.mock.patch.object(finish_module, "inventory", return_value=[fake_device]),
                unittest.mock.patch.object(finish_module.usb.util, "dispose_resources"),
                unittest.mock.patch.object(finish_module, "MakerCmdClient", return_value=fake_client),
                unittest.mock.patch.object(finish_module, "wait_reboot") as wait_reboot,
            ):
                result = finish_module.run(args)
        wait_reboot.assert_called_once()
        self.assertEqual(result["end_response_observation"], "timeout_no_complete_frame")
        self.assertTrue(result["finalize_written"])
        self.assertTrue(result["complete"])
        fake_client.close.assert_called_once()

    def test_non_g5_fujitsu_behavior_does_not_add_bulk_read(self):
        value = client(protocol="G4")
        value._read_frame = Mock()
        result = value.finish()
        self.assertIsNone(result)
        value._read_frame.assert_not_called()
        value._write_raw.assert_called_once()

    def test_other_fujitsu_usb_identity_does_not_add_bulk_read(self):
        value = MakerCmdClient(0x1234, 0x5678, 5, 120, protocol="G5", vendor="fujitsu")
        value._write_raw = Mock()
        value._read_frame = Mock()
        value.close = Mock()
        result = value.finish()
        self.assertIsNone(result)
        value._read_frame.assert_not_called()
        value._write_raw.assert_called_once()

    def test_non_fujitsu_behavior_does_not_add_bulk_read(self):
        value = client(protocol="G2", vendor="sony")
        value._read_frame = Mock()
        result = value.finish()
        self.assertIsNone(result)
        value._read_frame.assert_not_called()
        value._write_raw.assert_called_once()


if __name__ == "__main__":
    unittest.main()
