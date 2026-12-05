
import unittest
import ipaddress

from types import SimpleNamespace

from scapy.all import (
    IP,
    IPv6,
    ICMP,
    ICMPv6EchoRequest,
    ICMPv6EchoReply,
    ICMPv6TimeExceeded,
    ICMPv6DestUnreach,
    TCP,
    UDP,
)

from probes import (
    analyze_ipv4_response,
    analyze_ipv6_response,
    matches_echo_reply,
)


def make_config(address, protocol, port=33434):
    """Создаёт настройки для тестовой пробы."""

    return SimpleNamespace(
        target_ip=ipaddress.ip_address(address),
        protocol=protocol,
        port=port
    )


class IPv4ProbeTests(unittest.TestCase):

    def test_ipv4_udp_response(self):
        config = make_config("1.1.1.1", "udp", 33434)

        sent = (
            IP(src="192.168.1.10", dst="1.1.1.1")
            / UDP(sport=50000, dport=33434)
        )

        response = (
            IP(src="1.1.1.1", dst="192.168.1.10")
            / UDP(sport=33434, dport=50000)
        )

        reached, response_type = analyze_ipv4_response(
            response,
            config,
            sent
        )

        self.assertTrue(reached)
        self.assertEqual(response_type, "udp_response")

    def test_ipv4_echo_reply(self):
        config = make_config("1.1.1.1", "icmp")

        sent = (
            IP(src="192.168.1.10", dst="1.1.1.1")
            / ICMP(type=8, id=1234, seq=5)
        )

        response = (
            IP(src="1.1.1.1", dst="192.168.1.10")
            / ICMP(type=0, id=1234, seq=5)
        )

        reached, response_type = analyze_ipv4_response(
            response,
            config,
            sent
        )

        self.assertTrue(reached)
        self.assertEqual(response_type, "echo_reply")

    def test_ipv4_echo_reply_wrong_id(self):
        config = make_config("1.1.1.1", "icmp")

        sent = (
            IP(src="192.168.1.10", dst="1.1.1.1")
            / ICMP(type=8, id=1234, seq=5)
        )

        response = (
            IP(src="1.1.1.1", dst="192.168.1.10")
            / ICMP(type=0, id=9999, seq=5)
        )

        reached, response_type = analyze_ipv4_response(
            response,
            config,
            sent
        )

        self.assertFalse(reached)
        self.assertEqual(response_type, "other")

    def test_ipv4_echo_reply_wrong_seq(self):
        config = make_config("1.1.1.1", "icmp")

        sent = (
            IP(src="192.168.1.10", dst="1.1.1.1")
            / ICMP(type=8, id=1234, seq=5)
        )

        response = (
            IP(src="1.1.1.1", dst="192.168.1.10")
            / ICMP(type=0, id=1234, seq=6)
        )

        reached, response_type = analyze_ipv4_response(
            response,
            config,
            sent
        )

        self.assertFalse(reached)
        self.assertEqual(response_type, "other")

    def test_ipv4_tcp_reset(self):
        config = make_config("1.1.1.1", "tcp", 443)

        sent = (
            IP(src="192.168.1.10", dst="1.1.1.1")
            / TCP(sport=50000, dport=443, flags="S")
        )

        response = (
            IP(src="1.1.1.1", dst="192.168.1.10")
            / TCP(sport=443, dport=50000, flags="RA")
        )

        reached, response_type = analyze_ipv4_response(
            response,
            config,
            sent
        )

        self.assertTrue(reached)
        self.assertEqual(response_type, "tcp_reset")

    def test_ipv4_tcp_syn_ack(self):
        config = make_config("1.1.1.1", "tcp", 443)

        sent = (
            IP(src="192.168.1.10", dst="1.1.1.1")
            / TCP(sport=50000, dport=443, flags="S")
        )

        response = (
            IP(src="1.1.1.1", dst="192.168.1.10")
            / TCP(
                sport=443,
                dport=50000,
                flags="SA",
                ack=1
            )
        )

        reached, response_type = analyze_ipv4_response(
            response,
            config,
            sent
        )

        self.assertTrue(reached)
        self.assertEqual(response_type, "tcp_syn_ack")

    def test_ipv4_time_exceeded(self):
        config = make_config("1.1.1.1", "udp", 33434)

        sent = (
            IP(src="192.168.1.10", dst="1.1.1.1")
            / UDP(sport=50000, dport=33434)
        )

        response = (
            IP(src="192.168.1.1", dst="192.168.1.10")
            / ICMP(type=11, code=0)
            / IP(src="192.168.1.10", dst="1.1.1.1")
            / UDP(sport=50000, dport=33434)
        )

        reached, response_type = analyze_ipv4_response(
            response,
            config,
            sent
        )

        self.assertFalse(reached)
        self.assertEqual(response_type, "time_exceeded")

    def test_ipv4_udp_port_unreachable(self):
        config = make_config("1.1.1.1", "udp", 33434)

        sent = (
            IP(src="192.168.1.10", dst="1.1.1.1")
            / UDP(sport=50000, dport=33434)
        )

        response = (
            IP(src="1.1.1.1", dst="192.168.1.10")
            / ICMP(type=3, code=3)
            / IP(src="192.168.1.10", dst="1.1.1.1")
            / UDP(sport=50000, dport=33434)
        )

        reached, response_type = analyze_ipv4_response(
            response,
            config,
            sent
        )

        self.assertTrue(reached)
        self.assertEqual(response_type, "port_unreachable")


class IPv6ProbeTests(unittest.TestCase):

    def test_ipv6_udp_response(self):
        config = make_config("2606:4700:4700::1111", "udp", 33434)

        sent = (
            IPv6(
                src="2001:db8::2",
                dst="2606:4700:4700::1111"
            )
            / UDP(sport=50000, dport=33434)
        )

        response = (
            IPv6(
                src="2606:4700:4700::1111",
                dst="2001:db8::2"
            )
            / UDP(sport=33434, dport=50000)
        )

        reached, response_type = analyze_ipv6_response(
            response,
            config,
            sent
        )

        self.assertTrue(reached)
        self.assertEqual(response_type, "udp_response")

    def test_ipv6_echo_reply(self):
        config = make_config("2606:4700:4700::1111", "icmp")

        sent = (
            IPv6(
                src="2001:db8::2",
                dst="2606:4700:4700::1111"
            )
            / ICMPv6EchoRequest(id=1234, seq=5)
        )

        response = (
            IPv6(
                src="2606:4700:4700::1111",
                dst="2001:db8::2"
            )
            / ICMPv6EchoReply(id=1234, seq=5)
        )

        reached, response_type = analyze_ipv6_response(
            response,
            config,
            sent
        )

        self.assertTrue(reached)
        self.assertEqual(response_type, "echo_reply")

    def test_ipv6_echo_reply_wrong_id(self):
        config = make_config("2606:4700:4700::1111", "icmp")

        sent = (
            IPv6(
                src="2001:db8::2",
                dst="2606:4700:4700::1111"
            )
            / ICMPv6EchoRequest(id=1234, seq=5)
        )

        response = (
            IPv6(
                src="2606:4700:4700::1111",
                dst="2001:db8::2"
            )
            / ICMPv6EchoReply(id=9999, seq=5)
        )

        reached, response_type = analyze_ipv6_response(
            response,
            config,
            sent
        )

        self.assertFalse(reached)
        self.assertEqual(response_type, "other")

    def test_ipv6_echo_reply_wrong_seq(self):
        config = make_config("2606:4700:4700::1111", "icmp")

        sent = (
            IPv6(
                src="2001:db8::2",
                dst="2606:4700:4700::1111"
            )
            / ICMPv6EchoRequest(id=1234, seq=5)
        )

        response = (
            IPv6(
                src="2606:4700:4700::1111",
                dst="2001:db8::2"
            )
            / ICMPv6EchoReply(id=1234, seq=6)
        )

        reached, response_type = analyze_ipv6_response(
            response,
            config,
            sent
        )

        self.assertFalse(reached)
        self.assertEqual(response_type, "other")

    def test_ipv6_tcp_reset(self):
        config = make_config("2606:4700:4700::1111", "tcp", 443)

        sent = (
            IPv6(
                src="2001:db8::2",
                dst="2606:4700:4700::1111"
            )
            / TCP(sport=50000, dport=443, flags="S")
        )

        response = (
            IPv6(
                src="2606:4700:4700::1111",
                dst="2001:db8::2"
            )
            / TCP(sport=443, dport=50000, flags="RA")
        )

        reached, response_type = analyze_ipv6_response(
            response,
            config,
            sent
        )

        self.assertTrue(reached)
        self.assertEqual(response_type, "tcp_reset")

    def test_ipv6_tcp_syn_ack(self):
        config = make_config("2606:4700:4700::1111", "tcp", 443)

        sent = (
            IPv6(
                src="2001:db8::2",
                dst="2606:4700:4700::1111"
            )
            / TCP(sport=50000, dport=443, flags="S")
        )

        response = (
            IPv6(
                src="2606:4700:4700::1111",
                dst="2001:db8::2"
            )
            / TCP(
                sport=443,
                dport=50000,
                flags="SA",
                ack=1
            )
        )

        reached, response_type = analyze_ipv6_response(
            response,
            config,
            sent
        )

        self.assertTrue(reached)
        self.assertEqual(response_type, "tcp_syn_ack")

    def test_ipv6_time_exceeded(self):
        config = make_config("2606:4700:4700::1111", "udp", 33434)

        sent = (
            IPv6(
                src="2001:db8::2",
                dst="2606:4700:4700::1111"
            )
            / UDP(sport=50000, dport=33434)
        )

        response = (
            IPv6(
                src="2001:db8::1",
                dst="2001:db8::2"
            )
            / ICMPv6TimeExceeded()
            / IPv6(
                src="2001:db8::2",
                dst="2606:4700:4700::1111"
            )
            / UDP(sport=50000, dport=33434)
        )

        reached, response_type = analyze_ipv6_response(
            response,
            config,
            sent
        )

        self.assertFalse(reached)
        self.assertEqual(response_type, "time_exceeded")

    def test_ipv6_udp_port_unreachable(self):
        config = make_config("2606:4700:4700::1111", "udp", 33434)

        sent = (
            IPv6(
                src="2001:db8::2",
                dst="2606:4700:4700::1111"
            )
            / UDP(sport=50000, dport=33434)
        )

        response = (
            IPv6(
                src="2606:4700:4700::1111",
                dst="2001:db8::2"
            )
            / ICMPv6DestUnreach(code=4)
            / IPv6(
                src="2001:db8::2",
                dst="2606:4700:4700::1111"
            )
            / UDP(sport=50000, dport=33434)
        )

        reached, response_type = analyze_ipv6_response(
            response,
            config,
            sent
        )

        self.assertTrue(reached)
        self.assertEqual(response_type, "port_unreachable")


if __name__ == "__main__":
    unittest.main()
