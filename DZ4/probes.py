
import ipaddress
import time
import errno
import secrets

from dataclasses import dataclass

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
    DNS,
    DNSQR,
    Raw,
    sr1,
    send,
    conf,
)

from arguments import TracerouteConfig


@dataclass
class ProbeResult:
    responder_ip: str | None
    time_ms: float
    reached: bool
    response_type: str


def check_route(config: TracerouteConfig):
    """Проверяет наличие маршрута до адресата."""

    if config.target_ip.version == 6:
        route = conf.route6.route(str(config.target_ip))

        interface, source, gateway = route

        if not interface or source == "::":
            raise OSError(
                errno.ENETUNREACH,
                f"Нет IPv6-маршрута до {config.target_ip}"
            )


def generate_source_port() -> int:
    """Генерирует случайный исходный порт."""

    return 49152 + secrets.randbelow(16384)


def build_packet(config: TracerouteConfig, ttl: int):
    """Создаёт пакет для одной пробы."""

    if not 1 <= ttl <= 255:
        raise ValueError(
            "TTL должен находиться в диапазоне от 1 до 255"
        )

    target = str(config.target_ip)

    if config.target_ip.version == 4:
        packet = IP(dst=target, ttl=ttl)
    else:
        packet = IPv6(dst=target, hlim=ttl)

    if config.protocol == "icmp":
        if config.target_ip.version == 4:
            return packet / ICMP()

        return packet / ICMPv6EchoRequest()

    source_port = generate_source_port()

    if config.protocol == "tcp":
        return packet / TCP(
            sport=source_port,
            dport=config.port,
            flags="S"
        )

    if config.protocol == "udp":
        udp_packet = UDP(
            sport=source_port,
            dport=config.port
        )

        if config.port == 53:
            dns_id = secrets.randbelow(65536)

            return (
                packet
                / udp_packet
                / DNS(
                    id=dns_id,
                    rd=1,
                    qd=DNSQR(
                        qname="example.com",
                        qtype="A"
                    )
                )
            )

        return packet / udp_packet / Raw(load=b"traceroute")

    raise ValueError(
        f"Неизвестный протокол: {config.protocol}"
    )


def is_target(response, config: TracerouteConfig) -> bool:
    """Проверяет, пришёл ли ответ непосредственно от адресата."""

    try:
        responder = ipaddress.ip_address(response.src)
        return responder == config.target_ip
    except ValueError:
        return False


def matches_transport_ports(
    response,
    sent_packet,
    layer_class
) -> bool:
    """Проверяет обратное соответствие TCP/UDP-портов."""

    received_transport = response.getlayer(layer_class)
    sent_transport = sent_packet.getlayer(layer_class)

    if received_transport is None or sent_transport is None:
        return False

    return (
        received_transport.sport == sent_transport.dport
        and received_transport.dport == sent_transport.sport
    )


def matches_echo_reply(
    response,
    sent_packet,
    request_class,
    reply_class
) -> bool:
    """Проверяет, соответствует ли Echo Reply отправленному запросу."""

    sent_echo = sent_packet.getlayer(request_class)
    received_echo = response.getlayer(reply_class)

    if sent_echo is None or received_echo is None:
        return False

    return (
        received_echo.id == sent_echo.id
        and received_echo.seq == sent_echo.seq
    )


def get_icmp_error_payload(response, ipv6: bool):
    """Возвращает вложенный пакет из ICMP-ошибки."""

    if ipv6:
        icmp_layer = response.getlayer(ICMPv6TimeExceeded)

        if icmp_layer is None:
            icmp_layer = response.getlayer(ICMPv6DestUnreach)

    else:
        icmp_layer = response.getlayer(ICMP)

        if icmp_layer is not None and icmp_layer.type not in (3, 11):
            return None

    if icmp_layer is None:
        return None

    return icmp_layer.payload


def find_quoted_network_layer(payload, ipv6: bool):
    """Находит вложенный IPv4- или IPv6-пакет."""

    current_layer = payload

    while (
        current_layer is not None
        and current_layer.__class__.__name__ != "NoPayload"
    ):
        layer_name = current_layer.__class__.__name__.lower()

        if ipv6:
            if layer_name in ("ipv6", "ipv6error"):
                return current_layer
        else:
            if layer_name in ("ip", "iperror"):
                return current_layer

        current_layer = current_layer.payload

    return None


def find_quoted_transport(network_layer, layer_class):
    """Находит вложенный TCP, UDP или ICMP-пакет."""

    current_layer = network_layer.payload
    expected_name = layer_class.__name__.lower()

    while (
        current_layer is not None
        and current_layer.__class__.__name__ != "NoPayload"
    ):
        current_name = current_layer.__class__.__name__.lower()

        if current_name.startswith(expected_name):
            return current_layer

        current_layer = current_layer.payload

    return None


def matches_quoted_packet(
    response,
    sent_packet,
    config: TracerouteConfig
) -> bool:
    """Проверяет, относится ли ICMP-ошибка к отправленной пробе."""

    ipv6 = config.target_ip.version == 6

    quoted_payload = get_icmp_error_payload(
        response,
        ipv6
    )

    if quoted_payload is None:
        return False

    quoted_network = find_quoted_network_layer(
        quoted_payload,
        ipv6
    )

    if quoted_network is None:
        return False

    if ipv6:
        sent_network = sent_packet.getlayer(IPv6)
    else:
        sent_network = sent_packet.getlayer(IP)

    if sent_network is None:
        return False

    if quoted_network.dst != sent_network.dst:
        return False

    if (
        sent_network.src is not None
        and sent_network.src not in ("0.0.0.0", "::")
        and quoted_network.src != sent_network.src
    ):
        return False

    if config.protocol == "tcp":
        layer_class = TCP

    elif config.protocol == "udp":
        layer_class = UDP

    else:
        if ipv6:
            layer_class = ICMPv6EchoRequest
        else:
            layer_class = ICMP

    sent_transport = sent_packet.getlayer(layer_class)

    quoted_transport = find_quoted_transport(
        quoted_network,
        layer_class
    )

    if sent_transport is None or quoted_transport is None:
        return False

    if config.protocol in ("tcp", "udp"):
        return (
            quoted_transport.sport == sent_transport.sport
            and quoted_transport.dport == sent_transport.dport
        )

    return (
        quoted_transport.type == sent_transport.type
        and getattr(quoted_transport, "id", None)
        == getattr(sent_transport, "id", None)
        and getattr(quoted_transport, "seq", None)
        == getattr(sent_transport, "seq", None)
    )


def reset_tcp_connection(response):
    """Сбрасывает полуоткрытое TCP-соединение после SYN-ACK."""

    if not response.haslayer(TCP):
        return

    tcp = response.getlayer(TCP)

    reset = TCP(
        sport=tcp.dport,
        dport=tcp.sport,
        flags="R",
        seq=tcp.ack
    )

    if response.haslayer(IP):
        packet = IP(
            src=response.dst,
            dst=response.src
        ) / reset

    elif response.haslayer(IPv6):
        packet = IPv6(
            src=response.dst,
            dst=response.src
        ) / reset

    else:
        return

    try:
        send(packet, verbose=0)
    except OSError:
        pass


def analyze_ipv4_response(
    response,
    config: TracerouteConfig,
    sent_packet
):
    """Анализирует ответ на IPv4-пробу."""

    if response.haslayer(ICMP):
        icmp = response.getlayer(ICMP)

        if icmp.type in (3, 11):
            if not matches_quoted_packet(
                response,
                sent_packet,
                config
            ):
                return False, "other"

        if icmp.type == 11:
            return False, "time_exceeded"

        if icmp.type == 3:
            if (
                config.protocol == "udp"
                and icmp.code == 3
                and is_target(response, config)
            ):
                return True, "port_unreachable"

            return False, "destination_unreachable"

        if (
            config.protocol == "icmp"
            and icmp.type == 0
            and is_target(response, config)
            and matches_echo_reply(
                response,
                sent_packet,
                ICMP,
                ICMP
            )
        ):
            return True, "echo_reply"

        return False, "other"

    if (
        config.protocol == "udp"
        and response.haslayer(UDP)
        and is_target(response, config)
        and matches_transport_ports(
            response,
            sent_packet,
            UDP
        )
    ):
        return True, "udp_response"

    if (
        config.protocol == "tcp"
        and response.haslayer(TCP)
        and is_target(response, config)
        and matches_transport_ports(
            response,
            sent_packet,
            TCP
        )
    ):
        flags = int(response.getlayer(TCP).flags)

        if flags & 0x12 == 0x12:
            return True, "tcp_syn_ack"

        if flags & 0x04:
            return True, "tcp_reset"

    return False, "other"


def analyze_ipv6_response(
    response,
    config: TracerouteConfig,
    sent_packet
):
    """Анализирует ответ на IPv6-пробу."""

    if response.haslayer(ICMPv6TimeExceeded):
        if not matches_quoted_packet(
            response,
            sent_packet,
            config
        ):
            return False, "other"

        return False, "time_exceeded"

    if response.haslayer(ICMPv6DestUnreach):
        unreachable = response.getlayer(ICMPv6DestUnreach)

        if not matches_quoted_packet(
            response,
            sent_packet,
            config
        ):
            return False, "other"

        if (
            config.protocol == "udp"
            and unreachable.code == 4
            and is_target(response, config)
        ):
            return True, "port_unreachable"

        return False, "destination_unreachable"

    if response.haslayer(ICMPv6EchoReply):
        if (
            config.protocol == "icmp"
            and is_target(response, config)
            and matches_echo_reply(
                response,
                sent_packet,
                ICMPv6EchoRequest,
                ICMPv6EchoReply
            )
        ):
            return True, "echo_reply"

        return False, "other"

    if (
        config.protocol == "udp"
        and response.haslayer(UDP)
        and is_target(response, config)
        and matches_transport_ports(
            response,
            sent_packet,
            UDP
        )
    ):
        return True, "udp_response"

    if (
        config.protocol == "tcp"
        and response.haslayer(TCP)
        and is_target(response, config)
        and matches_transport_ports(
            response,
            sent_packet,
            TCP
        )
    ):
        flags = int(response.getlayer(TCP).flags)

        if flags & 0x12 == 0x12:
            return True, "tcp_syn_ack"

        if flags & 0x04:
            return True, "tcp_reset"

    return False, "other"


def send_probe(
    config: TracerouteConfig,
    ttl: int
) -> ProbeResult:
    """Отправляет одну пробу и ожидает ответ."""

    check_route(config)

    packet = build_packet(config, ttl)

    start_time = time.monotonic()

    response = sr1(
        packet,
        timeout=config.timeout,
        verbose=0
    )

    elapsed_ms = (
        time.monotonic() - start_time
    ) * 1000

    if response is None:
        return ProbeResult(
            responder_ip=None,
            time_ms=elapsed_ms,
            reached=False,
            response_type="timeout"
        )

    if config.target_ip.version == 4:
        reached, response_type = analyze_ipv4_response(
            response,
            config,
            packet
        )
    else:
        reached, response_type = analyze_ipv6_response(
            response,
            config,
            packet
        )

    # Не показываем адрес, если ответ не прошёл проверку.
    if response_type == "other":
        return ProbeResult(
            responder_ip=None,
            time_ms=elapsed_ms,
            reached=False,
            response_type="other"
        )

    if (
        config.protocol == "tcp"
        and response_type == "tcp_syn_ack"
    ):
        reset_tcp_connection(response)

    return ProbeResult(
        responder_ip=response.src,
        time_ms=elapsed_ms,
        reached=reached,
        response_type=response_type
    )
