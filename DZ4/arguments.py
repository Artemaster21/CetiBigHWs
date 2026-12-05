
import argparse
import ipaddress
import math

from dataclasses import dataclass
from typing import Sequence


DEFAULT_TIMEOUT = 2.0
DEFAULT_MAX_HOPS = 30

DEFAULT_TCP_PORT = 80
DEFAULT_UDP_PORT = 33434

MAX_TIMEOUT = 60.0
MAX_HOPS = 255


@dataclass
class TracerouteConfig:
    target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    protocol: str
    timeout: float
    port: int | None
    max_hops: int
    show_as: bool


class UniqueOptionAction(argparse.Action):
    """Запрещает повторное использование параметра."""

    def __call__(self, parser, namespace, values, option_string=None):
        marker = self.dest + "_was_set"

        if getattr(namespace, marker, False):
            parser.error(f"Параметр {option_string} нельзя указывать несколько раз")

        setattr(namespace, marker, True)
        setattr(namespace, self.dest, values)


class UniqueFlagAction(argparse.Action):
    """Запрещает повторное использование флага."""

    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(
            option_strings,
            dest,
            nargs=0,
            **kwargs
        )

    def __call__(self, parser, namespace, values, option_string=None):
        marker = self.dest + "_was_set"

        if getattr(namespace, marker, False):
            parser.error(f"Флаг {option_string} нельзя указывать несколько раз")

        setattr(namespace, marker, True)
        setattr(namespace, self.dest, True)


def parse_timeout(value: str) -> float:
    """Проверяет таймаут."""

    try:
        timeout = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "таймаут должен быть числом"
        )

    if not math.isfinite(timeout):
        raise argparse.ArgumentTypeError(
            "таймаут должен быть конечным числом"
        )

    if timeout <= 0:
        raise argparse.ArgumentTypeError(
            "таймаут должен быть больше нуля"
        )

    if timeout > MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(
            f"таймаут не должен превышать {MAX_TIMEOUT} секунд"
        )

    return timeout


def parse_port(value: str) -> int:
    """Проверяет номер порта."""

    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "порт должен быть целым числом"
        )

    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(
            "порт должен находиться в диапазоне от 1 до 65535"
        )

    return port


def parse_max_hops(value: str) -> int:
    """Проверяет максимальное количество переходов."""

    try:
        hops = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "количество переходов должно быть целым числом"
        )

    if not 1 <= hops <= MAX_HOPS:
        raise argparse.ArgumentTypeError(
            f"количество переходов должно быть от 1 до {MAX_HOPS}"
        )

    return hops


def create_parser() -> argparse.ArgumentParser:
    """Создаёт парсер аргументов командной строки."""

    parser = argparse.ArgumentParser(
        prog="traceroute",
        description="Утилита для определения маршрута до IP-адреса"
    )

    parser.add_argument(
        "-t",
        type=parse_timeout,
        default=DEFAULT_TIMEOUT,
        action=UniqueOptionAction,
        metavar="SECONDS",
        help=f"таймаут ожидания ответа (по умолчанию {DEFAULT_TIMEOUT} с)"
    )

    parser.add_argument(
        "-p",
        type=parse_port,
        default=None,
        action=UniqueOptionAction,
        metavar="PORT",
        help="порт назначения для TCP или UDP"
    )

    parser.add_argument(
        "-n",
        type=parse_max_hops,
        default=DEFAULT_MAX_HOPS,
        action=UniqueOptionAction,
        metavar="NUMBER",
        help=f"максимальное количество переходов (по умолчанию {DEFAULT_MAX_HOPS})"
    )

    parser.add_argument(
        "-v",
        action=UniqueFlagAction,
        default=False,
        help="вывод номера автономной системы для каждого IP"
    )

    parser.add_argument(
        "ip_address",
        metavar="IP_ADDRESS",
        help="IP-адрес назначения"
    )

    parser.add_argument(
        "protocol",
        choices=("tcp", "udp", "icmp"),
        help="протокол отправки пакетов"
    )

    return parser


def parse_arguments(
    argv: Sequence[str] | None = None
) -> TracerouteConfig:
    """Разбирает аргументы и возвращает настройки traceroute."""

    parser = create_parser()
    args = parser.parse_args(argv)

    # Проверяем IP-адрес.
    try:
        target_ip = ipaddress.ip_address(args.ip_address)
    except ValueError:
        parser.error(
            f"некорректный IP-адрес: {args.ip_address}"
        )

    # ICMP не использует порт назначения.
    if args.protocol == "icmp":
        if args.p is not None:
            parser.error(
                "параметр -p нельзя использовать с протоколом ICMP"
            )

        port = None

    # Для TCP и UDP выбираем порт.
    elif args.protocol == "tcp":
        port = args.p if args.p is not None else DEFAULT_TCP_PORT

    else:
        port = args.p if args.p is not None else DEFAULT_UDP_PORT

    return TracerouteConfig(
        target_ip=target_ip,
        protocol=args.protocol,
        timeout=args.t,
        port=port,
        max_hops=args.n,
        show_as=args.v
    )
