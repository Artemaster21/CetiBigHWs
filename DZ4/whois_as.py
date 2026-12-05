
import socket
import ipaddress


RADB_SERVER = "whois.radb.net"
CYMRU_SERVER = "whois.cymru.com"

WHOIS_PORT = 43
WHOIS_TIMEOUT = 3.0
MAX_RESPONSE_SIZE = 262144

_as_cache = {}


def receive_response(connection):
    """Читает ответ WHOIS-сервера."""

    response = bytearray()

    while len(response) < MAX_RESPONSE_SIZE:
        chunk = connection.recv(4096)

        if not chunk:
            break

        response.extend(chunk)

    return response.decode("utf-8", errors="replace")


def send_whois_request(server, request):
    """Отправляет WHOIS-запрос."""

    with socket.create_connection(
        (server, WHOIS_PORT),
        timeout=WHOIS_TIMEOUT
    ) as connection:

        connection.settimeout(WHOIS_TIMEOUT)
        connection.sendall(request.encode("ascii"))

        return receive_response(connection)


def parse_radb_response(response, ip):
    """Извлекает AS из ответа RADB."""

    # Приводим CRLF и CR к единому формату.
    response = response.replace("\r\n", "\n").replace("\r", "\n")

    matching_routes = []

    for block in response.split("\n\n"):
        route = None
        origin = None

        for line in block.splitlines():
            line = line.strip()

            if line.startswith("route:") or line.startswith("route6:"):
                route = line.split(":", 1)[1].strip()

            elif line.startswith("origin:"):
                origin = line.split(":", 1)[1].strip()

        if route is None or origin is None:
            continue

        if not origin.upper().startswith("AS"):
            continue

        as_number = origin[2:].strip()

        if not as_number.isdigit() or as_number == "0":
            continue

        try:
            network = ipaddress.ip_network(route, strict=False)
        except ValueError:
            continue

        if ip.version != network.version:
            continue

        if ip not in network:
            continue

        matching_routes.append(
            (network.prefixlen, as_number)
        )

    if not matching_routes:
        return None

    longest_prefix = max(
        prefix_length
        for prefix_length, _ in matching_routes
    )

    matching_as = {
        as_number
        for prefix_length, as_number in matching_routes
        if prefix_length == longest_prefix
    }

    if len(matching_as) != 1:
        return None

    return matching_as.pop()


def query_radb(ip):
    """Получает AS через RADB."""

    try:
        response = send_whois_request(
            RADB_SERVER,
            f"{ip}\r\n"
        )

        return parse_radb_response(response, ip)

    except (OSError, TimeoutError):
        return None


def parse_cymru_response(response):
    """Извлекает AS из ответа Cymru."""

    for line in response.splitlines():
        line = line.strip()

        if not line or "|" not in line:
            continue

        fields = [
            field.strip()
            for field in line.split("|")
        ]

        if not fields:
            continue

        as_number = fields[0]

        if as_number.isdigit() and as_number != "0":
            return as_number

    return None


def query_cymru(ip):
    """Получает AS через резервный сервер Cymru."""

    try:
        response = send_whois_request(
            CYMRU_SERVER,
            f" -v {ip}\r\n"
        )

        return parse_cymru_response(response)

    except (OSError, TimeoutError):
        return None


def query_whois(ip_address):
    """Получает AS для IP-адреса."""

    try:
        ip = ipaddress.ip_address(ip_address)
    except ValueError:
        return None

    ip_string = str(ip)

    if ip_string in _as_cache:
        return _as_cache[ip_string]

    if not ip.is_global:
        _as_cache[ip_string] = None
        return None

    result = query_radb(ip)

    if result is None:
        result = query_cymru(ip)

    _as_cache[ip_string] = result

    return result


def get_as_number(ip_address):
    """Возвращает номер автономной системы."""

    return query_whois(ip_address)
