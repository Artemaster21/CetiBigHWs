
import socket
from unittest.mock import patch

import whois_as


def test_both_servers_unavailable():
    """Проверяет поведение при отказе обоих WHOIS-серверов."""

    calls = []

    def unavailable_server(server, request):
        calls.append(server)
        raise socket.timeout("Тестовый таймаут")

    old_cache = whois_as._as_cache.copy()

    try:
        whois_as._as_cache.clear()

        with patch.object(
            whois_as,
            "send_whois_request",
            side_effect=unavailable_server
        ):
            result = whois_as.get_as_number("8.8.8.8")

            assert result is None, (
                f"Ожидался None, получено: {result}"
            )

            assert calls == [
                whois_as.RADB_SERVER,
                whois_as.CYMRU_SERVER
            ], f"Не оба сервера были проверены: {calls}"

            # Проверяем, что отрицательный результат кэшируется.
            calls_before = len(calls)

            second_result = whois_as.get_as_number("8.8.8.8")

            assert second_result is None
            assert len(calls) == calls_before, (
                "Повторный запрос не должен обращаться к серверам"
            )

    finally:
        whois_as._as_cache.clear()
        whois_as._as_cache.update(old_cache)

    print("OK: отказ обоих серверов обработан")
    print("OK: возвращается None")
    print("OK: отрицательный результат кэшируется")


def test_cymru_fallback():
    """Проверяет переход на Cymru при отказе RADB."""

    calls = []

    def mocked_request(server, request):
        calls.append(server)

        if server == whois_as.RADB_SERVER:
            raise socket.timeout("RADB недоступен")

        if server == whois_as.CYMRU_SERVER:
            return "13335 | 1.1.1.1 | US | arin | 1997-03-14"

        raise AssertionError(f"Неожиданный сервер: {server}")

    old_cache = whois_as._as_cache.copy()

    try:
        whois_as._as_cache.clear()

        with patch.object(
            whois_as,
            "send_whois_request",
            side_effect=mocked_request
        ):
            result = whois_as.get_as_number("1.1.1.1")

            assert result == "13335", (
                f"Ожидалась AS13335, получено: {result}"
            )

            assert calls == [
                whois_as.RADB_SERVER,
                whois_as.CYMRU_SERVER
            ]

    finally:
        whois_as._as_cache.clear()
        whois_as._as_cache.update(old_cache)

    print("OK: при отказе RADB используется Cymru")
    print("OK: номер AS получен из резервного ответа")


if __name__ == "__main__":
    test_both_servers_unavailable()
    test_cymru_fallback()

    print("\nВсе проверки WHOIS пройдены.")
