
import sys

from arguments import parse_arguments
from probes import send_probe


def main():
    config = parse_arguments()

    ttl = 1

    print(f"Цель: {config.target_ip}")
    print(f"Протокол: {config.protocol}")
    print(f"TTL / Hop Limit: {ttl}")
    print("Отправляем пробу...")

    result = send_probe(config, ttl)

    print()
    print("Результат:")

    print("IP:", result.responder_ip)
    print("Время:", round(result.time_ms, 2), "мс")
    print("Достигнут адресат:", result.reached)
    print("Тип ответа:", result.response_type)


if __name__ == "__main__":
    main()
