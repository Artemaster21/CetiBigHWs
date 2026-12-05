
from scapy.all import IP, ICMP, sr1


def main():
    target = "1.1.1.1"

    print(f"Отправляем ICMP-пакет на {target} с TTL=1...")

    try:
        response = sr1(
            IP(dst=target, ttl=1) / ICMP(),
            timeout=4,
            verbose=0
        )
    except PermissionError:
        print("Ошибка: нужны права root.")
        return
    except Exception as error:
        print(f"Ошибка Scapy: {error}")
        return

    if response is None:
        print("Ответ не получен.")
        print("Возможно, WSL2 или сеть блокирует ICMP.")
        return

    print(f"Получен ответ от: {response.src}")

    if response.haslayer(ICMP):
        icmp = response[ICMP]

        print(f"ICMP type: {icmp.type}")
        print(f"ICMP code: {icmp.code}")

        if icmp.type == 11:
            print("Успех! Получен Time Exceeded.")
        elif icmp.type == 3:
            print("Получен Destination Unreachable.")
        elif icmp.type == 0:
            print("Получен Echo Reply.")

    print(f"Полный ответ: {response.summary()}")


if __name__ == "__main__":
    main()
