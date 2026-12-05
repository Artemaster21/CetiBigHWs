
from scapy.all import IP, TCP, ICMP, sr1


def main():
    target = "1.1.1.1"
    port = 443

    packet = (
        IP(dst=target, ttl=1)
        / TCP(dport=port, flags="S")
    )

    print(f"Отправляем TCP SYN на {target}:{port}, TTL=1...")

    try:
        response = sr1(
            packet,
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
        print("Это не обязательно означает, что TCP не работает.")
        return

    print(f"Ответ от: {response.src}")

    if response.haslayer(ICMP):
        icmp = response[ICMP]
        print(f"ICMP type: {icmp.type}")
        print(f"ICMP code: {icmp.code}")

        if icmp.type == 11:
            print("Успех! Получен Time Exceeded.")
        elif icmp.type == 3:
            print("Получен Destination Unreachable.")

    elif response.haslayer(TCP):
        tcp = response[TCP]
        print(f"TCP flags: {tcp.flags}")
        print("Получен TCP-ответ.")

    print(f"Полный ответ: {response.summary()}")


if __name__ == "__main__":
    main()
