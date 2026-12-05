
from arguments import parse_arguments


def main():
    config = parse_arguments()

    print("IP:", config.target_ip)
    print("Версия IP:", config.target_ip.version)
    print("Протокол:", config.protocol)
    print("Таймаут:", config.timeout)
    print("Порт:", config.port)
    print("Максимум переходов:", config.max_hops)
    print("Показывать AS:", config.show_as)


if __name__ == "__main__":
    main()
