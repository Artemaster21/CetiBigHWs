
from whois_as import get_as_number


def main():
    addresses = [
        "1.1.1.1",
        "8.8.8.8",
        "9.9.9.9",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888"
    ]

    for address in addresses:
        as_number = get_as_number(address)

        if as_number is None:
            print(f"{address}: AS не определён")
        else:
            print(f"{address}: AS{as_number}")


if __name__ == "__main__":
    main()
