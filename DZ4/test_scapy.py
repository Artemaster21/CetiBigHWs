from scapy.all import (
    IP, IPv6,
    ICMP, ICMPv6EchoRequest,
    TCP, UDP,
    sr1, conf
)


def test_ipv4(protocol, packet):
    target = "1.1.1.1"

    print(f"\nIPv4 {protocol}")
    print("Target:", target)

    try:
        response = sr1(
            IP(dst=target, ttl=1) / packet,
            timeout=3,
            verbose=0
        )

        if response is None:
            print("No response (timeout)")
        else:
            print("Response:", response.summary())

            if IP in response:
                print("Router IP:", response[IP].src)

            if ICMP in response:
                print("ICMP type:", response[ICMP].type)
                print("ICMP code:", response[ICMP].code)

    except Exception as error:
        print("Error:", error)


def test_ipv6():
    target = "2606:4700:4700::1111"

    print("\nIPv6 ICMP")
    print("Target:", target)

    try:
        response = sr1(
            IPv6(dst=target, hlim=1) / ICMPv6EchoRequest(),
            timeout=3,
            verbose=0
        )

        if response is None:
            print("No response (timeout)")
        else:
            print("Response:", response.summary())

            if IPv6 in response:
                print("Router IP:", response[IPv6].src)

    except Exception as error:
        print("Error:", error)


def main():
    conf.verb = 0

    test_ipv4("ICMP", ICMP())
    test_ipv4("UDP", UDP(dport=33434))
    test_ipv4("TCP", TCP(dport=443, flags="S"))

    test_ipv6()


if __name__ == "__main__":
    main()
