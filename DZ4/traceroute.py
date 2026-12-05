
from arguments import TracerouteConfig
from probes import send_probe
from whois_as import get_as_number


def run_traceroute(config: TracerouteConfig):
    """Выполняет трассировку маршрута до целевого адреса."""

    for ttl in range(1, config.max_hops + 1):
        result = send_probe(config, ttl)

        if result.responder_ip is None:
            print(f"{ttl} *")
        else:
            output = (
                f"{ttl} "
                f"{result.responder_ip} "
                f"{result.time_ms:.2f} ms"
            )

            if config.show_as:
                as_number = get_as_number(result.responder_ip)

                if as_number is None:
                    output += " [-]"
                else:
                    output += f" [{as_number}]"

            print(output)

        if result.reached:
            break
