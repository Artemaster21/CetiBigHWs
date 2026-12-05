
import sys

from arguments import parse_arguments
from traceroute import run_traceroute


def main():
    try:
        config = parse_arguments()
        run_traceroute(config)

    except KeyboardInterrupt:
        print("\nТрассировка остановлена пользователем.", file=sys.stderr)

    except OSError as error:
        print(f"Ошибка сети: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
