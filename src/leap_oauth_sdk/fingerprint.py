"""Print an office HTTP deployment's public fingerprint without opening its store."""

import argparse

from .errors import ConfigurationError
from .relay import deployment_fingerprint


def main() -> None:
    parser = argparse.ArgumentParser(
        description="读取当前 HTTP 中转部署的 16 位指纹。请在受信的部署终端执行。",
        allow_abbrev=False,
    )
    parser.add_argument("--origin", help="业务未设置 APP_ORIGIN 时指定 http://主机名")
    args = parser.parse_args()
    try:
        code = deployment_fingerprint(args.origin)
    except ConfigurationError as exc:
        parser.error(str(exc))
    print(code)


if __name__ == "__main__":
    main()
