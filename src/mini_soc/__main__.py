"""Allow ``python -m mini_soc`` as an alternative to the ``mini-soc`` command."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
