"""GAI CLI entry point."""
import sys


def main(argv: list[str] | None = None) -> int:
    """Print GAI interface guidance. Operational jobs live in scripts/."""
    sys.stdout.write(
        "GAI (GNOC AI Agent) platform.\n"
        "Standalone operational jobs are executable scripts located in the scripts/ directory.\n"
        "See docs/scripts/README.md for the complete script index.\n"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
