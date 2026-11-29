"""Shared pytest configuration."""


def pytest_configure(config):  # type: ignore[no-untyped-def]
    config.addinivalue_line(
        "markers",
        "integration: needs Docker or external tools (skip with -m 'not integration')",
    )
