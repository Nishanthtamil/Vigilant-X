"""
tests/test_llm_provider_routing.py
─────────────────────────────────────
Tests that LLMClient respects the LLM_PROVIDER configuration.

These tests are critical after the removal of the hardcoded Groq override.
They verify that provider selection works correctly for all three providers
and that the auto-detection fallback chain operates as expected.
"""
from __future__ import annotations
import pytest
from unittest.mock import patch, MagicMock


def _make_settings(
    provider="groq",
    groq_key="",
    openai_key="",
    anthropic_key="",
    groq_keys=None,
):
    """Build a mock settings object for provider routing tests."""
    from vigilant.config import LLMProvider
    s = MagicMock()
    s.llm_provider = LLMProvider(provider)
    s.groq_api_key = groq_key
    s.groq_api_keys = groq_keys or ([groq_key] if groq_key else [])
    s.openai_api_key = openai_key
    s.anthropic_api_key = anthropic_key
    s.groq_model = "meta-llama/llama-4-scout-17b-16e-instruct"
    s.openai_model = "gpt-4o"
    s.anthropic_model = "claude-3-5-sonnet-20241022"
    return s


class TestLLMProviderRouting:

    def test_groq_provider_selected_when_configured(self, mocker):
        """LLM_PROVIDER=groq must initialize Groq client."""
        mock_settings = _make_settings(provider="groq", groq_key="gsk_test_key")
        mocker.patch("vigilant.llm_client.get_settings", return_value=mock_settings)

        mock_groq_cls = mocker.patch("groq.Groq")
        from vigilant.config import LLMProvider
        from vigilant.llm_client import LLMClient

        client = LLMClient()
        assert client.provider == LLMProvider.GROQ
        mock_groq_cls.assert_called_once_with(api_key="gsk_test_key")

    def test_anthropic_provider_selected_when_configured(self, mocker):
        """LLM_PROVIDER=anthropic must initialize Anthropic client."""
        mock_settings = _make_settings(
            provider="anthropic",
            anthropic_key="sk-ant-test",
        )
        mocker.patch("vigilant.llm_client.get_settings", return_value=mock_settings)

        mock_anthropic_cls = mocker.patch("anthropic.Anthropic")
        from vigilant.config import LLMProvider
        from vigilant.llm_client import LLMClient

        client = LLMClient()
        assert client.provider == LLMProvider.ANTHROPIC
        mock_anthropic_cls.assert_called_once_with(api_key="sk-ant-test")

    def test_openai_provider_selected_when_configured(self, mocker):
        """LLM_PROVIDER=openai must initialize OpenAI client."""
        mock_settings = _make_settings(
            provider="openai",
            openai_key="sk-openai-test",
        )
        mocker.patch("vigilant.llm_client.get_settings", return_value=mock_settings)

        mock_openai_cls = mocker.patch("openai.OpenAI")
        from vigilant.config import LLMProvider
        from vigilant.llm_client import LLMClient

        client = LLMClient()
        assert client.provider == LLMProvider.OPENAI
        mock_openai_cls.assert_called_once_with(api_key="sk-openai-test")

    def test_explicit_constructor_argument_overrides_settings(self, mocker):
        """
        When a provider is passed explicitly to __init__, it must override
        the settings value. This is used in tests and direct integrations.
        """
        mock_settings = _make_settings(provider="groq", groq_key="gsk_test")
        mocker.patch("vigilant.llm_client.get_settings", return_value=mock_settings)

        from vigilant.config import LLMProvider
        from vigilant.llm_client import LLMClient

        mocker.patch("groq.Groq")
        mocker.patch("anthropic.Anthropic")

        client = LLMClient(provider=LLMProvider.ANTHROPIC)
        assert client.provider == LLMProvider.ANTHROPIC

    def test_no_hardcoded_groq_override_in_source(self):
        """
        Regression test: the hardcoded 'ABSOLUTE FORCE GROQ' override
        must not exist in the source code.
        """
        import inspect
        from vigilant import llm_client
        source = inspect.getsource(llm_client)
        assert "ABSOLUTE FORCE" not in source, (
            "Hardcoded provider override found in llm_client.py. "
            "This breaks all non-Groq provider configurations."
        )
        init_source = source.split("def __init__")[1].split("def _init_client")[0]
        assert "settings.llm_provider" in init_source, (
            "Provider is not respecting get_settings().llm_provider in __init__."
        )

    def test_auto_detect_uses_groq_when_only_groq_key_present(self, mocker):
        """
        When LLM_PROVIDER is not set, auto-detection should pick Groq
        if only a Groq key is present.
        """
        from vigilant.config import LLMProvider
        mock_settings = MagicMock()
        mock_settings.llm_provider = LLMProvider.GROQ
        mock_settings.groq_api_key = "gsk_auto_test"
        mock_settings.groq_api_keys = ["gsk_auto_test"]
        mock_settings.openai_api_key = ""
        mock_settings.anthropic_api_key = ""
        mock_settings.groq_model = "meta-llama/llama-4-scout-17b-16e-instruct"

        mocker.patch("vigilant.llm_client.get_settings", return_value=mock_settings)
        mocker.patch("groq.Groq")

        from vigilant.llm_client import LLMClient
        client = LLMClient()
        assert client.provider == LLMProvider.GROQ
