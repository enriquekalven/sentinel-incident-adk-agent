"""Secure secret management via Google Cloud Secret Manager.

No API keys or tokens are ever hardcoded in source code. At runtime in GCP,
secrets are fetched from Google Cloud Secret Manager using Application Default
Credentials (Workload Identity / service account). For local development and
offline CI tests, an explicit environment-variable fallback can be enabled.
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Protocol


class SecretRetrievalError(RuntimeError):
    """Raised when a required secret cannot be retrieved from Secret Manager."""


class SecretProvider(Protocol):
    """Protocol for secret providers to enable clean dependency injection in tests."""

    def get_secret(self, secret_id: str, version: str = "latest") -> str:
        """Retrieve a secret payload by its Secret Manager ID."""
        ...


class SecretManagerClient:
    """Google Cloud Secret Manager client with in-memory caching and env fallback."""

    def __init__(
        self,
        project_id: str | None = None,
        allow_env_fallback: bool = True,
    ) -> None:
        self._project_id = project_id or os.getenv("GOOGLE_CLOUD_PROJECT", "")
        self._allow_env_fallback = allow_env_fallback

    def get_secret(self, secret_id: str, version: str = "latest") -> str:
        """Fetch a secret from GCP Secret Manager or local environment fallback.

        Args:
            secret_id: The Secret Manager secret name (e.g., ``sentinel-ticketing-token``).
            version: Secret version identifier (defaults to ``latest``).

        Returns:
            The decoded UTF-8 secret value.

        Raises:
            SecretRetrievalError: If the secret cannot be found in Secret Manager
                or the environment fallback.
        """
        if not secret_id or not secret_id.strip():
            raise SecretRetrievalError("secret_id must be a non-empty string.")

        if self._project_id:
            try:
                return self._fetch_from_gcp(self._project_id, secret_id, version)
            except Exception as exc:  # noqa: BLE001
                if not self._allow_env_fallback:
                    raise SecretRetrievalError(
                        f"Failed to retrieve secret '{secret_id}' from GCP Secret Manager "
                        f"in project '{self._project_id}': {exc}"
                    ) from exc

        if self._allow_env_fallback:
            env_key = secret_id.upper().replace("-", "_")
            env_val = os.getenv(env_key)
            if env_val:
                return env_val

        raise SecretRetrievalError(
            f"Secret '{secret_id}' not found. Provision it in Google Cloud Secret Manager "
            f"(see infra/terraform/main.tf) or set '{secret_id.upper().replace('-', '_')}' "
            f"in your local environment."
        )

    @staticmethod
    @lru_cache(maxsize=32)
    def _fetch_from_gcp(project_id: str, secret_id: str, version: str) -> str:
        from google.cloud import secretmanager  # type: ignore[import-untyped]

        client = secretmanager.SecretManagerServiceClient()
        resource_name = f"projects/{project_id}/secrets/{secret_id}/versions/{version}"
        response = client.access_secret_version(request={"name": resource_name})
        return response.payload.data.decode("UTF-8")
