"""Optional GitHub sign-in for a single authorized account."""

import os
from urllib.parse import quote, urlsplit

import httpx
from mcp.server.auth.provider import AccessToken


class CombinedTokenVerifier:
    def __init__(self, static, oauth):
        self.static = static
        self.oauth = oauth

    async def verify_token(self, token: str) -> AccessToken | None:
        if self.static is not None:
            access = await self.static.verify_token(token)
            if access is not None:
                return access
        return await self.oauth.verify_token(token)


def github_oauth_from_env():
    names = (
        "TELEGRAM_MCP_OAUTH_BASE_URL",
        "TELEGRAM_MCP_GITHUB_CLIENT_ID",
        "TELEGRAM_MCP_GITHUB_CLIENT_SECRET",
        "TELEGRAM_MCP_GITHUB_USER_ID",
    )
    if not any(name in os.environ for name in names):
        return None
    values = [os.getenv(name, "").strip() for name in names]
    if not all(values):
        raise ValueError(f"GitHub OAuth requires: {', '.join(names)}")
    base_url, client_id, client_secret, user_id = values
    base_url = base_url.rstrip("/")
    origin = urlsplit(base_url)
    if (
        origin.scheme != "https"
        or not origin.hostname
        or origin.username is not None
        or origin.path
        or origin.query
        or origin.fragment
    ):
        raise ValueError("TELEGRAM_MCP_OAUTH_BASE_URL must be an HTTPS origin")
    if not user_id.isascii() or not user_id.isdecimal() or int(user_id) < 1:
        raise ValueError("TELEGRAM_MCP_GITHUB_USER_ID must be a positive numeric GitHub ID")
    try:
        from fastmcp.server.auth import OAuthProxy, TokenVerifier
        from fastmcp.server.auth.auth import AccessToken as OAuthAccessToken
    except ImportError as exc:
        raise ValueError("GitHub OAuth requires fastmcp-slim[server]==3.4.12") from exc

    class GitHubOwnerVerifier(TokenVerifier):
        async def verify_token(self, token: str) -> OAuthAccessToken | None:
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    response = await client.post(
                        f"https://api.github.com/applications/{quote(client_id, safe='')}/token",
                        auth=(client_id, client_secret),
                        headers={"Accept": "application/vnd.github+json"},
                        json={"access_token": token},
                    )
                response.raise_for_status()
                account = response.json().get("user") or {}
                if str(account.get("id")) != user_id:
                    return None
            except (httpx.HTTPError, ValueError, AttributeError):
                return None
            return OAuthAccessToken(
                token=token, client_id=client_id, subject=user_id, scopes=["read:user"]
            )

    return OAuthProxy(
        upstream_authorization_endpoint="https://github.com/login/oauth/authorize",
        upstream_token_endpoint="https://github.com/login/oauth/access_token",
        upstream_client_id=client_id,
        upstream_client_secret=client_secret,
        token_verifier=GitHubOwnerVerifier(required_scopes=["read:user"]),
        base_url=base_url,
        redirect_path="/auth/callback",
        allowed_client_redirect_uris=[
            "https://chatgpt.com/connector/oauth/*",
            "https://chatgpt.com/connector_platform_oauth_redirect",
        ],
        token_endpoint_auth_method="client_secret_post",
        forward_resource=False,
        enable_cimd=False,
    )
