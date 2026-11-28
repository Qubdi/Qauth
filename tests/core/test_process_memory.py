# SPDX-License-Identifier: Apache-2.0
"""Several copies of the server each hold a little in memory. Every such cache must expire fast, so a
change made through one copy reaches the others within a stated time (docs/SCALING.md lists them)."""

from qauth import authz, keys
from qauth.federation import sso
from qauth.tenancy import projects


def test_what_a_copy_remembers_is_stale_for_at_most_a_minute_except_what_the_provider_says() -> (
    None
):
    assert projects.ProjectService.ORIGINS_CACHE_SECONDS <= 10  # allowed origins (CORS)
    assert authz.CUSTOM_ROLE_REFRESH <= 10  # roles an administrator defined
    assert (
        keys.REFRESH_INTERVAL <= 60
    )  # the signing key table; an unknown key id reloads it within seconds
    assert keys.UNKNOWN_KID_RELOAD <= 5
    assert sso.JWKS_TTL <= 600 and sso.DISCOVERY_TTL <= 3600  # a provider's own documents, not ours
