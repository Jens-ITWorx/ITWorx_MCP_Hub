"""Control-plane projection for registered Gitea repositories."""

from .registry import GiteaRegistration, registration_from_project

__all__ = ["GiteaRegistration", "registration_from_project"]
