"""
authentication/portal_browser.py — compatibility shim

PortalBrowser combines PortalAuthenticator and PortalCrawler into a single
class for callers that imported it before the split. Prefer importing the
specific class directly for new code.
"""

from .portal_authenticator import PortalAuthenticator
from .portal_crawler import PortalCrawler


class PortalBrowser(PortalAuthenticator, PortalCrawler):
    pass
