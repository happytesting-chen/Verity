"""
checks/portal/portal_browser.py

PortalBrowser combines PortalAuthenticator and PortalCrawler into a single
class for checks that need both authentication and crawling/interaction
capabilities. Prefer importing the specific class directly for new code.
"""

from checks.portal.portal_authenticator import PortalAuthenticator
from checks.portal.portal_crawler import PortalCrawler


class PortalBrowser(PortalAuthenticator, PortalCrawler):
    pass
