"""
HTTP Redirection Test – checks for redirection from http to https.

Contains:
- HTTPR class for performing the detection test.
- run() function as an entry point for running the test.

Usage:
    run(args, ptjsonlib, helpers, testssl_result)
"""

from ptlibs import ptjsonlib
from ptlibs.ptprinthelper import ptprint
from helpers.descriptions import DESCRIPTION_MAP

__TESTLABEL__ = "Testing HTTP redirection:"


class HTTPR:
    """
    HTTPR checks for redirection from http to https.
    """

    def __init__(self, args: object, ptjsonlib: object, helpers: object, testssl_result: dict) -> None:
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.helpers = helpers
        self.testssl_result = testssl_result

    def run(self) -> None:
        """Run the HTTPR module"""
        ptprint(__TESTLABEL__, "TITLE", not self.args.json, colortext=True)
        try:
            http_url = "http://" + self.args.domain.split("://")[-1]
            response = self.helpers.http_client.send_request(http_url, allow_redirects=False, timeout=10, max_retries=0)
        except:
            ptprint(f"Error retrieving response for HTTPR test", "ERROR", not self.args.json, indent=4)
            return

        # PoC detail: the response the finding is based on
        response_info = f"Response of {http_url}: {response.status_code} {response.reason or ''}".strip()

        if response.is_redirect:
            if response.status_code in [301, 308]:
                ptprint(f"{'HTTP redirect to HTTPS':<43}  OK", "OK", not self.args.json, indent=4)

            elif response.status_code in [302, 303, 307]:
                ptprint(f"{'HTTP redirect to HTTPS':<43}  temporary (not fully secured)", "WARNING", not self.args.json, indent=4)
                self.ptjsonlib.add_vulnerability(f'PTV-WEB-CRYPT-REDIRSC', poc=self.helpers.ptssl_poc(
                    "HTTP redirect to HTTPS", "temporary (not fully secured)",
                    response_info, f"Location: {response.headers.get('location', '')}"))
        else:
            ptprint(f"{'HTTP redirect to HTTPS':<43}  no redirection", "VULN", not self.args.json, indent=4)
            self.ptjsonlib.add_vulnerability(f'PTV-WEB-CRYPT-REDIR', poc=self.helpers.ptssl_poc(
                "HTTP redirect to HTTPS", "no redirection", response_info))


def run(args, ptjsonlib, helpers, testssl_result):
    """Entry point for running the HTTPR module (HTTP Redirection Test)."""
    HTTPR(args, ptjsonlib, helpers, testssl_result).run()