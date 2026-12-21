"""
HTTP Strict Transport Security – checks if it is offered.
Analyses the HSTS item of a testssl JSON report to tell
whether the target server offers HSTS or not.

Contains:
- HSTS class for performing the detection test.
- run() function as an entry point for running the test.

Usage:
    run(args, ptjsonlib)
"""

import re
from ptlibs import ptjsonlib
from ptlibs.ptprinthelper import ptprint
from helpers.descriptions import DESCRIPTION_MAP

__TESTLABEL__ = "Testing if HSTS is offered:"


class HSTS:
    """
    HSTS checks if HSTS is offered.

    It consumes the JSON output from testssl and check if HSTS is offered.
    """
    ERROR_NUM = -1

    def __init__(self, args: object, ptjsonlib: object, helpers: object, testssl_result: dict) -> None:
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.helpers = helpers
        self.testssl_result = testssl_result

    def run(self) -> None:
        """Run the HSTS module"""
        ptprint(__TESTLABEL__, "TITLE", not self.args.json, colortext=True)
        try:
            http_url = "http://" + self.args.domain.split("://")[-1]
            response = self.helpers.http_client.send_request(http_url, allow_redirects=True, timeout=10, max_retries=0)
            hsts_header = response.headers.get("strict-transport-security", None)
            self.response_info = f"Response of {response.url}: {response.status_code} {response.reason or ''}".strip()
            if not hsts_header:
                ptprint(f"{'Strict-Transport-Security header':<44} not offered", "VULN", not self.args.json, indent=4)
                self.ptjsonlib.add_vulnerability("PTV-WEB-HTTP-HSTSMIS", poc=self.helpers.ptssl_poc(
                    "Strict-Transport-Security header", "not offered", self.response_info,
                    "Strict-Transport-Security header is missing in the response"))
            else:
                ptprint(f"{'Strict-Transport-Security header':<44} offered", "OK", not self.args.json, indent=4)
                self.parse_hsts_header(hsts_header)
        except:
            ptprint(f"Error retrieving response for HSTS test", "ERROR", not self.args.json, indent=4)

    def parse_hsts_header(self, header_value: str) -> None:
        """
        Parses the `Strict-Transport-Security` header value and extracts the components: `max-age`,
        `includeSubDomains`, and `preload`. Calls `_print_result` to output the results.

        This method uses regular expressions to search for the presence of these components in
        the header value and updates the `attribs` dictionary accordingly.

        It also checks if the `max-age` is within a valid range and handles the `includeSubDomains`
        and `preload` attributes.

        :returns: None
        """

        # Regular expressions for HSTS header parameters
        max_age_pattern = re.compile(r'max-age=(\d+)')
        include_subdomains_pattern = re.compile(r'includeSubDomains')
        preload_pattern = re.compile(r'preload')

        self.attribs = {"max-age": None, "includeSubDomains": None, "preload": None}

        # Extracting max-age if present
        max_age_match = max_age_pattern.search(header_value)
        if max_age_match:
            max_age = int(max_age_match.group(1))
            self.attribs["max-age"] = max_age
        else:
            ptprint(f"missing max-age", "VULN", not self.args.json, indent=4)

        # PoC details: the response and the header the finding is based on
        poc_details = (self.response_info, f"Strict-Transport-Security: {header_value}")

        # Print max-age
        if self.attribs["max-age"]:
            value = self.attribs["max-age"]
            if value < 2592000:
                ptprint(f"{'max-age':<44} value is too small ({self.attribs['max-age']}), recommended value least 31536000", "VULN", not self.args.json, indent=4)
                self.ptjsonlib.add_vulnerability("PTV-WEB-HTTP-HSTSINV", poc=self.helpers.ptssl_poc(
                    "max-age", f"value is too small ({value}), recommended value least 31536000", *poc_details))
            elif value < 31536000:
                ptprint(f"{'max-age':<44} value is smaller than recommended ({self.attribs['max-age']}), recommended value least 31536000", "VULN", not self.args.json, indent=4)
                self.ptjsonlib.add_vulnerability("PTV-WEB-HTTP-HSTSINV", poc=self.helpers.ptssl_poc(
                    "max-age", f"value is smaller than recommended ({value}), recommended value least 31536000", *poc_details))
            else:
                ptprint(f"{'max-age':<44} value offered ({self.attribs['max-age']})", "OK", not self.args.json, indent=4)

        # Checking for includeSubDomains and preload
        self.attribs["includeSubDomains"] = bool(include_subdomains_pattern.search(header_value))
        self.attribs["preload"] = bool(preload_pattern.search(header_value))

        if self.attribs["preload"]:
            ptprint(f"{'preload':<44} offered", "OK", not self.args.json, indent=4)
        else:
            ptprint(f"{'preload':<44} not offered", "VULN", not self.args.json, indent=4)
            self.ptjsonlib.add_vulnerability("PTV-WEB-HTTP-HSTSPL", poc=self.helpers.ptssl_poc(
                "preload", "not offered", *poc_details))

        if self.attribs["includeSubDomains"]:
            ptprint(f"{'includeSubdomains':<44} offered", "OK", not self.args.json, indent=4)
        else:
            ptprint(f"{'includeSubdomains':<44} not offered", "VULN", not self.args.json, indent=4)
            self.ptjsonlib.add_vulnerability("PTV-WEB-HTTP-HSTSSD", poc=self.helpers.ptssl_poc(
                "includeSubdomains", "not offered", *poc_details))

def run(args, ptjsonlib, helpers, testssl_result):
    """Entry point for running the HSTS module (HTTP Strict Transport Security Test)."""
    HSTS(args, ptjsonlib, helpers, testssl_result).run()