"""
Helpers module for shared functionality used across test modules.
"""

import json
import os

from ptlibs.http.http_client import HttpClient
from ptlibs.ptprinthelper import ptprint

from helpers.descriptions import DESCRIPTION_MAP

class Helpers:
    def __init__(self, args: object, ptjsonlib: object, http_client: object):
        """
        Helpers provides utility methods for loading definition files
        and making HTTP requests in a consistent way across modules.
        """
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.http_client = http_client
        # Mode in which target offers encryption ("implicit TLS" or "STARTTLS"), None if not offered
        self.encryption = None
        # PoC blocks of the encryption check done by ptssl before the tests, used by the ENCRYPT test
        self.encryption_poc = []

    @staticmethod
    def testssl_poc(*items: dict) -> str:
        """
        Returns PoC of a vulnerability detected by testssl: which test it was and what testssl found.
        Every item (entry of testssl JSON output) is written as its own block, lines are separated by \\r\\n.
        """
        blocks = []
        for item in items:
            name = DESCRIPTION_MAP.get(item["id"], {}).get("name")
            lines = [
                f"Test: {name} ({item['id']})" if name and name != item["id"] else f"Test: {item['id']}",
                f"Finding: {item.get('finding', '')}",
                f"Severity: {item.get('severity', '')}",
            ]
            for key in ("cve", "cwe"):
                if item.get(key):
                    lines.append(f"{key.upper()}: {item[key]}")
            blocks.append("\r\n".join(lines))
        return "testssl.sh detected this vulnerability:\r\n" + "\r\n\r\n".join(blocks)

    @staticmethod
    def ptssl_poc(test: str, finding: str, *details: str) -> str:
        """
        Returns PoC of a vulnerability detected by ptssl itself (not by testssl): which test it was,
        what was found and optional details (e.g. the response the finding is based on).
        Lines are separated by \\r\\n.
        """
        return "\r\n".join(["ptssl detected this vulnerability:", f"Test: {test}", f"Finding: {finding}", *details])

    def fetch(self, url, allow_redirects=False):
        """
        Sends an HTTP GET request to the specified URL.

        Args:
            url (str): URL to fetch.
            allow_redirects (bool, optional): Whether to follow redirects. Defaults to False.

        Returns:
            Response: The HTTP response object.
        """
        try:
            response = self.http_client.send_request(
                url=url,
                method="GET",
                headers=self.args.headers,
                allow_redirects=allow_redirects,
                timeout=self.args.timeout
            )
            return response

        except Exception as e:
            return None