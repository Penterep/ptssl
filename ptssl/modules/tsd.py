"""
Test Server Defaults – check server defaults and flags vulnerabilities.
Analyses the JSON report to flag vulnerabilities.

Contains:
- TSD class for performing the detection test.
- run() function as an entry point for running the test.

Usage:
    run(args, ptjsonlib)
"""

from datetime import datetime

from ptlibs import ptjsonlib
from ptlibs.ptprinthelper import ptprint
from helpers.descriptions import DESCRIPTION_MAP

__TESTLABEL__ = "Testing server defaults:"


class TSD:
    """
    TSD checks whether the server have vulnerabilities:
        - weak sign algorithm
        - weak key size
        - certification Authority chain validity
        - certificate trust status
        - certificate expiration
        - OCSP stapling
        - certificate transparency

    It consumes the JSON output from testssl and flags vulnerabilities.
    """

    DEFAULT_SEC_LEN = 36
    ERROR_NUM = -1
    CERT_SIG_ALGO = 0
    CERT_KEY_SIZE = 1
    CERT_SERIAL = 4
    CERT_FINGERPRINT_SHA1 = 6
    CERT_FINGERPRINT_SHA256 = 7
    CERT_COMMON_NAME = 9
    CERT_SUBJECTALTNAME = 11
    CERT_TRUST = 12
    CERT_CHAIN_OF_TRUST = 13
    CERT_NOT_BEFORE = 16
    CERT_NOT_AFTER  = 17
    OCSP_STAPLING = 22
    CERT_TRANSPARENCY = 25
    CERT_ISSUER = 28
    DESCRIPTION_MAP = {}

    def __init__(self, args: object, ptjsonlib: object, helpers: object, testssl_result: dict) -> None:
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.helpers = helpers
        self.testssl_result = testssl_result

    def _find_section_tsd(self) -> int:
        """
        Runs through JSON file and finds strat of "server defaults" section.
        """
        id_number = 0
        for item in self.testssl_result:
            if item["id"] == "cert_signatureAlgorithm":
                return id_number
            id_number += 1
        return self.ERROR_NUM

    def _print_test_result(self) -> None:
        """
        Finds starting id of "server defaults" section.
        Goes through the section using list of IDs and prints out potential vulnerabilities.
        1) OK
        2) INFO - prints warning information
        3) VULN - prints out vulnerabilities
        """
        id_section = self._find_section_tsd()
        if id_section == self.ERROR_NUM:
            ptprint("testssl could not provide server's default section", "WARNING", not self.args.json, indent=4)
            return

        id_of_vulnerability = [
            self.CERT_COMMON_NAME,
            self.CERT_ISSUER,
            self.CERT_SERIAL,
            self.CERT_FINGERPRINT_SHA1,
            self.CERT_FINGERPRINT_SHA256,
            self.CERT_SIG_ALGO,
            self.CERT_KEY_SIZE,
            self.CERT_NOT_BEFORE,
            self.CERT_NOT_AFTER,
            self.CERT_CHAIN_OF_TRUST,
            self.CERT_TRUST,
            self.OCSP_STAPLING,
            self.CERT_TRANSPARENCY,
        ]

        cert_vuln_counter = 0

        for vuln in id_of_vulnerability:
            item = self.testssl_result[vuln + id_section]
            # Lookup friendly name / description (fallback to raw ID)
            desc_entry = DESCRIPTION_MAP.get(item["id"], {})
            display_name = desc_entry.get("name", item["id"])


            # Print main status
            if item["severity"] in ["OK", "INFO"]:
                ptprint(f"{display_name:<43}  {item['finding']}", "OK", not self.args.json, indent=4)
            else:

                if item["id"].lower() == "cert_notafter":
                    # Custom logic for cert_notafter
                    is_expired = datetime.strptime(item['finding'], "%Y-%m-%d %H:%M") < datetime.now() # Check if cert is expired
                    ptprint(f"{display_name:<43}  {item['finding']}", "WARNING" if not is_expired else "VULN", not self.args.json, indent=4)
                    if is_expired:
                        self.ptjsonlib.add_vulnerability(f"PTV-WEB-MISC-{''.join(ch for ch in item['id'] if ch.isalnum()).upper()}", poc=self.helpers.testssl_poc(item))
                else:
                    ptprint(f"{display_name:<43}  {item['finding']}", "VULN", not self.args.json, indent=4)
                    cert_vuln_counter += 1
                    self.ptjsonlib.add_vulnerability(
                        f"PTV-WEB-MISC-{''.join(ch for ch in item['id'] if ch.isalnum()).upper()}",
                        poc=self.helpers.testssl_poc(item)
                    )

            # Optional verbose description
            if self.args.verbose and "description" in desc_entry:
                ptprint(f"  {desc_entry['description']}", "ADDITIONS", not self.args.json, indent=6, colortext=True)

        if cert_vuln_counter > 0:
            ptprint("The server is vulnerable to fake certificates abuse", "VULN", not self.args.json, indent=4)
        else:
            ptprint("The server greatly reduces the risk to fake certificates abuse", "OK",not self.args.json, indent=4)

        return


    def run(self) -> None:
        """
        Prints out the test label
        Execute the testssl report function.
        """
        ptprint(__TESTLABEL__, "TITLE", not self.args.json, colortext=True)
        self._print_test_result()
        return


def run(args, ptjsonlib, helpers, testssl_result):
    """Entry point for running the TSD module (Test Server Defaults)."""
    TSD(args, ptjsonlib, helpers, testssl_result).run()