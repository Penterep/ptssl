"""
BVT Basic Vulnerability Test – checks if any vulnerability exist.
Analyses the BVT item of a testssl JSON report to tell
whether if any vulnerability exist.

Contains:
- BVT class for performing the detection test.
- run() function as an entry point for running the test.

Usage:
    run(args, ptjsonlib)
"""

from ptlibs import ptjsonlib
from ptlibs.ptprinthelper import ptprint
from helpers.descriptions import DESCRIPTION_MAP

__TESTLABEL__ = "Testing common vulnerabilities:"


class BVT:
    """
    BVT checks for basic vulnerabilities.

    It consumes the JSON output from testssl and check for basic vulnerabilities.
    """
    # IDs of the vulnerability checks in testssl JSON output (testssl.sh 3.2), in the order testssl runs them.
    # Which of them are present depends on the target (e.g. BEAST_CBC_* only with SSLv3/TLS 1.0 offered,
    # starttls_injection only with STARTTLS), so the section can't be read by a fixed length.
    # Hints of other findings (DROWN_hint, LOGJAM-common_primes) are not tested on their own.
    VULN_IDS = (
        "heartbleed", "CCS", "ticketbleed", "ROBOT", "secure_renego", "secure_client_renego",
        "CRIME_TLS", "BREACH", "POODLE_SSL", "fallback_SCSV", "SWEET32", "FREAK", "DROWN",
        "LOGJAM", "BEAST_CBC_SSL3", "BEAST_CBC_TLS1", "BEAST", "LUCKY13", "winshock", "RC4",
        "starttls_injection",
    )

    def __init__(self, args: object, ptjsonlib: object, helpers: object, testssl_result: dict) -> None:
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.helpers = helpers
        self.testssl_result = testssl_result

    def _find_vuln_items(self) -> list:
        """
        Returns items of the vulnerability checks (IDs from VULN_IDS) from testssl JSON output, in testssl order.
        Only the first occurrence of each ID is used (output may contain results for more IPs of the target).
        """
        items, seen = [], set()
        for item in self.testssl_result:
            if item["id"] in self.VULN_IDS and item["id"] not in seen:
                seen.add(item["id"])
                items.append(item)
        return items

    def _print_test_result(self) -> None:
        """
        Finds items of the vulnerability checks.
        Goes through them and prints out vulnerabilities.
        1) OK
        2) INFO - prints warning information
        3) VULN - prints out vulnerabilities
        """
        vuln_items = self._find_vuln_items()
        if not vuln_items:
            ptprint("testssl could not provide vulnerability section", "WARNING", not self.args.json, indent=4)
            return

        for item in vuln_items:
            # Lookup name/description (fallback to raw ID)
            desc_entry = DESCRIPTION_MAP.get(item["id"], {})
            display_name = desc_entry.get("name", item["id"])

            # Print main status
            if item["severity"] == "OK":
                if item["id"] in ("fallback_SCSV", "secure_renego"):
                    ptprint(f"{display_name:<43}  supported", "OK", not self.args.json, indent=4)
                else:
                    ptprint(f"{display_name:<43}  not vulnerable", "OK", not self.args.json, indent=4)

            elif item["severity"] == "INFO":
                ptprint(f"{display_name:<43}  {item['finding']}", "WARNING", not self.args.json, indent=4)
                self.ptjsonlib.add_vulnerability(
                    f"PTV-WEB-MISC-{''.join(ch for ch in item['id'] if ch.isalnum()).upper()}",
                    poc=self.helpers.testssl_poc(item)
                )

            else:
                if item["id"] in ("fallback_SCSV", "secure_renego"):
                    ptprint(f"{display_name:<43}  not supported", "VULN", not self.args.json, indent=4)
                else:
                    ptprint(f"{display_name:<43}  vulnerable", "VULN", not self.args.json, indent=4)
                self.ptjsonlib.add_vulnerability(
                    f"PTV-WEB-MISC-{''.join(ch for ch in item['id'] if ch.isalnum()).upper()}",
                    poc=self.helpers.testssl_poc(item)
                )

            # Optional verbose description
            if self.args.verbose and "description" in desc_entry:
                ptprint(f"  {desc_entry['description']}", "ADDITIONS", not self.args.json, indent=6, colortext=True)

    def run(self) -> None:
        """
        Prints out the test label
        Execute the testssl report function.
        """
        ptprint(__TESTLABEL__, "TITLE", not self.args.json, colortext=True)
        self._print_test_result()
        return


def run(args, ptjsonlib, helpers, testssl_result):
    """Entry point for running the BVT module (Basic Vulnerability Test)."""
    BVT(args, ptjsonlib, helpers, testssl_result).run()