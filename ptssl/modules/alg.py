"""
Supported cipher algorithm – detects servers cipher algorithms and flags weak algorithms.
Analyses the cipher algorithm item of a testssl JSON report to tell
whether the target server offers weak cipher algorithms.

Contains:
- ALG class for performing the detection test.
- run() function as an entry point for running the test.

Usage:
    run(args, ptjsonlib)
"""

from ptlibs import ptjsonlib
from ptlibs.ptprinthelper import ptprint
from helpers.descriptions import DESCRIPTION_MAP

__TESTLABEL__ = "Testing for cipher suites algorithm:"


class ALG:
    """
    ALG checks for weak cipher algorithms.

    It consumes the JSON output from testssl and check if weak cipher algorithm is found.
    """
    ERROR_NUM = -1
    cert_list = ["sslv2", "sslv3", "tls1", "tls1_1", "tls1_2", "tls1_3"]
    cert_print_list = ["SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"]


    def __init__(self, args: object, ptjsonlib: object, helpers: object, testssl_result: dict) -> None:
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.helpers = helpers
        self.testssl_result = testssl_result

    def _find_section_sa(self) -> int:
        """
        Runs through JSON file and finds ALG item.
        """
        id_number = 0
        for item in self.testssl_result:
            if item["id"].startswith("cipher_order"):
                return id_number
            id_number += 1
        return self.ERROR_NUM

    def _find_cipher_order_match(self, start: int, cert: str) -> int:
        """
        Find the index of the next cipher_order-{cert} item starting from `start`.
        Looks ahead a few positions to skip non-matching metadata items
        (e.g. prioritize_chacha_*) that testssl may emit between protocol sections.
        Returns ERROR_NUM if no match is found within the lookahead window.
        """
        MAX_LOOKAHEAD = 5
        for offset in range(MAX_LOOKAHEAD):
            idx = start + offset
            if idx >= len(self.testssl_result):
                break
            item_id = self.testssl_result[idx]["id"]
            if item_id.startswith("cipher_order-") and item_id.endswith(cert):
                return idx
        return self.ERROR_NUM

    def _print_test_result(self) -> None:
        """
        Finds starting id of "cipher algorithms" section.
        Goes through the section using list of IDs and prints out potential vulnerabilities.
        1) OK
        2) INFO - prints warning information
        3) VULN - prints out vulnerabilities
        """
        id_section = self._find_section_sa()
        if id_section == self.ERROR_NUM:
            ptprint("testssl could not provide Cipher algorithms section", "WARNING", not self.args.json, indent=4)
            return

        secure_algs = []
        weak_algs = []
        bad_order_protocols = []
        # testssl items used as PoC: weak ciphers, and cipher order of protocols with bad order
        weak_items = []
        bad_order_items = []

        current = id_section
        for i in range(len(self.cert_list)):
            match_idx = self._find_cipher_order_match(current, self.cert_list[i])
            if match_idx == self.ERROR_NUM:
                ptprint(f"{self.cert_print_list[i]}", "TEXT", not self.args.json, indent=4)
                ptprint("-", "TEXT", not self.args.json, indent=8)
                continue

            current = match_idx
            item = self.testssl_result[current]

            ptprint(f"{self.cert_print_list[i]}  order:{item['finding']}", item['severity'], not self.args.json, indent=4)
            protocol_items = [item]
            current += 1
            if current >= len(self.testssl_result):
                break
            item = self.testssl_result[current]

            seen_weak = False
            bad_order = False
            while not item["id"].startswith("cipherorder") and not item["id"].startswith("cipher_order"):
                if item["id"].startswith("cipher-"):
                    protocol_items.append(item)
                    alg_name = item['finding'].split(maxsplit=2)[2].split()[0]
                    if item["severity"] == "OK":
                        ptprint(f"{alg_name}", "OK", not self.args.json, indent=8)
                        secure_algs.append(alg_name)
                        if seen_weak:
                            bad_order = True
                    else:
                        ptprint(f"{alg_name}", "WARNING", not self.args.json, indent=8)
                        weak_algs.append(alg_name)
                        weak_items.append(item)
                        seen_weak = True
                current += 1
                if current >= len(self.testssl_result):
                    break
                item = self.testssl_result[current]

            if bad_order:
                bad_order_protocols.append(self.cert_print_list[i])
                bad_order_items.extend(protocol_items)

            if item["id"].startswith("cipherorder"):
                current += 1

        if weak_algs:
            description = ""
            if secure_algs:
                description += "Secure algorithms: " + ", ".join(secure_algs)
            if secure_algs and weak_algs:
                description += "\r\n"
            description += "Insecure algorithms: " + ", ".join(weak_algs)
            self.ptjsonlib.add_properties({"description": description})
            self.ptjsonlib.add_vulnerability("PTV-WEB-CRYPT-ALGWEAK", poc=self.helpers.testssl_poc(*weak_items))

        if bad_order_protocols:
            protocols_str = ", ".join(bad_order_protocols)
            ptprint(f"Weak cipher precedes stronger cipher in server preference order ({protocols_str})",
                    "VULN", not self.args.json, indent=4)
            self.ptjsonlib.add_vulnerability("PTV-WEB-CRYPT-ALGORDER", poc=self.helpers.testssl_poc(*bad_order_items))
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
    """Entry point for running the ALG module (Cipher Algorithms)."""
    ALG(args, ptjsonlib, helpers, testssl_result).run()