import json
import shutil
import subprocess
import tempfile
import os
import re
from utils import logger
from core.subdomain_fetcher import SubdomainFetcher
from config import settings


class Scanner:
    def __init__(self, resolver_path):
        self.resolver_path = resolver_path
        self.fetcher = SubdomainFetcher()

    def clean_domains(self, subdomains):
        """
        Clean and filter subdomains before running tools like massdns, dnsx, etc.
        """
        clean_list = []

        for d in subdomains:
            if not d:
                continue

            d = d.strip().lower()

            # Skip invalid entries
            if '.' not in d:
                continue

            # Skip URLs
            if d.startswith('http'):
                continue

            # Allow valid DNS characters only
            if not re.match(r'^[a-z0-9.-]+$', d):
                continue

            clean_list.append(d)

        unique_domains = list(set(clean_list))
        logger.info(
            f"Cleaned {len(unique_domains)} valid subdomains "
            f"out of {len(subdomains)} total"
        )

        return unique_domains

    def _run_massdns(self, input_list):
        logger.info("Running massdns...")

        input_list = self.clean_domains(input_list)

        if not input_list:
            logger.warning("No valid subdomains to run massdns on!")
            return []

        with tempfile.NamedTemporaryFile(mode='w+', delete=False) as temp_in:
            temp_in.write('\n'.join(input_list))
            temp_in.flush()

        out_file = tempfile.NamedTemporaryFile(delete=False).name

        cmd = (
            f"massdns -r {self.resolver_path} -q -t A {temp_in.name} -o S | "
            f"cut -d ' ' -f1 | sed 's/\\.$//g' | sort -u > {out_file}"
        )

        try:
            subprocess.run(
                cmd,
                shell=True,
                executable='/bin/bash',
                check=True
            )

        except subprocess.CalledProcessError as e:
            logger.error(f"massdns failed: {e}")
            return []

        with open(out_file, 'r') as f:
            results = [line.strip() for line in f]

        os.remove(temp_in.name)
        os.remove(out_file)

        logger.success(f"massdns found {len(results)} results")

        return results

    def _run_puredns_bruteforce(self, wordlist_path, domain):
        logger.info(f"Running puredns bruteforce for {domain}...")

        # A missing or empty wordlist/resolver file makes puredns fail on every single
        # run, always returning 0 results with no obvious reason in the log. Say so plainly.
        for label, path in (("wordlist", wordlist_path), ("resolvers", self.resolver_path)):
            if not path or not os.path.isfile(path) or os.path.getsize(path) == 0:
                logger.error(
                    f"puredns bruteforce skipped for {domain}: {label} file is missing or "
                    f"empty ({path!r}). Set it in Settings, or run install.sh to fetch the "
                    f"default wordlist."
                )
                return []

        if shutil.which("puredns") is None or shutil.which("massdns") is None:
            logger.error(
                f"puredns bruteforce skipped for {domain}: puredns or massdns is not "
                f"installed. See Settings → External tools."
            )
            return []

        with tempfile.NamedTemporaryFile(mode='w+', delete=False) as temp_out:
            output_file = temp_out.name

            cmd = ["puredns", "bruteforce", wordlist_path, domain,
                   "-q", "-r", self.resolver_path, "-w", output_file]

            try:
                run = subprocess.run(cmd, capture_output=True, text=True, check=True)
                if run.stderr.strip():
                    logger.debug(f"puredns stderr for {domain}: {run.stderr.strip()[-500:]}")

                with open(output_file, 'r') as f:
                    results = [line.strip() for line in f.readlines() if line.strip()]

                logger.success(
                    f"puredns found {len(results)} subdomains (bruteforce)."
                )

            except subprocess.CalledProcessError as e:
                logger.error(
                    f"puredns bruteforce failed for {domain} (exit {e.returncode}): "
                    f"{(e.stderr or '').strip()[-500:] or e}"
                )
                results = []
            except subprocess.TimeoutExpired as e:
                logger.error(f"puredns bruteforce timed out for {domain}: {e}")
                results = []

            os.remove(output_file)

        return results

    def _run_dnsx(self, subdomains):
        logger.info("Running dnsx...")

        subdomains = self.clean_domains(subdomains)

        if not subdomains:
            logger.warning("No valid subdomains to run dnsx on!")
            return []

        with tempfile.NamedTemporaryFile(mode='w+', delete=False) as temp_in:
            temp_in.write('\n'.join(subdomains))
            temp_in.flush()

        cmd = f"cat {temp_in.name} | dnsx -silent -a"

        try:
            output = subprocess.check_output(
                cmd,
                shell=True,
                text=True,
                executable='/bin/bash'
            )

            results = output.strip().splitlines()

        except subprocess.CalledProcessError as e:
            logger.error(f"dnsx failed: {e}")
            results = []

        os.remove(temp_in.name)

        logger.success(f"dnsx found {len(results)} live subdomains")

        return results

    def _run_httpx(self, subdomains):
        logger.info("Running httpx...")

        subdomains = self.clean_domains(subdomains)

        if not subdomains:
            logger.warning("No valid subdomains to run httpx on!")
            return []

        with tempfile.NamedTemporaryFile(mode='w+', delete=False) as temp_in:
            temp_in.write('\n'.join(subdomains))
            temp_in.flush()

        # Web ports commonly used for HTTP/HTTPS applications,
        # admin panels, APIs, dashboards and development services.
        httpx_ports = (
            "80,81,443,3000,4000,5000,5601,7001,"
            "8000,8001,8008,8080,8081,8082,8088,8181,"
            "8243,8280,8443,8500,8888,9000,9090,9200,"
            "9443,10000"
        )

        cmd = (
            f"cat {temp_in.name} | "
            f"httpx -json --status-code --content-length --title --tech-detect "
            f"-silent -random-agent -no-color "
            f"-p {httpx_ports}"
        )

        try:
            output = subprocess.check_output(
                cmd,
                shell=True,
                text=True,
                executable='/bin/bash'
            )

            results = self._parse_httpx_json(output)

        except subprocess.CalledProcessError as e:
            logger.error(f"httpx failed: {e}")
            results = []

        os.remove(temp_in.name)

        logger.success(f"httpx produced {len(results)} results")

        return results

    @staticmethod
    def _parse_httpx_json(output):
        """
        Parse httpx -json output (one JSON object per line) into plain dicts.
        JSON is used instead of the bracketed text format because the text
        format drops a bracket when a field is empty (e.g. no title), which
        shifts every field after it.
        """
        results = []

        for line in output.strip().splitlines():
            line = line.strip()
            if not line:
                continue

            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                logger.warning(f"[SKIPPED] Invalid httpx JSON line: {line[:120]}")
                continue

            url = data.get("url")
            if not url:
                continue

            results.append({
                "url": url,
                "input": data.get("input", ""),
                "status": str(data.get("status_code", "")),
                "title": data.get("title") or "",
                "tech": data.get("tech") or [],
                "content_length": data.get("content_length"),
            })

        return results

    def run_scan_chain(self, fetcher_results, domain):
        logger.info(f"Starting scan chain for {domain}")

        # Step 1: Run puredns bruteforce
        wordlist_path = settings.WORDLIST_PATH
        puredns_results = self._run_puredns_bruteforce(
            wordlist_path,
            domain
        )

        # Step 2: Combine fetcher and puredns results
        combined_subdomains = list(
            set(fetcher_results + puredns_results)
        )

        logger.success(
            f"Combined subdomains count: {len(combined_subdomains)}"
        )

        # Step 3: massdns resolution on combined results
        massdns_filtered = self.fetcher.filter_in_scope(
            self._run_massdns(combined_subdomains),
            domain
        )

        # Step 4: dnsx live subdomain discovery
        dnsx_out = self._run_dnsx(massdns_filtered)

        # Step 5: httpx probing on live subdomains
        # httpx checks the configured web ports automatically.
        httpx_out = self._run_httpx(dnsx_out)

        # Step 6: Flag httpx results that came from puredns
        puredns_set = set(
            self.clean_domains(puredns_results)
        )

        flagged_httpx = []

        for item in httpx_out:
            # "input" is the hostname httpx probed, without the port, so
            # bruteforce flagging also works for URLs on non-default ports.
            host = item.pop("input", "") or (
                item["url"]
                .replace("https://", "")
                .replace("http://", "")
                .split("/")[0]
                .split(":")[0]
            )

            item["bruteforce"] = host.lower() in puredns_set
            flagged_httpx.append(item)

        logger.info(
            f"Flagged "
            f"{len([h for h in flagged_httpx if h['bruteforce']])} "
            f"subdomains from dnsbruteforce"
        )

        logger.success(f"Completed scan chain for {domain}")

        return flagged_httpx