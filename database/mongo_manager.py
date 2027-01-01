import pymongo
from datetime import datetime

from utils import logger
from config import settings


class MongoManager:
    def __init__(self, mongo_uri, program_name, domain_name=None):
        self.mongo_uri = mongo_uri
        self.program_name = program_name.replace('.', '_').replace('-', '_')
        self.domain_name = domain_name.replace('.', '_').replace('-', '_') if domain_name else None

        logger.debug("🔌 Connecting to MongoDB...")
        self.client = pymongo.MongoClient(self.mongo_uri)
        self.db = self.client[f"{self.program_name}_db"]

        if self.domain_name:
            self.httpx = self.db[f"{self.domain_name}_httpx_results"]
            self.updates = self.db[f"{self.domain_name}_update_logs"]
        else:
            self.httpx = None
            self.updates = None

    # =========================
    #        STATIC METHODS
    # =========================

    @staticmethod
    def get_client():
        logger.debug("🔌 Getting MongoDB client")
        return pymongo.MongoClient(settings.MONGO_URI)

    @staticmethod
    def list_programs():
        logger.debug("🔎 Listing all programs in Watchtower...")
        client = MongoManager.get_client()

        dbs = client.list_database_names()
        programs = [db.replace('_db', '') for db in dbs if db.endswith('_db')]

        separator = "─" * 50

        if not programs:
            logger.warning("⚠️ No programs found in MongoDB.")
            client.close()
            return []

        print(f"\n{separator}")
        print(f"📂 MongoDB Programs")
        print(f"📊 Total Programs Found: {len(programs)}")
        print(separator)

        for program in programs:
            print(f"🔸 {program}")

        print(f"{separator}\n")

        logger.success(f"✅ Finished listing programs in MongoDB.")
        client.close()

        return programs

    # =========================
    #       INSTANCE METHODS
    # =========================

    def list_domains(self):
        logger.debug(f"🔎 Listing domains for program `{self.program_name}`")
        collections = self.db.list_collection_names()

        domains = [
            coll.replace("_httpx_results", "")
            for coll in collections if coll.endswith("_httpx_results")
        ]

        return domains

    def drop_program(self):
        logger.warning(f"⚠️ Dropping entire program `{self.program_name}` and all its data...")
        self.client.drop_database(f"{self.program_name}_db")
        logger.success(f"✅ Program `{self.program_name}` has been dropped.")

    def drop_domain(self, domain_name):
        domain_clean = domain_name.replace('.', '_').replace('-', '_')

        logger.warning(f"⚠️ Dropping domain `{domain_clean}` inside program `{self.program_name}`...")
        self.db.drop_collection(f"{domain_clean}_httpx_results")
        self.db.drop_collection(f"{domain_clean}_update_logs")
        logger.success(f"✅ Domain `{domain_clean}` has been dropped from program `{self.program_name}`.")

    # =========================
    #       DATA OPERATIONS
    # =========================

    def update_httpx(self, httpx_data):
        if self.httpx is None:
            logger.error("❌ No domain selected. Cannot update HTTPX data.")
            return []

        changes = []
        logger.info(f"🔧 Processing httpx results for `{self.domain_name}`... Total items: {len(httpx_data)}")

        for item in httpx_data:
            url = item.get("url")

            if not url:
                logger.warning(f"[SKIPPED] httpx item without url: {item}")
                continue

            existing = self.httpx.find_one({"url": url})
            # Sticky flag: DNS bruteforce re-resolves the whole wordlist every scan, and
            # resolution is inherently flaky (resolvers, timeouts, wildcard filtering), so a
            # subdomain can resolve one day and not the next with nothing real having changed.
            # Once a subdomain is found via bruteforce, keep it flagged, never clear it again.
            is_bruteforce = bool(item.get("bruteforce", False)) or bool((existing or {}).get("bruteforce", False))
            content_length = item.get("content_length")

            logger.debug(f"⚙️ Processing: {url}")

            doc = {
                "url": url,
                "status": item.get("status", ""),
                "title": item.get("title", ""),
                "tech": item.get("tech", []),
                "content_length": content_length,
                "updated_at": datetime.utcnow(),
                "bruteforce": is_bruteforce
            }

            if not existing:
                doc["created_at"] = datetime.utcnow()
                self.httpx.insert_one(doc)
                changes.append({"type": "new", "data": doc})
                logger.success(f"🆕 Inserted new entry: {url} (bruteforce: {is_bruteforce})")
            else:
                diff = {}
                for field in ["status", "title", "tech"]:
                    if existing.get(field) != doc[field]:
                        diff[field] = {"old": existing.get(field), "new": doc[field]}

                if existing.get("bruteforce") != is_bruteforce:
                    diff["bruteforce"] = {"old": existing.get("bruteforce", False), "new": is_bruteforce}

                if not diff:
                    # content_length changes often on dynamic pages, so it is
                    # stored silently and never counts as an update.
                    if existing.get("content_length") != content_length:
                        self.httpx.update_one({"url": url}, {"$set": {"content_length": content_length}})
                    logger.info(f"No changes detected for {url}")
                    continue

                doc["created_at"] = existing.get("created_at", datetime.utcnow())
                self.httpx.update_one({"url": url}, {"$set": doc})
                self.updates.insert_one({
                    "url": url,
                    "diff": diff,
                    "updated_at": datetime.utcnow()
                })

                changes.append({"type": "update", "url": url, "diff": diff})
                logger.success(f"🔄 Updated entry: {url} with changes: {diff}")

        logger.success(f"✅ Finished processing httpx results. Changes detected: {len(changes)}")
        return changes

    def get_httpx_data(self, query=None):
        query = query or {}

        if self.domain_name:
            if self.httpx is None:
                logger.error("❌ No domain selected for fetching HTTPX data.")
                return []

            logger.debug(f"🔎 Fetching HTTPX data for `{self.domain_name}` with query: {query}")
            return list(self.httpx.find(query, {"_id": 0}))

        logger.info(f"🔎 Fetching HTTPX data for ALL domains in `{self.program_name}`")
        all_results = []

        for domain in self.list_domains():
            collection = self.db[f"{domain}_httpx_results"]
            logger.debug(f"📂 Fetching from `{domain}` with query: {query}")
            results = list(collection.find(query, {"_id": 0}))
            all_results.extend(results)

        logger.success(f"✅ Fetched {len(all_results)} results from all domains.")
        return all_results

    def get_update_logs(self, query=None):
        if self.updates is None and self.domain_name:
            logger.error("❌ No domain selected for fetching update logs.")
            return []

        query = query or {}

        if self.domain_name:
            logger.debug(f"🔎 Fetching update logs for `{self.domain_name}` with query: {query}")
            return list(self.updates.find(query, {"_id": 0}))

    
        logger.info(f"🔎 Fetching update logs for ALL domains in `{self.program_name}`")

        all_domains = self.list_domains()
        results = []
        for domain in all_domains:
            updates_coll = self.db[f"{domain}_update_logs"]
            logger.debug(f"📂 Fetching update logs from `{domain}` with query: {query}")
            results += list(updates_coll.find(query, {"_id": 0}))

        logger.success(f"✅ Fetched {len(results)} updates from all domains.")
        return results


    
    def get_bruteforce_only(self):
        query = {"bruteforce": True}

        if self.domain_name:
            if self.httpx is None:
                logger.error("❌ No domain selected for fetching bruteforce entries.")
                return []

            logger.debug(f"🔎 Fetching bruteforce subdomains for `{self.domain_name}`")
            return list(self.httpx.find(query, {"_id": 0}))

        logger.info(f"🔎 Fetching bruteforce subdomains for ALL domains in `{self.program_name}`")
        all_bruteforce = []

        for domain in self.list_domains():
            collection = self.db[f"{domain}_httpx_results"]
            logger.debug(f"📂 Fetching bruteforce results from `{domain}`")
            results = list(collection.find(query, {"_id": 0}))
            all_bruteforce.extend(results)

        logger.success(f"✅ Fetched {len(all_bruteforce)} bruteforce subdomains from all domains.")
        return all_bruteforce

    def close(self):
        self.client.close()
        logger.debug("🔒 MongoDB connection closed.")
