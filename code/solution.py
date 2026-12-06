
# Michael Evans - Final Project (Incident Response CTF)
import urllib.request
import json
import re
import csv
import io
import base64
import hashlib
from datetime import datetime

# Instructor's public evidence repository (Raw URL)
REPO_BASE_URL = "https://raw.githubusercontent.com/profdan-dc/final-project/main/itsc-1342-cc/"


class IncidentInvestigator:
    def __init__(self, repo_base_url, analyst_badge_id):
        self.repo_base_url = repo_base_url.rstrip("/") + "/"
        self.analyst_badge_id = str(analyst_badge_id).strip()

    def fetch_file(self, filename):
        """Downloads and returns the raw text of a file from the evidence repo."""
        url = self.repo_base_url + filename
        with urllib.request.urlopen(url) as response:
            return response.read().decode("utf-8")

    def stage1_find_user(self):
        # 70% Milestone
        raw_data = self.fetch_file("network_capture..json")
        packets = json.loads(raw_data)

        for packet in packets:
            keys = re.findall(
                r"ssh-rsa\s+\S+\s+([\w.-]+@[\w.-]+)",
                packet["raw_stream"]
            )

            for key in keys:
                if key.endswith("@sec-ops.local"):
                    return key.split("@")[0]

    def stage2_decode_event(self, username):
        # 80% Milestone
        raw_data = self.fetch_file("user_sessions.csv")
        reader = csv.DictReader(io.StringIO(raw_data))

        sessions = []

        for row in reader:
            if row["acct_handle"] == username:
                sessions.append(row)

        latest_session = max(
            sessions,
            key=lambda row: datetime.strptime(
                row["login_ts"], "%Y-%m-%d %H:%M:%S"
            )
        )

        return base64.b64decode(
            latest_session["b64_blob"]
        ).decode("utf-8")

    def stage3_parse_log(self, event_id):
        # 90% Milestone
        raw_data = self.fetch_file("auth_server.log")

        for line in raw_data.splitlines():
            if f"ref={event_id} " in line:
                secret_key = re.search(
                    r"payload_id=(\S+)", line
                ).group(1)

                timestamp = re.search(
                    r"\[([^\]]+)\]", line
                ).group(1)

                clean_date = datetime.strptime(
                    timestamp, "%b %d %Y %H:%M:%S"
                ).strftime("%Y-%m-%d")

                return secret_key, clean_date

    def stage4_generate_flag(self, username, event_id, secret_key, clean_date):
        # 100% Milestone
        evidence = f"{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}"

        return hashlib.sha256(
            evidence.encode("utf-8")
        ).hexdigest()


if __name__ == "__main__":
    # Chain of Custody
    my_badge_id = "100719482"

    inv = IncidentInvestigator(REPO_BASE_URL, my_badge_id)
    user = inv.stage1_find_user()
    evt = inv.stage2_decode_event(user)
    secret, date_str = inv.stage3_parse_log(evt)
    final_flag = inv.stage4_generate_flag(user, evt, secret, date_str)

    print(f"Analyst Badge ID : {my_badge_id}")
    print(f"Compromised User : {user}")
    print(f"Event Reference  : {evt}")
    print(f"Exfiltrated Key  : {secret} (Date: {date_str})")
    print(f"FINAL SHA256 FLAG: {final_flag}")
