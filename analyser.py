import hashlib
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

RISKY_TYPES = [".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".lnk",
               ".iso", ".hta", ".docm", ".xlsm", ".html"]

POINTS = {
    "reply-to": 15,
    "spf": 10,
    "dkim": 10,
    "dmarc": 20,
    "link": 35,
    "tracked link": 15,
    "impersonation": 40,
    "attachment": 50,
    "double extension": 20,
}


class LinkFinder(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.current_url = None
        self.current_text = ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.current_url = dict(attrs).get("href") or ""
            self.current_text = ""

    def handle_data(self, data):
        if self.current_url is not None:
            self.current_text += data

    def handle_endtag(self, tag):
        if tag == "a" and self.current_url is not None:
            self.links.append((self.current_text.strip(), self.current_url))
            self.current_url = None


def load_email(path):
    with open(path, "rb") as file:
        return BytesParser(policy=policy.default).parse(file)


def get_domain(address):
    return address.split("@")[-1].lower()


def same_site(first, second):
    return (first == second
            or first.endswith("." + second)
            or second.endswith("." + first))


def get_link_domain(text):
    text = text.strip().lower()
    if not re.match(r"(https?://)?[\w-]+(\.[\w-]+)+(:\d+)?([/?#]\S*)?$", text):
        return ""
    if "://" not in text:
        text = "http://" + text
    return (urlparse(text).hostname or "").removeprefix("www.")


def is_impersonating(name, shown_domain, sender_domain):
    """The sender's name matches the site in the link text, but not their address."""
    name = re.sub(r"[^a-z0-9]", "", name.lower())
    for word in shown_domain.split(".")[:-1]:
        if len(word) >= 4 and word in name and word not in sender_domain.split("."):
            return True
    return False


def find_links(message):
    body = message.get_body(preferencelist=("html",))
    if body is None:
        return []
    finder = LinkFinder()
    finder.feed(body.get_content())
    return finder.links


def find_attachments(message):
    attachments = []
    for part in message.walk():
        name = part.get_filename()
        if name:
            content = part.get_payload(decode=True) or b""
            attachments.append((name, hashlib.sha256(content).hexdigest()))
    return attachments


def get_verdict(score):
    if score >= 50:
        return "HIGH RISK"
    if score >= 20:
        return "MEDIUM RISK"
    return "LOW RISK"


def analyse(message):
    warnings = []

    from_name, from_address = parseaddr(message["From"] or "")
    from_domain = get_domain(from_address)
    print("Subject:", message["Subject"])
    print("Name shown:", from_name)
    print("Real address:", from_address)

    reply_name, reply_address = parseaddr(message["Reply-To"] or "")
    if reply_address and not same_site(get_domain(reply_address), from_domain):
        warnings.append(("reply-to", f"Replies go to a different domain: {get_domain(reply_address)}"))

    results = {}
    auth_results = str(message["Authentication-Results"] or "").lower()
    for check in ["spf", "dkim", "dmarc"]:
        match = re.search(rf"\b{check}=(\w+)", auth_results)
        result = match.group(1) if match else "missing"
        results[check] = result
        print(check.upper() + ":", result)
        if result != "pass":
            warnings.append((check, f"{check.upper()} did not pass: {result}"))

    for text, url in find_links(message):
        shown = get_link_domain(text)
        real = get_link_domain(url)
        print("Link:", text, "->", url)
        goes_nowhere = url.strip() == "" or url.strip().startswith("#")
        if not shown or goes_nowhere or real == shown or real.endswith("." + shown):
            continue
        if is_impersonating(from_name, shown, from_domain):
            warnings.append(("impersonation", f"Sender claims to be {shown} but writes from {from_domain}"))
        if results["dmarc"] == "pass" and same_site(real, from_domain):
            warnings.append(("tracked link", f"Link shows {shown} but opens the sender's own site: {real}"))
        else:
            warnings.append(("link", f"Link shows {shown} but opens {real or url}"))

    for name, file_hash in find_attachments(message):
        print("Attachment:", name)
        print("SHA-256:", file_hash)
        endings = Path(name.lower()).suffixes
        if endings and endings[-1] in RISKY_TYPES:
            warnings.append(("attachment", f"Risky attachment type: {name}"))
            if len(endings) > 1:
                warnings.append(("double extension", f"Attachment hides its real type: {name}"))

    return warnings


if len(sys.argv) != 2:
    sys.exit("Usage: python analyser.py <email.eml>")

message = load_email(sys.argv[1])
warnings = analyse(message)

signs_found = {sign for sign, reason in warnings}
score = min(sum(POINTS[sign] for sign in signs_found), 100)

print()
print(f"{get_verdict(score)}: {score}/100")
for sign, reason in warnings:
    print(f"- {reason} (+{POINTS[sign]})")
