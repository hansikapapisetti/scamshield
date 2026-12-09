# scamshield.py - checks an email and tells you if it's probably a scam
#
# I made this because older people (like grandparents) get tons of phishing
# emails pretending to be PayPal, Amazon, their bank, etc. This program reads
# the email, looks for the tricks scammers use, and explains each one in
# plain English so the person learns what to look for.
#
# Usage:
#   python scamshield.py email.eml      (save an email from Gmail/Outlook as .eml)
#   python scamshield.py email.txt      (or just paste the email text into a file)

import sys
import re
import email
from email import policy

# real domains of companies scammers love to pretend to be
KNOWN_BRANDS = {
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "apple": "apple.com",
    "microsoft": "microsoft.com",
    "netflix": "netflix.com",
    "google": "google.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "usps": "usps.com",
    "fedex": "fedex.com",
    "ups": "ups.com",
    "irs": "irs.gov",
    "venmo": "venmo.com",
    "zelle": "zellepay.com",
    "coinbase": "coinbase.com",
}

URGENT_PHRASES = [
    "act now", "immediately", "within 24 hours", "within 48 hours", "urgent",
    "account will be suspended", "account has been suspended", "account will be closed",
    "final notice", "last warning", "verify your account", "unusual activity",
    "suspicious activity", "confirm your identity", "failure to", "limited time",
    "your account is locked", "unauthorized login",
]

MONEY_OR_INFO_REQUESTS = [
    "gift card", "wire transfer", "bitcoin", "crypto", "social security number",
    "ssn", "password", "pin number", "bank account number", "routing number",
    "credit card number", "login details", "western union", "moneygram",
    "send money", "processing fee", "claim your prize", "you have won",
    "inheritance", "beneficiary",
]

GENERIC_GREETINGS = ["dear customer", "dear user", "dear account holder",
                     "dear valued customer", "dear sir/madam", "dear member", "hello user"]

DANGEROUS_ATTACHMENTS = [".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".jar",
                         ".zip", ".rar", ".7z", ".iso", ".html", ".htm", ".docm", ".xlsm"]

LINK_SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
                   "cutt.ly", "rb.gy", "shorturl.at"]


# ---------------- helper functions ----------------

def edit_distance(a, b):
    # how many letters you'd have to change to turn a into b
    # (this catches stuff like "paypa1.com" or "arnazon.com")
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i]
        for j in range(1, len(b) + 1):
            if a[i - 1] == b[j - 1]:
                cur.append(prev[j - 1])
            else:
                cur.append(1 + min(prev[j], cur[j - 1], prev[j - 1]))
        prev = cur
    return prev[len(b)]


def get_domain(address):
    # "PayPal <service@paypal.com>" -> "paypal.com"
    match = re.search(r"@([\w.-]+)", address)
    if match:
        return match.group(1).lower().strip(".")
    return ""


def domain_from_url(url):
    url = url.lower()
    url = re.sub(r"^[a-z]+://", "", url)
    url = url.split("/")[0].split("?")[0].split(":")[0]
    if "@" in url:  # trick: http://paypal.com@evil.com goes to evil.com!
        url = url.split("@")[-1]
    return url


def main_part(domain):
    # "secure.login.paypal.com" -> "paypal.com"
    parts = domain.split(".")
    if len(parts) >= 2:
        return parts[-2] + "." + parts[-1]
    return domain


def undo_letter_tricks(text):
    # scammers swap letters that look the same: rn looks like m, 1 looks like l...
    swaps = [("rn", "m"), ("vv", "w"), ("1", "l"), ("0", "o"), ("3", "e"), ("5", "s")]
    for fake, real in swaps:
        text = text.replace(fake, real)
    return text


def check_lookalike(domain):
    # returns the brand this domain is pretending to be, or None
    base = main_part(domain)
    name = base.split(".")[0]
    pieces = re.split(r"[.-]", domain)  # "paypal-secure.com" -> ["paypal", "secure", "com"]
    for brand, real in KNOWN_BRANDS.items():
        if base == real:
            return None  # it IS the real one
    for brand, real in KNOWN_BRANDS.items():
        # brand name used inside a fake domain, like paypal-security.com
        # (short names like "ups" or "apple" must be a whole piece, or "groups.com"
        #  and "pineapple.com" would match by accident)
        if brand in pieces:
            return real
        if len(brand) >= 6:
            for piece in pieces:
                if brand in piece:
                    return real
        # a letter or two off, like paypa1.com or arnazon.com
        if len(brand) >= 6:
            allowed = 1 if len(brand) < 7 else 2
            for piece in [name] + pieces:
                if piece != brand and edit_distance(piece, brand) <= allowed:
                    return real
                if piece != brand and undo_letter_tricks(piece) == brand:
                    return real
    return None


def mentions(word, text):
    # true if the word appears on its own (so "ups" doesn't match "groups")
    return re.search(r"\b" + re.escape(word) + r"\b", text) is not None


# ---------------- reading the email ----------------

def read_email(path):
    with open(path, "rb") as f:
        raw = f.read()
    msg = email.message_from_bytes(raw, policy=policy.default)

    info = {
        "from": str(msg.get("From", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "subject": str(msg.get("Subject", "")),
        "body": "",
        "html": "",
        "attachments": [],
    }

    if msg.is_multipart():
        for part in msg.walk():
            filename = part.get_filename()
            if filename:
                info["attachments"].append(filename)
            elif part.get_content_type() == "text/plain":
                info["body"] += part.get_content()
            elif part.get_content_type() == "text/html":
                info["html"] += part.get_content()
    else:
        content = msg.get_content() if msg.get_content_type().startswith("text") else ""
        if msg.get_content_type() == "text/html":
            info["html"] = content
        else:
            info["body"] = content

    # if it was just pasted text with no headers, the whole thing is the body
    if not info["from"] and not info["body"] and not info["html"]:
        info["body"] = raw.decode(errors="replace")
    return info


# ---------------- the checks ----------------

def analyze(info):
    warnings = []  # each warning is (points, explanation)

    from_domain = get_domain(info["from"])
    display_name = info["from"].split("<")[0].strip().strip('"').lower()
    all_text = (info["subject"] + "\n" + info["body"] + "\n" +
                re.sub(r"<[^>]+>", " ", info["html"])).lower()

    # 1. sender pretending to be a company
    if from_domain:
        fake_of = check_lookalike(from_domain)
        if fake_of:
            warnings.append((40, "The sender's address is '" + from_domain + "', which looks like "
                                 + fake_of + " but ISN'T. This is a classic fake."))
        for brand, real in KNOWN_BRANDS.items():
            if (mentions(brand, display_name) or mentions(brand, display_name.replace(" ", ""))) \
                    and main_part(from_domain) != real and not fake_of:
                warnings.append((30, "The name says '" + display_name.title() + "' but the email really came from '"
                                     + from_domain + "'. Real " + brand.title() + " emails come from " + real + "."))
                break
        if from_domain.endswith(("gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com")):
            for brand in KNOWN_BRANDS:
                if mentions(brand, all_text):
                    warnings.append((25, "It talks about " + brand.title() + " but was sent from a free personal email ("
                                         + from_domain + "). Big companies never do that."))
                    break

    # 2. replies go somewhere else
    if info["reply_to"]:
        reply_domain = get_domain(info["reply_to"])
        if reply_domain and from_domain and main_part(reply_domain) != main_part(from_domain):
            warnings.append((20, "If you hit reply, your answer goes to '" + reply_domain +
                                 "', not to the sender's domain. Scammers do this to get your replies."))

    # 3. links
    links = []  # (what the link says, where it really goes)
    for href, text in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', info["html"], re.I | re.S):
        links.append((re.sub(r"<[^>]+>", "", text).strip(), href))
    for url in re.findall(r"https?://[^\s<>\"')]+", info["body"]):
        links.append((url, url))

    checked = set()
    for text, href in links:
        real_domain = domain_from_url(href)
        if not real_domain or real_domain in checked:
            continue
        checked.add(real_domain)
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", real_domain):
            warnings.append((30, "A link goes to a raw number address (" + real_domain +
                                 ") instead of a website name. Real companies don't do this."))
        elif real_domain.startswith("xn--") or ".xn--" in real_domain:
            warnings.append((35, "A link uses special look-alike letters (" + real_domain +
                                 ") to copy a real website's name."))
        elif main_part(real_domain) in LINK_SHORTENERS:
            warnings.append((15, "A link is shortened (" + real_domain + ") so you can't see where it really goes."))
        else:
            fake_of = check_lookalike(real_domain)
            if fake_of:
                warnings.append((40, "A link goes to '" + real_domain + "', pretending to be " + fake_of + "."))
        if "@" in href.split("//")[-1].split("/")[0]:
            warnings.append((35, "A link uses an '@' trick: it looks like one site but actually opens " + real_domain + "."))
        # the text shows one website but the link opens a different one
        shown = re.search(r"([\w-]+\.)+[a-z]{2,}", text.lower())
        if shown and text != href:
            shown_domain = domain_from_url(shown.group(0))
            if main_part(shown_domain) != main_part(real_domain):
                warnings.append((40, "A link SAYS '" + shown_domain + "' but really opens '" + real_domain +
                                     "'. Hover over links before clicking!"))

    # 4. pressure and scary language
    found_urgent = [p for p in URGENT_PHRASES if p in all_text]
    if found_urgent:
        warnings.append((min(10 * len(found_urgent), 30), "It tries to rush or scare you: \"" +
                         "\", \"".join(found_urgent[:3]) + "\". Scammers want you to panic and not think."))

    # 5. asking for money or private info
    found_requests = [p for p in MONEY_OR_INFO_REQUESTS if re.search(r"\b" + re.escape(p) + r"\b", all_text)]
    if found_requests:
        warnings.append((min(15 * len(found_requests), 40), "It mentions things scammers ask for: \"" +
                         "\", \"".join(found_requests[:3]) + "\". No real company asks for these by email."))

    # 6. doesn't know your name
    for g in GENERIC_GREETINGS:
        if g in all_text:
            warnings.append((10, "It says \"" + g.title() + "\" instead of your name. Real companies usually know your name."))
            break

    # 7. dangerous attachments
    for name in info["attachments"]:
        lower = name.lower()
        for ext in DANGEROUS_ATTACHMENTS:
            if lower.endswith(ext):
                warnings.append((40, "It has an attachment '" + name + "'. Files like this can install viruses. Don't open it."))
                break
        if re.search(r"\.(pdf|doc|jpg|png|txt)\.\w+$", lower):
            warnings.append((40, "The attachment '" + name + "' has a fake double extension to hide what it really is."))

    return warnings


def print_report(info, warnings):
    score = min(sum(w[0] for w in warnings), 100)
    print()
    print("=" * 60)
    print(" SCAMSHIELD REPORT")
    print("=" * 60)
    print(" From:    " + (info["from"] or "(unknown)"))
    print(" Subject: " + (info["subject"] or "(none)"))
    print()

    bar = "#" * (score // 5) + "-" * (20 - score // 5)
    if score >= 60:
        verdict = "\033[31mDANGER - almost certainly a scam\033[0m"
    elif score >= 25:
        verdict = "\033[33mSUSPICIOUS - be very careful\033[0m"
    else:
        verdict = "\033[32mLOOKS OK - no major warning signs\033[0m"
    print(" Scam score: [" + bar + "] " + str(score) + "/100")
    print(" Verdict:    " + verdict)
    print()

    if warnings:
        print(" Why:")
        warnings.sort(key=lambda w: -w[0])
        for i in range(len(warnings)):
            print("  " + str(i + 1) + ". " + warnings[i][1])
        print()
    if score >= 25:
        print(" What to do: don't click links or open attachments. If you're")
        print(" worried about your account, go to the company's website by")
        print(" typing it yourself, or call the number on the back of your card.")
    else:
        print(" Still, never give out passwords or codes over email.")
    print("=" * 60)


def main():
    if len(sys.argv) < 2:
        print("usage: python scamshield.py <email file>")
        return
    try:
        info = read_email(sys.argv[1])
    except FileNotFoundError:
        print("error: can't find " + sys.argv[1])
        return
    print_report(info, analyze(info))


if __name__ == "__main__":
    main()
