#!/usr/bin/env python3
"""
Curates the Top 5 high-value technical cybersecurity articles from public RSS/Atom feeds.

Zero external dependencies (Python 3.10+ stdlib only).
Writes:
  - data/latest.json
  - data/editions/YYYY-MM-DD.json
  - data/index.json
"""

from __future__ import annotations

import datetime as dt
import email.utils
import html
import json
import math
import os
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
EDITIONS_DIR = DATA_DIR / "editions"

MAX_ARTICLES = 5
FETCH_TIMEOUT = 15
USER_AGENT = "CyberNewsTop5Bot/1.0 (+https://github.com/vikrant-pune/cyberNews)"

# Curated technical cybersecurity feeds with source authority weights (1.0 - 3.0)
FEEDS: list[dict[str, Any]] = [
    {
        "name": "Google Project Zero",
        "url": "https://googleprojectzero.blogspot.com/feeds/posts/default",
        "site": "https://googleprojectzero.blogspot.com",
        "weight": 3.0,
        "tier": "primary",
    },
    {
        "name": "PortSwigger Research",
        "url": "https://portswigger.net/research/rss",
        "site": "https://portswigger.net/research",
        "weight": 2.9,
        "tier": "primary",
    },
    {
        "name": "watchTowr Labs",
        "url": "https://labs.watchtowr.com/rss/",
        "site": "https://labs.watchtowr.com",
        "weight": 2.8,
        "tier": "primary",
    },
    {
        "name": "Trail of Bits",
        "url": "https://blog.trailofbits.com/feed/",
        "site": "https://blog.trailofbits.com",
        "weight": 2.8,
        "tier": "primary",
    },
    {
        "name": "The DFIR Report",
        "url": "https://thedfirreport.com/feed/",
        "site": "https://thedfirreport.com",
        "weight": 2.7,
        "tier": "primary",
    },
    {
        "name": "Check Point Research",
        "url": "https://research.checkpoint.com/feed/",
        "site": "https://research.checkpoint.com",
        "weight": 2.6,
        "tier": "primary",
    },
    {
        "name": "Unit 42",
        "url": "https://unit42.paloaltonetworks.com/feed/",
        "site": "https://unit42.paloaltonetworks.com",
        "weight": 2.5,
        "tier": "primary",
    },
    {
        "name": "Securelist",
        "url": "https://securelist.com/feed/",
        "site": "https://securelist.com",
        "weight": 2.5,
        "tier": "primary",
    },
    {
        "name": "Wiz Research",
        "url": "https://www.wiz.io/feed/rss.xml",
        "site": "https://www.wiz.io/blog",
        "weight": 2.5,
        "tier": "primary",
    },
    {
        "name": "SANS ISC",
        "url": "https://isc.sans.edu/rssfeed_full.xml",
        "site": "https://isc.sans.edu",
        "weight": 2.4,
        "tier": "primary",
    },
    {
        "name": "Citizen Lab",
        "url": "https://citizenlab.ca/feed/",
        "site": "https://citizenlab.ca",
        "weight": 2.5,
        "tier": "primary",
    },
    {
        "name": "Qualys Research",
        "url": "https://blog.qualys.com/vulnerabilities-threat-research/feed",
        "site": "https://blog.qualys.com",
        "weight": 2.2,
        "tier": "research",
    },
    {
        "name": "Schneier on Security",
        "url": "https://www.schneier.com/feed/atom/",
        "site": "https://www.schneier.com",
        "weight": 2.1,
        "tier": "analysis",
    },
    {
        "name": "Krebs on Security",
        "url": "https://krebsonsecurity.com/feed/",
        "site": "https://krebsonsecurity.com",
        "weight": 2.0,
        "tier": "analysis",
    },
    {
        "name": "CISA Advisories",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "site": "https://www.cisa.gov/news-events/cybersecurity-advisories",
        "weight": 1.9,
        "tier": "advisory",
    },
    {
        "name": "BleepingComputer",
        "url": "https://www.bleepingcomputer.com/feed/",
        "site": "https://www.bleepingcomputer.com",
        "weight": 1.5,
        "tier": "news",
    },
    {
        "name": "The Hacker News",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "site": "https://thehackernews.com",
        "weight": 1.4,
        "tier": "news",
    },
]

# High-value technical depth signals (regex -> points, label)
POSITIVE_SIGNALS: list[tuple[str, float, str]] = [
    (r"\bCVE-\d{4}-\d{4,7}\b", 12.0, "CVE"),
    (r"\b(zero[- ]day|0[- ]day)\b", 11.0, "Zero-Day"),
    (r"\b(rce|remote code execution)\b", 9.0, "RCE"),
    (r"\b(use[- ]after[- ]free|uaf|heap overflow|buffer overflow|memory corruption|out[- ]of[- ]bounds|type confusion)\b", 10.0, "Memory"),
    (r"\b(sandbox escape|kernel exploit|kernel|hypervisor|ebpf|ring[- ]?0)\b", 9.0, "Kernel"),
    (r"\b(privilege escalation|lpe|auth(?:entication)? bypass)\b", 8.0, "Exploit"),
    (r"\b(poc|proof[- ]of[- ]concept|exploit chain|exploit analysis|exploitation)\b", 8.5, "Exploit"),
    (r"\b(deserialization|ssrf|sql injection|sqli|request smuggling|prototype pollution|xss|command injection)\b", 7.5, "Web Security"),
    (r"\b(reverse engineer(?:ing|ed)?|disassembl|deobfuscat|unpack(?:ing|ed)?|shellcode|rootkit|bootkit|implant|loader)\b", 9.5, "Malware RE"),
    (r"\b(firmware|uefi|bootloader|hardware|side[- ]channel|spectre|rowhammer|jtag)\b", 8.5, "Low-Level"),
    (r"\b(cryptograph|cipher|zk[- ]?snark|post[- ]quantum|padding oracle|key recovery)\b", 8.0, "Crypto"),
    (r"\b(apt\d+|state[- ]sponsored|nation[- ]state|espionage|c2|command[- ]and[- ]control|cobalt strike)\b", 6.5, "Threat Intel"),
    (r"\b(dfir|incident response|intrusion|forensic|telemetry|detection engineering|yara|sigma)\b", 7.5, "DFIR"),
    (r"\b(actively exploited|in the wild|cisa kev|known exploited)\b", 8.5, "In The Wild"),
    (r"\b(supply[- ]chain|typosquat|backdoor|malicious package|npm|pypi)\b", 7.0, "Supply Chain"),
    (r"\b(deep[- ]dive|technical analysis|write[- ]?up|research|vulnerability|advisory|disclos(?:ure|ed))\b", 5.0, "Deep Dive"),
]

# Promotional / clutter / low-technical-value signals (regex -> penalty)
NEGATIVE_SIGNALS: list[tuple[str, float]] = [
    (r"\b(webinar|podcast|livestream|summit|conference|register now|join us|booth|rsa conference|black hat booth)\b", -25.0),
    (r"\b(sponsored|press release|partners with|partnership|acquisition|acquires|funding round|series [abc])\b", -25.0),
    (r"\b(top \d+|best \d+|how to choose|buyer'?s guide|checklist for|tips for|what is |ultimate guide)\b", -18.0),
    (r"\b(weekly recap|news recap|roundup|week in review|this week in|newsletter|friday squid)\b", -22.0),
    (r"\b(survey finds|new report finds|salary|hiring|career|award|named a leader|magic quadrant|forrester wave)\b", -20.0),
    (r"\b(cyber monday|black friday|discount|deal|promo|giveaway|course sale)\b", -30.0),
]

TAG_RULES: list[tuple[str, str]] = [
    (r"\b(kernel|ebpf|hypervisor|uefi|firmware|bootloader|hardware|side[- ]channel)\b", "Low-Level"),
    (r"\b(use[- ]after[- ]free|uaf|heap|buffer overflow|memory corruption|out[- ]of[- ]bounds|type confusion)\b", "Memory Safety"),
    (r"\b(reverse engineer|shellcode|rootkit|bootkit|implant|loader|ransomware|malware|stealer|trojan|backdoor|botnet)\b", "Malware"),
    (r"\b(deserialization|ssrf|sql injection|sqli|request smuggling|prototype pollution|xss|oauth|saml|jwt|graphql)\b", "Web Research"),
    (r"\b(dfir|forensic|intrusion|yara|sigma|c2|incident response|lateral movement)\b", "DFIR"),
    (r"\b(cryptograph|cipher|zk[- ]|post[- ]quantum|tls|ssl|key recovery)\b", "Cryptography"),
    (r"\b(aws|azure|gcp|kubernetes|k8s|docker|container|cloud|iam|terraform)\b", "Cloud"),
    (r"\b(supply[- ]chain|npm|pypi|github|ci/cd|open[- ]source)\b", "Supply Chain"),
    (r"\b(apt\d+|espionage|nation[- ]state|state[- ]sponsored|threat actor|spyware)\b", "Threat Intel"),
    (r"\b(rce|zero[- ]day|0[- ]day|poc|exploit|privilege escalation|auth(?:entication)? bypass|cve-\d{4}-\d+)\b", "Vulnerability"),
]

STOPWORDS = {
    "a", "an", "the", "and", "or", "but", "in", "on", "at", "to", "for", "of",
    "with", "by", "from", "as", "is", "are", "was", "were", "be", "been", "how",
    "what", "when", "where", "why", "who", "this", "that", "these", "those",
    "new", "using", "into", "over", "via", "its", "their", "our", "your", "more",
    "about", "after", "before", "under", "between", "through", "against", "part",
}


@dataclass
class Article:
    title: str
    url: str
    source: str
    source_url: str
    source_weight: float
    source_tier: str
    published_at: dt.datetime
    summary: str
    raw_content: str = ""
    score: float = 0.0
    tags: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    matched_labels: list[str] = field(default_factory=list)
    corroboration: int = 0
    reading_minutes: int = 5


def strip_html(raw: str) -> str:
    if not raw:
        return ""
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<br\s*/?>|</p>|</li>|</h[1-6]>", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def clean_summary(text: str, max_len: int = 230) -> str:
    text = strip_html(text)
    # Remove common feed footer noise
    text = re.sub(r"(The post .+ appeared first on .+|Continue reading.*|Read more.*)$", "", text, flags=re.IGNORECASE).strip()
    if len(text) <= max_len:
        return text
    truncated = text[:max_len].rsplit(" ", 1)[0].rstrip(",;:-–—")
    return truncated + "…"


def parse_date(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    value = value.strip()
    # RFC 2822 (RSS)
    try:
        parsed = email.utils.parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except Exception:
        pass
    # ISO 8601 (Atom)
    iso = value.replace("Z", "+00:00")
    try:
        parsed = dt.datetime.fromisoformat(iso)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except Exception:
        return None


def local_name(tag: str) -> str:
    return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()


def fetch_feed(feed: dict[str, Any]) -> list[Article]:
    req = urllib.request.Request(
        feed["url"],
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
            data = resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"  [skip] {feed['name']}: {exc}", file=sys.stderr)
        return []

    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        print(f"  [parse-err] {feed['name']}: {exc}", file=sys.stderr)
        return []

    root_tag = local_name(root.tag)
    articles: list[Article] = []
    now = dt.datetime.now(dt.timezone.utc)

    if root_tag == "rss" or root_tag == "rdf":
        items = [el for el in root.iter() if local_name(el.tag) == "item"]
        for item in items[:20]:
            title = ""
            link = ""
            desc = ""
            content = ""
            pub_raw = None
            for child in item:
                tag = local_name(child.tag)
                if tag == "title" and child.text:
                    title = strip_html(child.text)
                elif tag == "link" and child.text and not link:
                    link = child.text.strip()
                elif tag == "guid" and child.text and not link and child.text.strip().startswith("http"):
                    link = child.text.strip()
                elif tag == "description" and child.text:
                    desc = child.text
                elif tag == "encoded" and child.text:
                    content = child.text
                elif tag in ("pubdate", "date", "published", "updated") and child.text and not pub_raw:
                    pub_raw = child.text

            published = parse_date(pub_raw) or now
            if not title or not link:
                continue
            raw_body = strip_html(content or desc)
            articles.append(
                Article(
                    title=title,
                    url=link,
                    source=feed["name"],
                    source_url=feed["site"],
                    source_weight=feed["weight"],
                    source_tier=feed["tier"],
                    published_at=published,
                    summary=clean_summary(desc or content),
                    raw_content=raw_body[:4000],
                )
            )
    elif root_tag == "feed":
        entries = [el for el in root if local_name(el.tag) == "entry"]
        for entry in entries[:20]:
            title = ""
            link = ""
            desc = ""
            content = ""
            pub_raw = None
            for child in entry:
                tag = local_name(child.tag)
                if tag == "title" and child.text:
                    title = strip_html(child.text)
                elif tag == "link":
                    href = child.attrib.get("href", "").strip()
                    rel = child.attrib.get("rel", "alternate")
                    if href and (rel == "alternate" or not link):
                        link = href
                elif tag == "summary" and child.text:
                    desc = child.text
                elif tag == "content" and child.text:
                    content = child.text
                elif tag in ("published", "updated") and child.text and not pub_raw:
                    pub_raw = child.text

            published = parse_date(pub_raw) or now
            if not title or not link:
                continue
            raw_body = strip_html(content or desc)
            articles.append(
                Article(
                    title=title,
                    url=link,
                    source=feed["name"],
                    source_url=feed["site"],
                    source_weight=feed["weight"],
                    source_tier=feed["tier"],
                    published_at=published,
                    summary=clean_summary(desc or content),
                    raw_content=raw_body[:4000],
                )
            )

    return articles


def tokenize(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9][a-z0-9\-]{2,}", text.lower())
    return {w for w in words if w not in STOPWORDS}


def extract_cves(text: str) -> list[str]:
    return sorted(set(m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", text, flags=re.IGNORECASE)))


def cluster_corroboration(articles: list[Article]) -> None:
    """Count cross-source corroboration by CVE match or high title token overlap."""
    cve_sources: dict[str, set[str]] = {}
    token_sets = [tokenize(a.title) for a in articles]

    for a in articles:
        a.cves = extract_cves(f"{a.title} {a.summary} {a.raw_content[:1200]}")
        for cve in a.cves:
            cve_sources.setdefault(cve, set()).add(a.source)

    for idx, a in enumerate(articles):
        others: set[str] = set()
        for cve in a.cves:
            others.update(cve_sources.get(cve, set()))
        t1 = token_sets[idx]
        if len(t1) >= 4:
            for jdx, b in enumerate(articles):
                if idx == jdx or a.source == b.source:
                    continue
                t2 = token_sets[jdx]
                if not t2:
                    continue
                overlap = len(t1 & t2)
                union = len(t1 | t2)
                if overlap >= 4 and (overlap / union) >= 0.42:
                    others.add(b.source)
        others.discard(a.source)
        a.corroboration = len(others)


def is_duplicate(candidate: Article, selected: list[Article]) -> bool:
    cand_url = candidate.url.rstrip("/").lower()
    cand_tokens = tokenize(candidate.title)
    for s in selected:
        if s.url.rstrip("/").lower() == cand_url:
            return True
        if candidate.cves and s.cves and set(candidate.cves) & set(s.cves):
            return True
        s_tokens = tokenize(s.title)
        if cand_tokens and s_tokens:
            overlap = len(cand_tokens & s_tokens)
            union = len(cand_tokens | s_tokens)
            if overlap >= 4 and (overlap / union) >= 0.38:
                return True
    return False


def infer_tags(text: str, cves: list[str]) -> list[str]:
    tags: list[str] = []
    if cves:
        tags.append(cves[0])
    for pattern, label in TAG_RULES:
        if label in tags:
            continue
        if re.search(pattern, text, flags=re.IGNORECASE):
            tags.append(label)
        if len(tags) >= 2:
            break
    if not tags:
        tags.append("Research")
    return tags[:2]


def estimate_reading_minutes(article: Article) -> int:
    word_count = len(article.raw_content.split())
    if word_count < 80:
        return 6 if article.source_tier == "primary" else 4
    # RSS excerpts are often partial, so apply a modest floor for research blogs
    mins = math.ceil(word_count / 210)
    if article.source_tier == "primary":
        return max(6, min(18, mins + 3))
    return max(3, min(12, mins + 1))


def score_article(article: Article, now: dt.datetime) -> None:
    title_text = article.title
    body_text = f"{article.summary} {article.raw_content[:2000]}"
    full_text = f"{title_text} {body_text}"

    score = article.source_weight * 10.0
    matched: list[str] = []

    # Technical depth signals (title matches carry stronger signal than body)
    for pattern, points, label in POSITIVE_SIGNALS:
        in_title = bool(re.search(pattern, title_text, flags=re.IGNORECASE))
        in_body = bool(re.search(pattern, body_text, flags=re.IGNORECASE))
        if in_title:
            score += points
            if label not in matched:
                matched.append(label)
        elif in_body:
            score += points * 0.55
            if label not in matched:
                matched.append(label)

    # Cap total keyword bonus so keyword-stuffed news doesn't overwhelm primary research
    max_raw = article.source_weight * 10.0 + 42.0
    score = min(score, max_raw)

    # Clutter / marketing penalties
    for pattern, penalty in NEGATIVE_SIGNALS:
        if re.search(pattern, title_text, flags=re.IGNORECASE):
            score += penalty
        elif re.search(pattern, article.summary, flags=re.IGNORECASE):
            score += penalty * 0.6

    # Recency curve: smoothly favor the past 10 days, gentle tail for rare deep-dives
    age_hours = max(0.0, (now - article.published_at).total_seconds() / 3600.0)
    age_days = age_hours / 24.0
    if age_days <= 3:
        score += 18.0
    elif age_days <= 7:
        score += 13.0
    elif age_days <= 14:
        score += 7.0
    elif age_days <= 30:
        score += 1.0
    elif age_days <= 60:
        score -= 10.0
    else:
        score -= 28.0

    # Cross-source corroboration bonus
    score += min(article.corroboration * 5.0, 12.0)

    # Small penalty if summary is missing/tiny
    if len(article.summary) < 40:
        score -= 6.0

    article.score = round(score, 2)
    article.matched_labels = matched
    article.tags = infer_tags(full_text, article.cves)
    article.reading_minutes = estimate_reading_minutes(article)


def build_reason(article: Article) -> str:
    parts: list[str] = []
    if article.source_tier == "primary":
        parts.append("Primary research")
    elif article.source_tier == "advisory":
        parts.append("Official advisory")
    elif article.source_tier == "analysis":
        parts.append("Expert analysis")

    if article.cves:
        parts.append(article.cves[0])

    for label in article.matched_labels:
        if label == "CVE":
            continue
        if len(parts) >= 3:
            break
        if label not in parts:
            parts.append(label)

    if article.corroboration >= 1 and len(parts) < 3:
        parts.append(f"Cited by {article.corroboration + 1} sources")

    if not parts:
        parts.append("High technical signal")

    return " · ".join(parts[:3])


def build_attack_brief(article: Article) -> str:
    """Extract or synthesize a concise summary of how the attack/flaw works."""
    text = f"{article.title} {article.raw_content[:2500]}"
    # Try pulling a technical sentence describing the root cause or exploitation path
    sentences = re.split(r"(?<=[.!?])\s+", article.raw_content[:2200])
    attack_re = re.compile(
        r"\b(exploit|bypass|allow(?:s|ed)?|trigger(?:s|ed)?|executes?|escalat|inject|crafted|unauthenticated|"
        r"overflow|corruption|flaw|vulnerability|chain|initial access|lateral movement|drops?|deploys?)\b",
        flags=re.IGNORECASE,
    )
    picked = [s.strip() for s in sentences if 55 <= len(s.strip()) <= 260 and attack_re.search(s)]
    if picked:
        return " ".join(picked[:2])

    cve_note = f" ({', '.join(article.cves[:2])})" if article.cves else ""
    if re.search(r"\b(rce|remote code execution|command injection)\b", text, re.IGNORECASE):
        return f"Remote attackers send crafted input to an exposed component{cve_note} to execute arbitrary code or commands within the target service context."
    if re.search(r"\b(privilege escalation|lpe|com object|kernel)\b", text, re.IGNORECASE):
        return f"A local attacker abuses the vulnerable trust boundary{cve_note} to elevate execution privileges toward SYSTEM or root."
    if re.search(r"\b(xss|ssrf|deserialization|sqli|request smuggling|csp)\b", text, re.IGNORECASE):
        return f"Crafted web requests or markup exploit parser/sanitizer discrepancies{cve_note} to bypass access controls or execute untrusted script logic."
    if re.search(r"\b(ransomware|malware|backdoor|loader|apt\d+|c2)\b", text, re.IGNORECASE):
        return f"Operators gain initial access, establish persistent execution and discovery, and deploy malicious payloads or exfiltrate data{cve_note}."
    if re.search(r"\b(supply[- ]chain|npm|pypi|orjson|package|dependency)\b", text, re.IGNORECASE):
        return f"Vulnerable or malicious code enters applications via shared dependencies{cve_note}, exposing downstream services that process untrusted input."
    return "Refer to the original research write-up for the exact root-cause walkthrough, prerequisites, and exploitation chain."


def build_detection_tips(article: Article) -> list[str]:
    """Generate actionable, defensive detection checks aligned to article signals."""
    text = f"{article.title} {article.summary} {article.raw_content[:2000]}"
    tips: list[str] = []

    if article.cves:
        cve_list = ", ".join(article.cves[:3])
        tips.append(f"Inventory exposed assets and verify patches/mitigations covering {cve_list}.")

    if re.search(r"\b(rce|remote code execution|command injection)\b", text, re.IGNORECASE):
        tips.append("Alert on internet-facing web or appliance services spawning unexpected shells (`sh`, `cmd.exe`, `powershell.exe`) or making unusual outbound connections.")
    if re.search(r"\b(privilege escalation|lpe|kernel|com object|dll)\b", text, re.IGNORECASE):
        tips.append("Monitor endpoint telemetry (EDR/Sysmon) for unsigned DLL loads from user-writable paths or unexpected privilege changes on system services.")
    if re.search(r"\b(xss|ssrf|header|deserialization|sqli|request smuggling|csp)\b", text, re.IGNORECASE):
        tips.append("Inspect proxy/WAF logs for malformed headers or anomalous payload patterns, and enforce strict Content Security Policy (CSP) violation reporting.")
    if re.search(r"\b(ransomware|malware|backdoor|loader|dfir|intrusion|c2|apt\d+)\b", text, re.IGNORECASE):
        tips.append("Hunt for unusual persistence mechanisms, credential access events, lateral movement, and anomalous outbound data transfers preceding impact.")
    if re.search(r"\b(supply[- ]chain|npm|pypi|package|dependency|library)\b", text, re.IGNORECASE):
        tips.append("Scan SBOMs and lockfiles (direct and transitive dependencies) in CI/CD to identify affected package versions across deployments.")
    if re.search(r"\b(cryptograph|cipher|tls|ssl|post[- ]quantum)\b", text, re.IGNORECASE):
        tips.append("Audit codebases and runtime TLS configurations for deprecated or weak cryptographic primitives and uninventoried key usage.")

    if not tips:
        tips.append("Review the source publication for specific IOCs, YARA/Sigma rules, log artifacts, and recommended hardening steps.")
    elif len(tips) < 2:
        tips.append("Cross-check the original write-up for specific IOCs, affected version ranges, and vendor detection rules.")

    return tips[:3]


def select_top_five(articles: list[Article]) -> list[Article]:
    ranked = sorted(
        (a for a in articles if a.score > 0),
        key=lambda a: (a.score, a.published_at),
        reverse=True,
    )
    selected: list[Article] = []
    source_counts: Counter[str] = Counter()

    # Pass 1: enforce strict 1-per-source diversity & deduplication
    for candidate in ranked:
        if source_counts[candidate.source] >= 1:
            continue
        if is_duplicate(candidate, selected):
            continue
        selected.append(candidate)
        source_counts[candidate.source] += 1
        if len(selected) == MAX_ARTICLES:
            return selected

    # Pass 2: fallback only if fewer than 5 unique sources succeeded
    for candidate in ranked:
        if is_duplicate(candidate, selected):
            continue
        selected.append(candidate)
        if len(selected) == MAX_ARTICLES:
            break

    return selected


def serialize_edition(
    date_str: str,
    now: dt.datetime,
    top_five: list[Article],
    scanned_count: int,
    sources_ok: int,
    sources_total: int,
) -> dict[str, Any]:
    return {
        "date": date_str,
        "generatedAt": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "scannedCount": scanned_count,
        "sourcesSucceeded": sources_ok,
        "sourcesTotal": sources_total,
        "focus": "Technical deep-dives: vulnerability research, exploit analysis, malware",
        "articles": [
            {
                "rank": idx + 1,
                "id": f"{date_str}-{idx + 1}",
                "title": a.title,
                "url": a.url,
                "source": a.source,
                "sourceUrl": a.source_url,
                "publishedAt": a.published_at.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                "summary": a.summary or "Read the full technical write-up on the original publication.",
                "tags": a.tags,
                "reason": build_reason(a),
                "readingMinutes": a.reading_minutes,
                "score": a.score,
                "attackFlow": build_attack_brief(a),
                "detection": build_detection_tips(a),
            }
            for idx, a in enumerate(top_five)
        ],
    }


def update_index() -> list[dict[str, Any]]:
    editions_meta: list[dict[str, Any]] = []
    for path in sorted(EDITIONS_DIR.glob("*.json"), reverse=True):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        articles = payload.get("articles", [])
        editions_meta.append(
            {
                "date": payload.get("date", path.stem),
                "count": len(articles),
                "scannedCount": payload.get("scannedCount", 0),
                "sourcesSucceeded": payload.get("sourcesSucceeded", 0),
                "leadTitle": articles[0]["title"] if articles else "",
                "leadSource": articles[0]["source"] if articles else "",
            }
        )
    index_payload = {
        "updatedAt": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "editions": editions_meta,
    }
    (DATA_DIR / "index.json").write_text(json.dumps(index_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return editions_meta


def main() -> int:
    now = dt.datetime.now(dt.timezone.utc)
    date_str = os.environ.get("EDITION_DATE", now.strftime("%Y-%m-%d"))

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    EDITIONS_DIR.mkdir(parents=True, exist_ok=True)

    print(f"Scanning {len(FEEDS)} cybersecurity research feeds for edition {date_str}...")
    all_articles: list[Article] = []
    sources_ok = 0

    for feed in FEEDS:
        items = fetch_feed(feed)
        if items:
            sources_ok += 1
            all_articles.extend(items)
            print(f"  [ok]   {feed['name']}: {len(items)} items")

    if not all_articles:
        print("Error: no articles fetched from any feed.", file=sys.stderr)
        return 1

    # Filter out items older than 45 days when we have plenty of fresh candidates
    fresh = [a for a in all_articles if (now - a.published_at).days <= 45]
    pool = fresh if len(fresh) >= 20 else all_articles

    cluster_corroboration(pool)
    for article in pool:
        score_article(article, now)

    top_five = select_top_five(pool)
    edition = serialize_edition(date_str, now, top_five, len(all_articles), sources_ok, len(FEEDS))

    edition_path = EDITIONS_DIR / f"{date_str}.json"
    edition_path.write_text(json.dumps(edition, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (DATA_DIR / "latest.json").write_text(json.dumps(edition, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    update_index()

    print(f"\nCurated Top {len(top_five)} from {len(all_articles)} articles ({sources_ok}/{len(FEEDS)} feeds):")
    for a in top_five:
        print(f"  {a.score:5.1f} | {a.source:22s} | {a.title}")
    print(f"\nWrote {edition_path}, data/latest.json, and data/index.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
