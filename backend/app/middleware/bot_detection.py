"""
CrawlBouncer — Bot Detection Middleware
Identifies AI crawlers by user-agent, fingerprint, and behavioral signals.
"""
from __future__ import annotations
import re
import hashlib
from dataclasses import dataclass
from typing import Optional


# ─────────────────────────────────────────────────────────────────
# KNOWN AI CRAWLERS
# ─────────────────────────────────────────────────────────────────

CRAWLERS: dict[str, dict] = {
    # default_action: allow | block
    # kind: what the bot is for. One of
    #   training      bulk scrapers that collect pages to train models
    #   search        index pages for an AI search or answer engine
    #   assistant     fetch one page because a person asked an AI assistant
    #   agent         a browser agent clicking through pages for a person
    #   coding_agent  a coding agent (Claude Code, Codex, Cursor...) fetching docs or pages
    # Training / bulk scrapers default to "block". Bots that act because a person asked
    # (assistants, agents, coding agents) and search bots that send readers back default
    # to "allow". Sources for names and purposes: the operators' own docs and the
    # MIT-licensed ai.robots.txt list (https://github.com/ai-robots-txt/ai.robots.txt).
    #
    # Order matters: the first pattern that matches wins, so keep specific names
    # (e.g. "claude-user") distinct from broader ones.

    # ── OpenAI ──
    "GPTBot":            {"company": "OpenAI",      "kind": "training",  "risk": "high",   "default_action": "block", "pattern": r"gptbot"},
    "ChatGPT-User":      {"company": "OpenAI",      "kind": "assistant", "risk": "medium", "default_action": "allow", "pattern": r"chatgpt-user"},
    "ChatGPT-Agent":     {"company": "OpenAI",      "kind": "agent",     "risk": "medium", "default_action": "allow", "pattern": r"chatgpt[- ]agent"},
    "OAI-SearchBot":     {"company": "OpenAI",      "kind": "search",    "risk": "low",    "default_action": "allow", "pattern": r"oai-searchbot"},
    "Codex":             {"company": "OpenAI",      "kind": "coding_agent", "risk": "low", "default_action": "allow", "pattern": r"\bcodex\b"},
    # ── Anthropic ──
    "ClaudeBot":         {"company": "Anthropic",   "kind": "training",  "risk": "high",   "default_action": "block", "pattern": r"claudebot"},
    "anthropic-ai":      {"company": "Anthropic",   "kind": "training",  "risk": "high",   "default_action": "block", "pattern": r"anthropic-ai"},
    "Claude-User":       {"company": "Anthropic",   "kind": "assistant", "risk": "medium", "default_action": "allow", "pattern": r"claude-user"},
    "Claude-SearchBot":  {"company": "Anthropic",   "kind": "search",    "risk": "low",    "default_action": "allow", "pattern": r"claude-searchbot"},
    "Claude-Agent":      {"company": "Anthropic",   "kind": "agent",     "risk": "medium", "default_action": "allow", "pattern": r"claude-agent"},
    "Claude-Code":       {"company": "Anthropic",   "kind": "coding_agent", "risk": "low", "default_action": "allow", "pattern": r"claude-code"},
    # ── Google ── (Google-Extended is robots.txt-only; see the end of this list)
    "Google-Agent":      {"company": "Google",      "kind": "agent",     "risk": "medium", "default_action": "allow", "pattern": r"google-agent"},
    "GoogleAgent-Mariner": {"company": "Google",    "kind": "agent",     "risk": "medium", "default_action": "allow", "pattern": r"googleagent-mariner"},
    "Google-CloudVertexBot": {"company": "Google",  "kind": "training",  "risk": "medium", "default_action": "block", "pattern": r"google-cloudvertexbot"},
    "Google-Gemini-CLI": {"company": "Google",      "kind": "coding_agent", "risk": "low", "default_action": "allow", "pattern": r"gemini-cli"},
    # ── Others ──
    "Bytespider":        {"company": "ByteDance",   "kind": "training",  "risk": "high",   "default_action": "block", "pattern": r"bytespider"},
    "PerplexityBot":     {"company": "Perplexity",  "kind": "search",    "risk": "medium", "default_action": "allow", "pattern": r"perplexitybot"},
    "Perplexity-User":   {"company": "Perplexity",  "kind": "assistant", "risk": "medium", "default_action": "allow", "pattern": r"perplexity-user"},
    "CCBot":             {"company": "Common Crawl","kind": "training",  "risk": "medium", "default_action": "block", "pattern": r"ccbot"},
    "Amazonbot":         {"company": "Amazon",      "kind": "training",  "risk": "medium", "default_action": "block", "pattern": r"amazonbot"},
    "FacebookBot":       {"company": "Meta",        "kind": "training",  "risk": "medium", "default_action": "block", "pattern": r"facebookbot"},
    "Meta-ExternalAgent":{"company": "Meta",        "kind": "training",  "risk": "high",   "default_action": "block", "pattern": r"meta-externalagent"},
    "cohere-training-data-crawler": {"company": "Cohere", "kind": "training", "risk": "medium", "default_action": "block", "pattern": r"cohere-training-data-crawler"},
    "cohere-ai":         {"company": "Cohere",      "kind": "assistant", "risk": "medium", "default_action": "block", "pattern": r"cohere-ai"},
    "AI2Bot":            {"company": "Allen AI",    "kind": "training",  "risk": "low",    "default_action": "block", "pattern": r"ai2bot"},
    "Diffbot":           {"company": "Diffbot",     "kind": "training",  "risk": "medium", "default_action": "block", "pattern": r"diffbot"},
    "ImagesiftBot":      {"company": "Imagesift",   "kind": "training",  "risk": "medium", "default_action": "block", "pattern": r"imagesiftbot"},
    "DeepSeekBot":       {"company": "DeepSeek",    "kind": "training",  "risk": "high",   "default_action": "block", "pattern": r"deepseekbot"},
    "PanguBot":          {"company": "Huawei",      "kind": "training",  "risk": "medium", "default_action": "block", "pattern": r"pangubot"},
    "Timpibot":          {"company": "Timpi",       "kind": "training",  "risk": "medium", "default_action": "block", "pattern": r"timpibot"},
    "img2dataset":       {"company": "img2dataset", "kind": "training",  "risk": "high",   "default_action": "block", "pattern": r"img2dataset"},
    "YouBot":            {"company": "You.com",     "kind": "search",    "risk": "low",    "default_action": "allow", "pattern": r"youbot"},
    "DuckAssistBot":     {"company": "DuckDuckGo",  "kind": "assistant", "risk": "low",    "default_action": "allow", "pattern": r"duckassistbot"},
    "MistralAI-User":    {"company": "Mistral",     "kind": "assistant", "risk": "low",    "default_action": "allow", "pattern": r"mistralai-user"},
    "kagi-fetcher":      {"company": "Kagi",        "kind": "assistant", "risk": "low",    "default_action": "allow", "pattern": r"kagi-fetcher"},
    "Manus-User":        {"company": "Manus",       "kind": "agent",     "risk": "medium", "default_action": "allow", "pattern": r"manus-user"},
    "Kimi-Agent":        {"company": "Moonshot AI", "kind": "agent",     "risk": "medium", "default_action": "allow", "pattern": r"kimi-agent"},
    "Devin":             {"company": "Cognition",   "kind": "coding_agent", "risk": "low", "default_action": "allow", "pattern": r"\bdevin\b"},
    "Cursor":            {"company": "Anysphere",   "kind": "coding_agent", "risk": "low", "default_action": "allow", "pattern": r"\bcursor/"},
    # robots.txt-only tokens: these NEVER appear in a User-Agent header (Google and Apple
    # fetch with their normal crawlers and merely *honour* the token). They can only be
    # controlled through the generated robots.txt, so they have no UA pattern.
    "Google-Extended":   {"company": "Google",      "kind": "training",  "risk": "low",    "default_action": "allow", "pattern": None, "robots_only": True},
    "Applebot-Extended": {"company": "Apple",       "kind": "training",  "risk": "low",    "default_action": "allow", "pattern": None, "robots_only": True},
}

# Plain-language labels for each kind (used by the dashboard and the API).
KINDS: dict[str, str] = {
    "training":     "Training scraper",
    "search":       "AI search",
    "assistant":    "Assistant fetch",
    "agent":        "Browser agent",
    "coding_agent": "Coding agent",
}

# Pre-compile all patterns for performance
_COMPILED = {
    name: re.compile(info["pattern"], re.IGNORECASE)
    for name, info in CRAWLERS.items()
    if info.get("pattern")
}


# ─────────────────────────────────────────────────────────────────
# RESULT DATACLASS
# ─────────────────────────────────────────────────────────────────

@dataclass
class DetectionResult:
    is_bot: bool
    crawler_name: Optional[str]
    company: Optional[str]
    risk: Optional[str]
    default_action: str
    confidence: float          # 0.0 – 1.0
    signals: list[str]         # reasons for the decision
    kind: Optional[str] = None # training | search | assistant | agent | coding_agent


# ─────────────────────────────────────────────────────────────────
# DETECTOR
# ─────────────────────────────────────────────────────────────────

def detect(user_agent: str, ip: str = "") -> DetectionResult:
    """
    Classify an incoming request as bot or human.
    Returns a DetectionResult with full context.
    """
    ua = (user_agent or "").strip()
    signals: list[str] = []
    confidence = 0.0

    # 1. Check against known crawler user-agents
    for name, pattern in _COMPILED.items():
        if pattern.search(ua):
            info = CRAWLERS[name]
            return DetectionResult(
                is_bot=True,
                crawler_name=name,
                company=info["company"],
                risk=info["risk"],
                default_action=info["default_action"],
                confidence=0.98,
                signals=[f"user-agent matches {name}"],
                kind=info.get("kind"),
            )

    # 2. Heuristic signals — suspicious but unconfirmed
    if not ua:
        signals.append("empty user-agent")
        confidence += 0.6

    if ua and "python" in ua.lower():
        signals.append("python http client")
        confidence += 0.5

    if ua and "curl" in ua.lower():
        signals.append("curl client")
        confidence += 0.4

    if ua and "java/" in ua.lower():
        signals.append("java http client")
        confidence += 0.35

    if ua and "go-http-client" in ua.lower():
        signals.append("go http client")
        confidence += 0.45

    # Confidence cap
    confidence = min(confidence, 0.85)

    is_suspicious_bot = confidence >= 0.4

    return DetectionResult(
        is_bot=is_suspicious_bot,
        crawler_name=None,
        company=None,
        risk="unknown" if is_suspicious_bot else None,
        default_action="challenge" if is_suspicious_bot else "allow",
        confidence=confidence,
        signals=signals,
    )


def fingerprint(user_agent: str, accept_encoding: str = "", accept_lang: str = "") -> str:
    """
    Generate a simple request fingerprint from headers.
    Identifies bots that rotate user-agents.
    """
    raw = f"{user_agent}|{sorted(accept_encoding.split(','))}|{accept_lang}"
    return hashlib.md5(raw.encode(), usedforsecurity=False).hexdigest()[:16]
