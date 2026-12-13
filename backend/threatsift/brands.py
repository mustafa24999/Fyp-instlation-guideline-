"""
Brands that scams pretend to be, with their real (official) website domains.

Used by:
  * the brand-impersonation rule  (url_analysis: "mentions Maybank but it actually goes to ...")
  * the look-alike check          (lookalike.py: "maybank2u.co" looks like "maybank2u.com.my")
  * the AI model                  (official domains are known to be real and are not judged)

The Malaysian entries are the "Malaysia scam pack": local banks, e-wallets, shops, couriers,
telcos and government services that Malaysian users are commonly targeted with.
Keep each brand's domains to the ones it really uses; anything else with the brand's name is treated
as an outsider. The keys are matched as whole words, so they must not be everyday words.
"""
from __future__ import annotations

# key: (display name, {official registered domains}, region)
_BRAND_TABLE: dict[str, tuple[str, set[str], str]] = {
    # ---- global brands -----------------------------------------------------
    "paypal": ("PayPal", {"paypal.com"}, "global"),
    "apple": ("Apple", {"apple.com", "icloud.com"}, "global"),
    "icloud": ("iCloud", {"icloud.com", "apple.com"}, "global"),
    "microsoft": ("Microsoft", {"microsoft.com", "live.com", "office.com", "outlook.com"}, "global"),
    "office365": ("Office 365", {"office.com", "microsoft.com"}, "global"),
    "outlook": ("Outlook", {"outlook.com", "live.com", "office.com"}, "global"),
    "google": ("Google", {"google.com"}, "global"),
    "gmail": ("Gmail", {"google.com", "gmail.com"}, "global"),
    "facebook": ("Facebook", {"facebook.com", "fb.com"}, "global"),
    "instagram": ("Instagram", {"instagram.com"}, "global"),
    "whatsapp": ("WhatsApp", {"whatsapp.com"}, "global"),
    "telegram": ("Telegram", {"telegram.org"}, "global"),
    "amazon": ("Amazon", {"amazon.com"}, "global"),
    "netflix": ("Netflix", {"netflix.com"}, "global"),
    "dhl": ("DHL", {"dhl.com"}, "global"),
    "steam": ("Steam", {"steampowered.com", "steamcommunity.com"}, "global"),
    # ---- Malaysia scam pack: banks --------------------------------------------
    "maybank": ("Maybank", {"maybank2u.com.my", "maybank.com"}, "MY"),
    "maybank2u": ("Maybank2u", {"maybank2u.com.my"}, "MY"),
    "cimb": ("CIMB", {"cimbclicks.com.my", "cimb.com.my", "cimb.com"}, "MY"),
    "cimbclicks": ("CIMB Clicks", {"cimbclicks.com.my"}, "MY"),
    "pbebank": ("Public Bank", {"pbebank.com"}, "MY"),
    "publicbank": ("Public Bank", {"pbebank.com"}, "MY"),
    "rhb": ("RHB", {"rhbgroup.com", "rhb.com.my"}, "MY"),
    "hongleong": ("Hong Leong Bank", {"hlb.com.my"}, "MY"),
    "bankislam": ("Bank Islam", {"bankislam.com"}, "MY"),
    "ambank": ("AmBank", {"ambank.com.my"}, "MY"),
    "bsn": ("BSN", {"mybsn.com.my"}, "MY"),
    # ---- e-wallets and shopping ------------------------------------------------
    "touchngo": ("Touch 'n Go", {"touchngo.com.my", "tngdigital.com.my"}, "MY"),
    "tngdigital": ("Touch 'n Go eWallet", {"tngdigital.com.my"}, "MY"),
    "shopee": ("Shopee", {"shopee.com.my"}, "MY"),
    "lazada": ("Lazada", {"lazada.com.my"}, "MY"),
    # ---- couriers -----------------------------------------------------------
    "poslaju": ("Pos Laju", {"pos.com.my"}, "MY"),
    "posmalaysia": ("Pos Malaysia", {"pos.com.my"}, "MY"),
    "jtexpress": ("J&T Express", {"jtexpress.my"}, "MY"),
    # ---- government and utilities ------------------------------------------------
    "lhdn": ("LHDN (Inland Revenue)", {"hasil.gov.my"}, "MY"),
    "myhasil": ("LHDN MyHasil", {"hasil.gov.my"}, "MY"),
    "jpj": ("JPJ (Road Transport)", {"jpj.gov.my"}, "MY"),
    "myeg": ("MyEG", {"myeg.com.my"}, "MY"),
    "pdrm": ("PDRM (Police)", {"rmp.gov.my"}, "MY"),
    "kwsp": ("KWSP / EPF", {"kwsp.gov.my"}, "MY"),
    "mysejahtera": ("MySejahtera", {"moh.gov.my"}, "MY"),
    "tnb": ("TNB", {"tnb.com.my"}, "MY"),
    "unifi": ("Unifi", {"unifi.com.my", "tm.com.my"}, "MY"),
    "maxis": ("Maxis", {"maxis.com.my"}, "MY"),
    "celcomdigi": ("CelcomDigi", {"celcomdigi.com"}, "MY"),
}

BRANDS: dict[str, set[str]] = {k: v[1] for k, v in _BRAND_TABLE.items()}       # key -> official domains
BRAND_NAMES: dict[str, str] = {k: v[0] for k, v in _BRAND_TABLE.items()}        # key -> name to show
MALAYSIAN: frozenset[str] = frozenset(k for k, v in _BRAND_TABLE.items() if v[2] == "MY")
OFFICIAL_DOMAINS: frozenset[str] = frozenset(d for domains in BRANDS.values() for d in domains)


def brand_for_domain(registered: str) -> str | None:
    """'maybank2u.com.my' -> 'Maybank' (the first brand that owns this domain)."""
    for key, domains in BRANDS.items():
        if registered in domains:
            return BRAND_NAMES[key]
    return None


def display_name(key: str) -> str:
    return BRAND_NAMES.get(key, key.capitalize())
