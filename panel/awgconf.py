"""Parser for upstream AmneziaWG/WireGuard configs.

Providers hand out configs with things we do not want: DNS (would rewrite
the resolv.conf of S1), awg-quick hooks such as PreUp/PostUp (executed as root)
and IPv6. This module turns them into something suitable for awg-quick with
Table = off. Hooks are stripped by prefix, and any other unknown [Interface]
key is refused rather than copied into a file awg-quick runs.
"""
from __future__ import annotations

import ipaddress

DROP_INTERFACE = {
    "dns", "postup", "predown", "postdown", "saveconfig",
    "table", "mtu", "listenport", "fwmark",
}
# awg-quick runs [Interface] keys with these prefixes as root shell commands.
# Strip them by prefix, not by exact name, so a new spelling cannot slip in.
HOOK_PREFIXES = ("pre", "post")
KEEP_PEER = {"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"}
REQUIRED_IFACE = {"address", "privatekey"}
REQUIRED_PEER = {"publickey", "endpoint"}

# AmneziaWG obfuscation keys. When they are absent the config comes from
# plain WireGuard and the interface needs neutral parameters, otherwise the
# handshake never matches (awg defaults H1..H4 to 0, while a standard packet
# has type 1..4).
OBFUSCATION_KEYS = {
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
    "h1", "h2", "h3", "h4", "headerprotectionkey", "i1", "i2", "i3", "i4", "i5",
}
# The only [Interface] keys written back to the exit config: Address,
# PrivateKey and the obfuscation parameters. Everything else in a foreign
# provider config is rejected by validate(), never carried into a file that
# awg-quick executes as root.
KEEP_EXTRA = OBFUSCATION_KEYS | {
    "contentpaddingaddition", "randomtrailers", "disablecookies",
    # AmneziaWG device timers that providers put in [Interface] as well.
    "keepalivetimeout", "maxhandshakeattempts", "rejectaftertime",
    "rekeyaftertime", "rekeytimeout",
}
SAFE_IFACE = {"address", "privatekey"} | KEEP_EXTRA | DROP_INTERFACE
PLAIN_PARAMS = [
    ("Jc", "0"), ("Jmin", "0"), ("Jmax", "0"),
    ("S1", "0"), ("S2", "0"), ("S3", "0"), ("S4", "0"),
    ("H1", "1"), ("H2", "2"), ("H3", "3"), ("H4", "4"),
    ("ContentPaddingAddition", "0"), ("RandomTrailers", "off"), ("DisableCookies", "off"),
]


def _split(line: str) -> tuple[str, str]:
    key, _, value = line.partition("=")
    return key.strip(), value.strip()


def parse_text(text: str, keep_listenport: bool = False) -> dict:
    section = None
    iface: dict[str, str] = {}
    extra: list[tuple[str, str]] = []
    peers: list[dict[str, str]] = []
    rejected: list[str] = []

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low == "[interface]":
            section = "iface"
            continue
        if low == "[peer]":
            section = "peer"
            peers.append({})
            continue
        if "=" not in line:
            continue
        key, value = _split(line)
        k = key.lower()

        if section == "iface":
            if k == "listenport" and keep_listenport:
                # Only an exit that S1 accepts on needs a fixed port: the
                # dialing side would otherwise listen on a random one.
                extra.append((key, value))
                continue
            if k in DROP_INTERFACE or k.startswith(HOOK_PREFIXES):
                continue
            if k in {"address", "privatekey"}:
                if k == "address":
                    value = ", ".join(v for v in value.split(",") if ":" not in v)
                iface[key] = value
            elif k in KEEP_EXTRA:
                extra.append((key, value))
            else:
                rejected.append(key)
        elif section == "peer":
            if k not in KEEP_PEER:
                continue
            if k == "allowedips":
                value = ", ".join(v for v in value.split(",") if ":" not in v)
            peers[-1][key] = value

    return {"iface": iface, "extra": extra, "peers": peers, "rejected": rejected}


def validate(text: str, direction: str = "dial") -> list[str]:
    """Errors for a provider config (dial) or an accepted tunnel (accept).

    A dialing exit connects to the provider, so its peer needs an Endpoint.
    An accepted exit is the server side: S1 listens on a fixed port and the
    peer finds it, so Endpoint must be absent.
    """
    if direction not in ("dial", "accept"):
        return ["unknown exit direction"]
    data = parse_text(text, keep_listenport=(direction == "accept"))
    errors = []
    if data["rejected"]:
        errors.append(
            "unsupported in [Interface]: " + ", ".join(sorted(set(data["rejected"])))
        )
    present = {k.lower() for k in data["iface"]}
    missing = REQUIRED_IFACE - present
    if missing:
        errors.append("missing in [Interface]: " + ", ".join(sorted(missing)))
    if not data["peers"]:
        errors.append("no [Peer] section")
    if direction == "accept":
        listen = next(
            (v for k, v in data["extra"] if k.lower() == "listenport"), ""
        ).strip()
        if not listen.isdigit() or not 1 <= int(listen) <= 65535:
            errors.append("an accepted exit needs ListenPort between 1 and 65535")
    required = ({"publickey"} if direction == "accept"
                else {"publickey", "endpoint"})
    for i, peer in enumerate(data["peers"], 1):
        present = {k.lower() for k in peer}
        missing = required - present
        if missing:
            errors.append(f"missing in [Peer] #{i}: " + ", ".join(sorted(missing)))
        if direction == "accept" and any(
            k.lower() == "endpoint" for k in peer
        ):
            errors.append(
                f"an accepted exit must not set Endpoint in [Peer] #{i}"
            )
    return errors


def endpoint(text: str) -> str:
    data = parse_text(text)
    for peer in data["peers"]:
        for key, value in peer.items():
            if key.lower() == "endpoint":
                return value
    return ""


def allowed_networks(text: str) -> list[str]:
    """IPv4 networks from the peers' AllowedIPs, without the default route."""
    nets: list[str] = []
    for raw in text.splitlines():
        key, _, value = raw.strip().partition("=")
        if key.strip().lower() != "allowedips":
            continue
        for item in value.split(","):
            item = item.strip()
            if not item or ":" in item:
                continue
            try:
                net = ipaddress.ip_network(item, strict=False)
            except ValueError:
                continue
            if net.prefixlen == 0:
                continue
            shown = str(net)
            if shown not in nets:
                nets.append(shown)
    return nets


def guess_routes(text: str) -> list[str]:
    """Subnets for a routed exit: AllowedIPs, or the Address network."""
    nets = allowed_networks(text)
    if nets:
        return nets
    data = parse_text(text)
    for item in str(data["iface"].get("Address", "")).split(","):
        item = item.strip()
        if not item or ":" in item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            continue
        if net.prefixlen > 0:
            return [str(net)]
    return []


def is_plain(text: str) -> bool:
    data = parse_text(text)
    # parse_text stores obfuscation keys in extra, not in iface.
    present = {k.lower() for k in data["iface"]}
    present |= {k.lower() for k, _ in data["extra"]}
    return not (present & OBFUSCATION_KEYS)


def render(text: str, mtu: int, routes: list[str] | None = None,
           direction: str = "dial") -> str:
    data = parse_text(text, keep_listenport=(direction == "accept"))
    iface = data["iface"]
    out = [
        "# Generated by kaskad-panel from the provider config.",
        "[Interface]",
        f"Address = {iface.get('Address', '').strip()}",
        f"PrivateKey = {iface.get('PrivateKey', '').strip()}",
        f"MTU = {mtu}",
        "Table = off",
    ]
    for key, value in data["extra"]:
        out.append(f"{key} = {value}")

    if is_plain(text):
        for key, value in PLAIN_PARAMS:
            out.append(f"{key} = {value}")

    for peer in data["peers"]:
        out += ["", "[Peer]"]
        for key in ("PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"):
            if key not in peer:
                continue
            if key == "Endpoint" and direction == "accept":
                continue
            value = peer[key]
            if key == "AllowedIPs" and routes:
                # For exits with specific subnets the interface must not
                # claim the whole internet.
                value = ", ".join(routes)
            out.append(f"{key} = {value}")

    return "\n".join(out) + "\n"
