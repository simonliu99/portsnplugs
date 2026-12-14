import ipaddress
from collections.abc import Callable

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Policy = Callable[[Address], bool]
_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


class TargetRefused(ValueError):
    pass


def parse_target(host: str) -> Address:
    """Accept only an IPv4 or IPv6 literal, so no read resolves a name."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise TargetRefused("A reader target must be an IP address") from None
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        raise TargetRefused("A reader target must not carry a scope")
    return address


def production_policy(address: Address) -> bool:
    forms: list[Address] = [address]
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        forms.append(address.ipv4_mapped)
    return not any(
        form.is_loopback or form.is_link_local or form.is_multicast or form.is_unspecified or form == _BROADCAST
        for form in forms
    )


def checked_target(host: str, policy: Policy) -> str:
    address = parse_target(host)
    if not policy(address):
        raise TargetRefused("The reader target address class is refused")
    return str(address)
