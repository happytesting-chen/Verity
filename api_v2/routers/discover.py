"""
routers.discover
================
Quick local-network discovery — returns live hosts on a subnet.

Endpoints
---------
POST /discover    Ping-sweep a subnet and return live hosts
"""

from __future__ import annotations
import socket

import nmap
from fastapi import APIRouter
from pydantic import BaseModel
from settings import settings

router = APIRouter(prefix="/discover", tags=["Discovery"])

# ---------------------------------------------------------------------------
# Request / response schemas
# ---------------------------------------------------------------------------


class DiscoverRequest(BaseModel):
    subnet: str | None = None


class Host(BaseModel):
    ip: str
    hostname: str
    state: str
    mac: str
    vendor: str


class DiscoverResponse(BaseModel):
    subnet: str
    hosts: list[Host]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

NETWORK_DISCOVERY_ARGS = "-sn"


def _detect_local_subnet() -> str:
    """Best-effort local subnet detection."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        parts = ip.rsplit(".", 1)
        return f"{parts[0]}.0/24"
    except Exception:
        return settings.DEFAULT_TEST_SUBNET


def _discover_hosts(subnet: str) -> list[Host]:
    """Ping-sweep a subnet; returns live hosts with basic info."""
    nm = nmap.PortScanner()
    # logger.debug("[CMD] nmap %s %s", NETWORK_DISCOVERY_ARGS, subnet)
    nm.scan(hosts=subnet, arguments=NETWORK_DISCOVERY_ARGS)
    hosts: list[Host] = []
    for host in nm.all_hosts():
        info = nm[host]
        hosts.append(
            {
                "ip": host,
                "hostname": info.hostname() or "",
                "state": info.state(),
                "mac": info.get("addresses", {}).get("mac", ""),
                "vendor": (
                    list(info.get("vendor", {}).values())[0]
                    if info.get("vendor")
                    else ""
                ),
            }
        )
    return hosts


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post("", response_model=DiscoverResponse, summary="Ping-sweep a subnet")
def discover(body: DiscoverRequest = DiscoverRequest()) -> DiscoverResponse:
    subnet = body.subnet or _detect_local_subnet()
    hosts = _discover_hosts(subnet)
    return DiscoverResponse(subnet=subnet, hosts=hosts)
