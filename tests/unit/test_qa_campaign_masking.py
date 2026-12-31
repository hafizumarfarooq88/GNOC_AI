"""QA campaign 2026-12 (section C07): secret forms the GAI maskers miss.

Each xfail(strict=True) test is a defect from ``claude-findings-C.md``; the fix PR removes the marker.
Secrets are made-up tokens; addresses are RFC 5737.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from gai.drivers.asa import mask_asa_secrets
from gai.drivers.ftd import mask_ftd_secrets
from gai.drivers.ios import mask_ios_secrets
from gai.drivers.nxos import mask_nxos_secrets
from gai.fmc.canonical import mask_fmc_secrets
from gai.logging import redact_text

TOKEN = "QAQAQAQAQAQAQAQAQAQA"  # obviously fake, low entropy: not a secret

IOS_MISSED = [
    " vrrp 1 authentication md5 key-string 7 " + TOKEN,
    " vrrp 1 authentication md5 key-string " + TOKEN,
    " ip nhrp authentication " + TOKEN,
    " authentication remote pre-share key " + TOKEN,
    " authentication local pre-share key " + TOKEN,
    " client 192.0.2.11 server-key " + TOKEN,
    " server-key " + TOKEN,
    " ipv6 ospf authentication ipsec spi 256 md5 " + TOKEN,
    "VTP Password: " + TOKEN,  # output of the allowlisted `show vtp password`
]

NXOS_MISSED = [
    "    key-octet-string 7 " + TOKEN + " cryptographic-algorithm AES_256_CMAC",
    "    key-octet-string " + TOKEN + " cryptographic-algorithm AES_128_CMAC",
    "  ospfv3 authentication ipsec spi 256 md5 " + TOKEN,
]

# `more system:running-config` (GAI_ASA_BACKUP_UNMASKED=1) prints type-8 (AES) values and real keys.
ASA_MISSED = [
    "snmp-server community 8 " + TOKEN,
    "snmp-server host inside 192.0.2.1 community 8 " + TOKEN + " version 2c",
    "ntp authentication-key 1 md5 8 " + TOKEN,
    " ospf message-digest-key 1 md5 8 " + TOKEN,
    " ospf authentication-key 8 " + TOKEN,
    "  neighbor 192.0.2.2 password 8 " + TOKEN,
    " ldap-login-password 8 " + TOKEN,
    " ikev2 remote-authentication pre-shared-key hex " + TOKEN,
    " authentication key eigrp 1 " + TOKEN + " key-id 1",
    " authentication key eigrp 1 8 " + TOKEN + " key-id 1",
    " area 0 virtual-link 192.0.2.41 authentication-key " + TOKEN,
    " area 0 virtual-link 192.0.2.41 message-digest-key 1 md5 " + TOKEN,
]


@pytest.mark.xfail(strict=True, reason="QA-C-2: IOS masker misses VRRP/NHRP/IKEv2-profile/server-key/OSPFv3/VTP secrets")
@pytest.mark.parametrize("line", IOS_MISSED)
def test_ios_secret_is_masked(line: str) -> None:
    assert TOKEN not in mask_ios_secrets(line + "\n")


@pytest.mark.xfail(strict=True, reason="QA-C-3: NX-OS masker misses MACsec key-octet-string and OSPFv3 IPsec keys")
@pytest.mark.parametrize("line", NXOS_MISSED)
def test_nxos_secret_is_masked(line: str) -> None:
    assert TOKEN not in mask_nxos_secrets(line + "\n")


@pytest.mark.xfail(strict=True, reason="QA-C-4: ASA/FTD masker misses type-8, hex PSK, EIGRP and virtual-link keys")
@pytest.mark.parametrize("masker", [mask_asa_secrets, mask_ftd_secrets], ids=["asa", "ftd"])
@pytest.mark.parametrize("line", ASA_MISSED)
def test_asa_ftd_secret_is_masked(masker, line: str) -> None:  # type: ignore[no-untyped-def]
    assert TOKEN not in masker(line + "\n")


@pytest.mark.xfail(strict=True, reason="QA-C-24: PEM private-key bodies pass the IOS, NX-OS and ASA maskers")
@pytest.mark.parametrize("masker", [mask_ios_secrets, mask_nxos_secrets, mask_asa_secrets], ids=["ios", "nxos", "asa"])
def test_pem_private_key_body_is_masked(masker) -> None:  # type: ignore[no-untyped-def]
    pem = f"-----BEGIN RSA PRIVATE KEY-----\nMIIEpA{TOKEN}\n-----END RSA PRIVATE KEY-----\n"
    assert TOKEN not in masker(pem)


@pytest.mark.xfail(strict=True, reason="QA-C-7: redact_text misses JSON/dict, *_token, api_key, Token and URL userinfo forms")
@pytest.mark.parametrize(
    "text",
    [
        '{"password": "' + TOKEN + '"}',
        "{'password': '" + TOKEN + "'}",
        '"token": "' + TOKEN + '"',
        "access_token=" + TOKEN,
        "refresh_token=" + TOKEN,
        "api_key=" + TOKEN,
        "client_secret=" + TOKEN,
        "Authorization: Token " + TOKEN,
        "https://user:" + TOKEN + "@netbox.example.com/api/",
        "tacacs-server key " + TOKEN,
        "snmp-server community " + TOKEN,
    ],
)
def test_log_redaction_covers_common_secret_forms(text: str) -> None:
    assert TOKEN not in redact_text(text)


@pytest.mark.xfail(strict=True, reason="QA-C-8: mask_fmc_secrets misses passphrase/pass/pwd/credential/pkcs12 fields")
@pytest.mark.parametrize("field", ["passPhrase", "passphrase", "pass", "pwd", "credential", "credentials", "pkcs12"])
def test_fmc_secret_field_is_masked(field: str) -> None:
    value: object = {"user": "u", "pass": TOKEN} if field == "credentials" else TOKEN
    assert TOKEN not in json.dumps(mask_fmc_secrets({"name": "obj", field: value}))


@pytest.mark.xfail(strict=True, reason="QA-C-9: masked tag is an unkeyed SHA-256 prefix, so weak secrets can be confirmed offline")
def test_masked_tag_does_not_confirm_a_guessed_secret() -> None:
    masked = mask_ios_secrets("snmp-server community public RO\n")
    tag = masked.split("sha256:")[1][:8]
    assert hashlib.sha256(b"public").hexdigest()[:8] != tag


class _FakeAsa:
    host = "192.0.2.10"

    def __init__(self, outputs: dict[str, str]) -> None:
        self._outputs = outputs

    def run(self, command: str) -> str:
        return self._outputs.get(command, "")

    def __enter__(self) -> _FakeAsa:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


@pytest.mark.xfail(strict=True, reason="QA-C-5: asa discovery writes raw show outputs to <output>.raw/ without masking")
def test_discovery_raw_outputs_are_masked(tmp_path: Path) -> None:
    from gai.asa.discovery import DISCOVERY_COMMANDS, collect

    demo = Path(__file__).resolve().parents[1] / "fixtures" / "asa" / "demo"
    from gai.asa.session import command_filename

    outputs = {cmd: (demo / command_filename(cmd)).read_text(encoding="utf-8")
               for cmd in DISCOVERY_COMMANDS if (demo / command_filename(cmd)).is_file()}
    outputs["show running-config"] += (
        "snmp-server user mon gai v3 engineID 800000090300 encrypted auth sha "
        f"{TOKEN}11:22 priv aes 256 {TOKEN}33:44\n"
        f"snmp-server community {TOKEN}\n"
    )
    raw_dir = tmp_path / "disc.raw"
    collect(_FakeAsa(outputs), raw_dir=raw_dir)
    written = "".join(p.read_text(encoding="utf-8") for p in raw_dir.glob("*.txt"))
    assert written, "collect() wrote no raw files"
    assert TOKEN not in written


# Controls: forms that are masked today and must stay masked.
@pytest.mark.parametrize(
    "line",
    [
        "enable secret 9 $9$" + TOKEN, "enable secret 5 $1$" + TOKEN, "enable password 7 " + TOKEN,
        "username admin privilege 15 secret 9 $9$" + TOKEN, "snmp-server community " + TOKEN + " RO",
        "tacacs-server host 192.0.2.5 key 7 " + TOKEN, "crypto isakmp key " + TOKEN + " address 192.0.2.7",
        " pre-shared-key address 192.0.2.8 key " + TOKEN, " key-string 7 " + TOKEN,
        " standby 1 authentication md5 key-string 7 " + TOKEN, " neighbor 192.0.2.9 password 7 " + TOKEN,
    ],
)
def test_ios_controls_stay_masked(line: str) -> None:
    assert TOKEN not in mask_ios_secrets(line + "\n")
