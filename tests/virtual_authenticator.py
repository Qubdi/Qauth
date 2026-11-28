# SPDX-License-Identifier: Apache-2.0
"""A software security key: makes the messages a browser and an authenticator would send."""

import base64
import hashlib
import json
import os
from typing import Any

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from fake_idp import b64


class VirtualAuthenticator:
    def __init__(
        self,
        rp_id: str = "app.example.com",
        origin: str = "https://app.example.com",
        *,
        verified: bool = False,  # the device checked the person (fingerprint, face or PIN)
    ) -> None:
        self.rp_id, self.origin = rp_id, origin
        self.verified = verified
        self.user_handle: bytes | None = None
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.sign_count = 0

    @property
    def id(self) -> str:
        return b64(self.credential_id)

    def _cose_public_key(self) -> bytes:
        numbers = self.key.public_key().public_numbers()
        return cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )

    def create(
        self,
        options: dict[str, Any],
        *,
        origin: str | None = None,
        challenge: str | None = None,
        rp_id: str | None = None,
    ) -> dict[str, Any]:
        """The response to `navigator.credentials.create(options)`."""
        if "user" in options:
            self.user_handle = base64.urlsafe_b64decode(
                options["user"]["id"] + "=" * (-len(options["user"]["id"]) % 4)
            )
        client = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": challenge or options["challenge"],
                "origin": origin or self.origin,
                "crossOrigin": False,
            }
        ).encode()
        auth_data = (
            hashlib.sha256((rp_id or self.rp_id).encode()).digest()
            + bytes([0x41 | (0x04 if self.verified else 0)])
            + self.sign_count.to_bytes(4, "big")
            + bytes(16)
            + len(self.credential_id).to_bytes(2, "big")
            + self.credential_id
            + self._cose_public_key()
        )
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(client),
                "attestationObject": b64(attestation),
                "transports": ["usb"],
            },
        }

    def get(
        self,
        options: dict[str, Any],
        *,
        origin: str | None = None,
        challenge: str | None = None,
        sign_count: int | None = None,
        key: Any = None,
        user_handle: bytes | None = None,
        discoverable: bool = False,
    ) -> dict[str, Any]:
        """The response to `navigator.credentials.get(options)`, signed with this key. A passkey
        answering a sign-in that named nobody sends back whose it is (`discoverable`)."""
        if sign_count is None:
            self.sign_count += 1
            sign_count = self.sign_count
        client = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge or options["challenge"],
                "origin": origin or self.origin,
                "crossOrigin": False,
            }
        ).encode()
        auth_data = (
            hashlib.sha256(self.rp_id.encode()).digest()
            + bytes([0x01 | (0x04 if self.verified else 0)])
            + sign_count.to_bytes(4, "big")
        )
        handle = (
            user_handle if user_handle is not None else (self.user_handle if discoverable else None)
        )
        signature = (key or self.key).sign(
            auth_data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256())
        )
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(client),
                "authenticatorData": b64(auth_data),
                "signature": b64(signature),
                "userHandle": b64(handle) if handle is not None else None,
            },
        }
