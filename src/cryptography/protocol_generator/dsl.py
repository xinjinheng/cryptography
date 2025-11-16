# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import dataclasses
import enum


class SecurityGoal(enum.Enum):
    CONFIDENTIALITY = "confidentiality"
    INTEGRITY = "integrity"
    AUTHENTICATION = "authentication"
    FORWARD_SECRECY = "forward_secrecy"
    NON_REPUDIATION = "non_repudiation"
    ANTI_REPLAY = "anti_replay"


class CryptographicPrimitive(enum.Enum):
    AES_GCM_256 = "aes-256-gcm"
    CHACHA20_POLY1305 = "chacha20-poly1305"
    RSA_2048_OAEP = "rsa-2048-oaep"
    ECDH_P256 = "ecdh-p256"
    ECDSA_P256 = "ecdsa-p256"
    KYBER_768 = "kyber-768"
    DILITHIUM_5 = "dilithium-5"


@dataclasses.dataclass(frozen=True)
class Party:
    name: str


@dataclasses.dataclass(frozen=True)
class Message:
    sender: Party
    receiver: Party
    content: list[str]
    encryption: CryptographicPrimitive | None = None
    signature: CryptographicPrimitive | None = None


@dataclasses.dataclass(frozen=True)
class ProtocolSpec:
    name: str
    parties: list[Party]
    messages: list[Message]
    security_goals: list[SecurityGoal]
    required_primitives: list[CryptographicPrimitive]


class ProtocolDSL:
    """
    A domain-specific language for defining cryptographic protocols.
    """
    
    def __init__(self):
        self._name = "unnamed_protocol"
        self._parties = []
        self._messages = []
        self._security_goals = []
        self._required_primitives = []
        
    def name(self, name: str) -> ProtocolDSL:
        """Sets the name of the protocol."""
        self._name = name
        return self
    
    def party(self, name: str) -> Party:
        """Creates a new party in the protocol."""
        party = Party(name)
        self._parties.append(party)
        return party
    
    def message(self, sender: Party, receiver: Party, content: list[str]) -> ProtocolDSL:
        """Creates a new message in the protocol."""
        message = Message(sender, receiver, content)
        self._messages.append(message)
        return self
    
    def encrypt(self, message_index: int, primitive: CryptographicPrimitive) -> ProtocolDSL:
        """Adds encryption to a message."""
        if message_index < 0 or message_index >= len(self._messages):
            raise ValueError(f"Invalid message index: {message_index}")
        
        msg = self._messages[message_index]
        self._messages[message_index] = dataclasses.replace(msg, encryption=primitive)
        self._add_required_primitive(primitive)
        return self
    
    def sign(self, message_index: int, primitive: CryptographicPrimitive) -> ProtocolDSL:
        """Adds a signature to a message."""
        if message_index < 0 or message_index >= len(self._messages):
            raise ValueError(f"Invalid message index: {message_index}")
        
        msg = self._messages[message_index]
        self._messages[message_index] = dataclasses.replace(msg, signature=primitive)
        self._add_required_primitive(primitive)
        return self
    
    def goal(self, goal: SecurityGoal) -> ProtocolDSL:
        """Adds a security goal to the protocol."""
        self._security_goals.append(goal)
        return self
    
    def _add_required_primitive(self, primitive: CryptographicPrimitive) -> None:
        """Adds a cryptographic primitive to the required list if not already present."""
        if primitive not in self._required_primitives:
            self._required_primitives.append(primitive)
    
    def build(self) -> ProtocolSpec:
        """Builds and returns the protocol specification."""
        return ProtocolSpec(
            name=self._name,
            parties=self._parties,
            messages=self._messages,
            security_goals=self._security_goals,
            required_primitives=self._required_primitives
        )


def example_dsl_usage() -> ProtocolSpec:
    """An example of using the Protocol DSL to define a simple protocol."""
    dsl = ProtocolDSL()
    
    alice = dsl.party("Alice")
    bob = dsl.party("Bob")
    
    spec = (
        dsl.name("example_handshake")
        .message(alice, bob, ["nonce_A", "pubkey_A"])  # Alice sends nonce and public key
        .message(bob, alice, ["nonce_B", "pubkey_B", "encrypted_data"])  # Bob replies
        .encrypt(1, CryptographicPrimitive.AES_GCM_256)  # Encrypt Bob's reply
        .sign(0, CryptographicPrimitive.ECDSA_P256)  # Alice signs her message
        .goal(SecurityGoal.CONFIDENTIALITY)
        .goal(SecurityGoal.AUTHENTICATION)
        .goal(SecurityGoal.FORWARD_SECRECY)
        .build()
    )
    
    return spec