# -*- coding: utf-8 -*-
"""Tests des portefeuilles (clés, WIF, adresses)."""

import pytest

from app.wallet import Wallet


class TestWallet:
    def test_adresse_unique(self):
        assert Wallet.create().address != Wallet.create().address

    def test_format_adresse(self):
        address = Wallet.create().address
        assert address.startswith("1")
        assert 25 <= len(address) <= 35
        assert Wallet.is_valid_address(address)

    def test_adresses_invalides(self):
        assert not Wallet.is_valid_address("")
        assert not Wallet.is_valid_address("1_wrongchecksum!!!!!!!!!!!!")
        assert not Wallet.is_valid_address(None)
        assert not Wallet.is_valid_address("bc1qxyz")  # autre réseau

    def test_wif_aller_retour(self):
        wallet = Wallet.create()
        reloaded = Wallet.from_wif(wallet.wif)
        assert reloaded.private_key == wallet.private_key
        assert reloaded.address == wallet.address

    def test_wif_invalide(self):
        with pytest.raises(ValueError):
            Wallet.from_wif("pas-un-wif")
        with pytest.raises(ValueError):
            Wallet.from_wif("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")  # adresse, pas WIF

    def test_adresse_derivee_de_la_cle_publique(self):
        wallet = Wallet.create()
        assert Wallet.address_from_pubkey_hex(wallet.public_key_hex) == wallet.address

    def test_cle_privee_hex(self):
        wallet = Wallet.create()
        hex_key = format(wallet.private_key, "064x")
        assert len(hex_key) == 64
        assert Wallet.from_private_key(int(hex_key, 16)).address == wallet.address

    def test_to_dict_masque_la_cle_privee(self):
        wallet = Wallet.create()
        public = wallet.to_dict()
        assert "private_key" not in public and "wif" not in public
        full = wallet.to_dict(include_private=True)
        assert "private_key" in full and "wif" in full
